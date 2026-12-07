/**
 * Minimal Cloudflare API client. Every function takes the plugin's `fetch`
 * (ctx.http.fetch) so each call is one bridge call and tests can mock it.
 * The token is passed in and never logged or returned.
 */

export const API = "https://api.cloudflare.com/client/v4";

export type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

export type CfErrorKind =
	| "unauthorized" // 401, or 400 code 6003/6111: bad or revoked token
	| "forbidden" // 403: token lacks the permission for this area
	| "not_found" // 404
	| "rate_limited" // 429
	| "network" // fetch threw (DNS, timeout, host blocked)
	| "api"; // anything else

export class CfError extends Error {
	constructor(
		readonly kind: CfErrorKind,
		readonly status: number,
		readonly code?: number,
	) {
		super(`Cloudflare API ${kind} (${status}${code ? `/${code}` : ""})`);
	}
}

interface Envelope<T> {
	success?: boolean;
	result?: T;
	errors?: Array<{ code?: number; message?: string }>;
	result_info?: { count?: number; total_count?: number };
}

async function call<T>(fetch: Fetch, token: string, path: string, init?: RequestInit): Promise<Envelope<T>> {
	let res: Response;
	try {
		res = await fetch(path.startsWith("http") ? path : API + path, {
			...init,
			headers: {
				Authorization: `Bearer ${token}`,
				"Content-Type": "application/json",
				...(init?.headers ?? {}),
			},
		});
	} catch {
		throw new CfError("network", 0);
	}
	let body: Envelope<T> = {};
	try {
		body = (await res.json()) as Envelope<T>;
	} catch {
		// non-JSON body; status decides
	}
	const code = body.errors?.[0]?.code;
	if (res.ok && body.success !== false) return body;
	if (res.status === 401 || code === 6003 || code === 6111 || code === 1000) {
		throw new CfError("unauthorized", res.status, code);
	}
	if (res.status === 403) throw new CfError("forbidden", res.status, code);
	if (res.status === 404) throw new CfError("not_found", res.status, code);
	if (res.status === 429) throw new CfError("rate_limited", res.status, code);
	throw new CfError("api", res.status, code);
}

/** Token shape check before any network call. Cloudflare tokens are URL-safe base64-ish. */
export function looksLikeToken(value: string): boolean {
	return /^[A-Za-z0-9_-]{30,200}$/.test(value);
}

export interface Zone {
	id: string;
	name: string;
	plan: string; // "free" | "pro" | "business" | "enterprise" | other legacy id
	accountId: string;
}

/** Zones the token can see (first 50). Doubles as token validation for user and account tokens. */
export async function listZones(fetch: Fetch, token: string): Promise<Zone[]> {
	const body = await call<Array<Record<string, any>>>(fetch, token, "/zones?per_page=50&status=active");
	return (body.result ?? []).map((z) => ({
		id: String(z.id),
		name: String(z.name),
		plan: String(z.plan?.legacy_id ?? "unknown"),
		accountId: String(z.account?.id ?? ""),
	}));
}

/** Longest zone name that equals the host or is a parent domain of it. */
export function matchZone(zones: Zone[], hostname: string): Zone | undefined {
	const host = hostname.toLowerCase().replace(/\.$/, "");
	return zones
		.filter((z) => host === z.name || host.endsWith(`.${z.name}`))
		.sort((a, b) => b.name.length - a.name.length)[0];
}

/** Areas the plugin reads, with the call that proves access. */
export const AREAS = ["analytics", "insights", "settings", "waf", "bots"] as const;
export type Area = (typeof AREAS)[number];
export type AreaStatus = "ok" | "missing" | "error";

export async function checkArea(fetch: Fetch, token: string, zoneId: string, area: Area): Promise<AreaStatus> {
	try {
		switch (area) {
			case "analytics":
				await graphql(fetch, token, `query($z:String!){viewer{zones(filter:{zoneTag:$z}){zoneTag}}}`, { z: zoneId });
				break;
			case "insights":
				await call(fetch, token, `/zones/${zoneId}/security-center/insights?per_page=1`);
				break;
			case "settings":
				await call(fetch, token, `/zones/${zoneId}/settings/ssl`);
				break;
			case "waf":
				await call(fetch, token, `/zones/${zoneId}/rulesets`);
				break;
			case "bots":
				await call(fetch, token, `/zones/${zoneId}/bot_management`);
				break;
		}
		return "ok";
	} catch (e) {
		if (e instanceof CfError && (e.kind === "forbidden" || e.kind === "unauthorized")) return "missing";
		return "error";
	}
}

export async function graphql<T>(fetch: Fetch, token: string, query: string, variables: Record<string, unknown>): Promise<T> {
	const body = (await call<unknown>(fetch, token, "/graphql", {
		method: "POST",
		body: JSON.stringify({ query, variables }),
	})) as unknown as { data?: T; errors?: Array<{ message?: string }> | null };
	if (body.errors && body.errors.length > 0) {
		const msg = body.errors[0]?.message ?? "";
		if (/not authorized|authentication|permission/i.test(msg)) throw new CfError("forbidden", 200);
		if (/does not have access/i.test(msg)) throw new CfError("forbidden", 200);
		throw new CfError("api", 200);
	}
	if (!body.data) throw new CfError("api", 200);
	return body.data;
}

export interface RayEvent {
	at: string;
	action: string;
	source: string;
	rule: string;
	method: string;
	path: string;
	country: string;
}

export interface RayRequest {
	at: string;
	securityAction: string;
	securitySource: string;
	status: number;
	method: string;
	path: string;
	country: string;
}

export interface RayResult {
	event: RayEvent | null; // from the security event log
	request: RayRequest | null; // from the request log (also covers requests that weren't blocked)
}

/**
 * Searches 0–7, 7–21 and 21–30 days back, stopping at the first hit (≤3 calls).
 * One long window misses events: adaptive sampling coarsens with window size
 * (M0/M2 spike: a known Ray found in ≤14 d windows, not in 29 d).
 */
export async function lookupRay(fetch: Fetch, token: string, zoneId: string, ray: string, now = new Date()): Promise<RayResult> {
	const q = `query($z:String!,$s:Time!,$u:Time!,$r:String!){viewer{zones(filter:{zoneTag:$z}){
fe:firewallEventsAdaptive(filter:{datetime_geq:$s,datetime_leq:$u,rayName:$r},limit:5,orderBy:[datetime_ASC]){datetime action source ruleId description clientRequestHTTPMethodName clientRequestPath clientCountryName}
hr:httpRequestsAdaptive(filter:{datetime_geq:$s,datetime_leq:$u,rayName:$r},limit:1){datetime securityAction securitySource edgeResponseStatus clientRequestHTTPMethodName clientRequestPath clientCountryName}
}}}`;
	const day = 86_400_000;
	const t = now.getTime();
	const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
	const windows: Array<[number, number]> = [
		[0, 7],
		[7, 21],
		[21, 30],
	];
	for (const [from, to] of windows) {
		// keep 5 min inside Cloudflare's 31-day retention / 30-day window
		const start = t - to * day + (to === 30 ? 5 * 60_000 : 0);
		const data = await graphql<{ viewer: { zones: Array<{ fe?: any[]; hr?: any[] }> } }>(fetch, token, q, {
			z: zoneId,
			s: iso(start),
			u: iso(t - from * day),
			r: ray,
		});
		const z = data.viewer.zones[0] ?? {};
		const fe = z.fe?.[0];
		const hr = z.hr?.[0];
		if (fe || hr) {
			return {
				event: fe
					? {
							at: String(fe.datetime),
							action: String(fe.action ?? ""),
							source: String(fe.source ?? ""),
							rule: String(fe.description || ""),
							method: String(fe.clientRequestHTTPMethodName ?? ""),
							path: String(fe.clientRequestPath ?? ""),
							country: String(fe.clientCountryName ?? ""),
						}
					: null,
				request: hr
					? {
							at: String(hr.datetime),
							securityAction: String(hr.securityAction ?? ""),
							securitySource: String(hr.securitySource ?? ""),
							status: Number(hr.edgeResponseStatus ?? 0),
							method: String(hr.clientRequestHTTPMethodName ?? ""),
							path: String(hr.clientRequestPath ?? ""),
							country: String(hr.clientCountryName ?? ""),
						}
					: null,
			};
		}
	}
	return { event: null, request: null };
}

export interface Insight {
	issueClass: string;
	/** Cloudflare's own fix text (sometimes empty); fallback for classes we have no copy for. */
	resolveText: string;
	/** For spf_record_too_many_lookups: the offending part of the record. */
	detail: string;
	issueType: string;
	severity: string;
	subject: string;
	since: string;
}

export async function getInsights(fetch: Fetch, token: string, zoneId: string): Promise<Insight[]> {
	const body = await call<{ issues?: Array<Record<string, any>> }>(
		fetch,
		token,
		`/zones/${zoneId}/security-center/insights?dismissed=false&per_page=50`,
	);
	return (body.result?.issues ?? []).map((i) => ({
		issueClass: String(i.issue_class ?? ""),
		resolveText: String(i.resolve_text ?? "").slice(0, 400),
		detail: String(i.payload?.offending_text ?? "").slice(0, 400),
		issueType: String(i.issue_type ?? ""),
		severity: String(i.severity ?? ""),
		subject: String(i.subject ?? ""),
		since: String(i.since ?? ""),
	}));
}

/** The zone settings Edge Watch reports on; one call returns all of them. */
const SETTING_IDS = ["ssl", "min_tls_version", "always_use_https", "security_header", "security_level", "browser_check"];

export async function getZoneSettings(fetch: Fetch, token: string, zoneId: string): Promise<Record<string, unknown>> {
	const body = await call<Array<{ id: string; value: unknown }>>(fetch, token, `/zones/${zoneId}/settings`);
	const out: Record<string, unknown> = {};
	for (const s of body.result ?? []) if (SETTING_IDS.includes(s.id)) out[s.id] = s.value;
	return out;
}

/** Custom security rules, reduced to what the checks need (no expressions stored). */
export interface CustomRules {
	count: number;
	/** Some enabled rule mentions an EmDash path (/_emdash/…): a skip or protection rule exists. */
	mentionsEmdash: boolean;
}

export async function getCustomRules(fetch: Fetch, token: string, zoneId: string): Promise<CustomRules> {
	try {
		const body = await call<{ rules?: Array<{ expression?: string; enabled?: boolean }> }>(
			fetch,
			token,
			`/zones/${zoneId}/rulesets/phases/http_request_firewall_custom/entrypoint`,
		);
		const rules = (body.result?.rules ?? []).filter((r) => r.enabled !== false);
		return { count: rules.length, mentionsEmdash: rules.some((r) => /\/_emdash/i.test(r.expression ?? "")) };
	} catch (e) {
		// 404 code 10003: the phase has no entrypoint yet, i.e. no custom rules.
		if (e instanceof CfError && e.kind === "not_found") return { count: 0, mentionsEmdash: false };
		throw e;
	}
}

export interface BotSettings {
	fightMode: boolean;
	aiBots: string; // "block" | "disabled" | "only_on_ad_pages" | …
	robotsManaged: boolean;
}

export async function getBotSettings(fetch: Fetch, token: string, zoneId: string): Promise<BotSettings> {
	const body = await call<Record<string, unknown>>(fetch, token, `/zones/${zoneId}/bot_management`);
	const r = body.result ?? {};
	return {
		fightMode: r.fight_mode === true,
		aiBots: String(r.ai_bots_protection ?? "unknown"),
		robotsManaged: r.is_robots_txt_managed === true,
	};
}
