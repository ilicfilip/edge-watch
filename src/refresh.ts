import { type BotSettings, CfError, type CustomRules, type Fetch, getBotSettings, getCustomRules, getInsights, getZoneSettings, graphql, type Insight } from "./cf.js";

/** One sampled security event, without client IP. */
export interface SecurityEvent {
	ray: string;
	at: string;
	action: string;
	source: string;
	rule: string; // rule's human name (description) or rule id
	method: string;
	path: string;
	country: string;
	/** How many real requests this sampled row stands for (Cloudflare sampleInterval). */
	weight: number;
}

export interface Counts {
	blocked: number;
	challenged: number;
	total: number; // all requests in the window
}

/** What the cron stores in KV and every page/widget reads. */
export interface Snapshot {
	fetchedAt: string;
	zoneName: string;
	day: Counts | null;
	week: Counts | null;
	events: SecurityEvent[] | null; // newest first, ≤500, sampled
	insights: Insight[] | null;
	settings: Record<string, unknown> | null;
	rules: CustomRules | null;
	bots: BotSettings | null;
	/** Per part, why it is missing (null part above): "missing" permission or "error". */
	gaps: Partial<Record<"counts" | "events" | "insights" | "settings" | "rules" | "bots", "missing" | "error">>;
}

const QUERY = `query($z:String!,$d1:Time!,$d7:Time!,$now:Time!){viewer{zones(filter:{zoneTag:$z}){
day:httpRequestsAdaptiveGroups(filter:{datetime_geq:$d1,datetime_leq:$now},limit:50){count dimensions{securityAction}}
week:httpRequestsAdaptiveGroups(filter:{datetime_geq:$d7,datetime_leq:$now},limit:50){count dimensions{securityAction}}
events:firewallEventsAdaptive(filter:{datetime_geq:$d7,datetime_leq:$now},limit:500,orderBy:[datetime_DESC]){rayName datetime action source ruleId description clientRequestHTTPMethodName clientRequestPath clientCountryName sampleInterval}
}}}`;

interface Group {
	count: number;
	dimensions: { securityAction: string };
}

export function toCounts(groups: Group[] | undefined): Counts | null {
	if (!groups) return null;
	const c: Counts = { blocked: 0, challenged: 0, total: 0 };
	for (const g of groups) {
		const a = g.dimensions?.securityAction ?? "";
		c.total += g.count;
		if (a === "block") c.blocked += g.count;
		else if (a.includes("challenge")) c.challenged += g.count;
	}
	return c;
}

function iso(d: Date): string {
	return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function gapOf(e: unknown): "missing" | "error" {
	return e instanceof CfError && e.kind === "forbidden" ? "missing" : "error";
}

/**
 * Fetches everything the panel shows. 5 HTTP calls. A failing part becomes a
 * gap; only an invalid token or a rate limit aborts the whole refresh.
 */
export async function buildSnapshot(fetch: Fetch, token: string, zoneId: string, zoneName: string, now = new Date()): Promise<Snapshot> {
	const snap: Snapshot = {
		fetchedAt: now.toISOString(),
		zoneName,
		day: null,
		week: null,
		events: null,
		insights: null,
		settings: null,
		rules: null,
		bots: null,
		gaps: {},
	};
	const fatal = (e: unknown) => e instanceof CfError && (e.kind === "unauthorized" || e.kind === "rate_limited");

	try {
		const data = await graphql<{ viewer: { zones: Array<Record<string, any>> } }>(fetch, token, QUERY, {
			z: zoneId,
			d1: iso(new Date(now.getTime() - 86_400_000)),
			d7: iso(new Date(now.getTime() - 7 * 86_400_000)),
			now: iso(now),
		});
		const z = data.viewer.zones[0] ?? {};
		snap.day = toCounts(z.day);
		snap.week = toCounts(z.week);
		snap.events = (z.events ?? []).map(
			(e: Record<string, any>): SecurityEvent => ({
				ray: String(e.rayName ?? ""),
				at: String(e.datetime ?? ""),
				action: String(e.action ?? ""),
				source: String(e.source ?? ""),
				rule: String(e.description || ""), // human rule name only; ids and source codes are not helpful
				method: String(e.clientRequestHTTPMethodName ?? ""),
				path: String(e.clientRequestPath ?? ""),
				country: String(e.clientCountryName ?? ""),
				weight: Math.max(1, Number(e.sampleInterval) || 1),
			}),
		);
	} catch (e) {
		if (fatal(e)) throw e;
		snap.gaps.counts = gapOf(e);
		snap.gaps.events = gapOf(e);
	}

	try {
		snap.insights = await getInsights(fetch, token, zoneId);
	} catch (e) {
		if (fatal(e)) throw e;
		snap.gaps.insights = gapOf(e);
	}

	try {
		snap.settings = await getZoneSettings(fetch, token, zoneId);
	} catch (e) {
		if (fatal(e)) throw e;
		snap.gaps.settings = gapOf(e);
	}

	try {
		snap.rules = await getCustomRules(fetch, token, zoneId);
	} catch (e) {
		if (fatal(e)) throw e;
		snap.gaps.rules = gapOf(e);
	}

	try {
		snap.bots = await getBotSettings(fetch, token, zoneId);
	} catch (e) {
		if (fatal(e)) throw e;
		snap.gaps.bots = gapOf(e);
	}

	return snap;
}
