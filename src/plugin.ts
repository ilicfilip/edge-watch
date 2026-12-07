import type { Block, BlockResponse } from "@emdash-cms/blocks/server";
import type { PluginContext, SandboxedPlugin } from "emdash/plugin";

import { AREAS, CfError, checkArea, type Fetch, listZones, looksLikeToken, lookupRay, matchZone, type Zone } from "./cf.js";
import { parseRayId } from "./explain.js";
import { z } from "zod";
import { rayJson, summaryJson } from "./mcp.js";
import { buildSnapshot } from "./refresh.js";
import { type Connection, cronExpr, DEFAULT_REFRESH, getToken, K, type LastError, type Pending, type Snapshot } from "./state.js";
import { adminOnlyPage, checksPage, errorBanner, overviewPage, type RayLookupView, settingsPage, widget } from "./ui.js";

/*
 * Data flow: cron → Cloudflare API → KV `cache:snapshot`; pages and the widget
 * read KV only. Live Cloudflare calls happen only on Connect, Check again and
 * Refresh now. Bridge-call budget per invocation is 30 (every ctx.* call).
 */

const CRON_TASK = "refresh";
const MIN_MANUAL_REFRESH_MS = 60_000;

function http(ctx: PluginContext): Fetch {
	if (!ctx.http) throw new Error("network:request capability missing");
	return ctx.http.fetch.bind(ctx.http);
}

function errKind(e: unknown): string {
	if (e instanceof CfError) return e.kind;
	const msg = e instanceof Error ? e.message : String(e);
	if (/ENCRYPTION_KEY/.test(msg)) return "encryption_key";
	return "api";
}

async function refreshMinutes(ctx: PluginContext): Promise<number> {
	const v = Number(await ctx.settings.get("refreshMinutes"));
	return v === 30 || v === 60 ? v : DEFAULT_REFRESH;
}

async function schedule(ctx: PluginContext, minutes?: number): Promise<void> {
	await ctx.cron?.schedule(CRON_TASK, { schedule: cronExpr(minutes ?? (await refreshMinutes(ctx))) });
}

/** Checks every area for a zone and stores the connection. ~7 bridge calls. */
async function connectZone(ctx: PluginContext, token: string, tokenRev: string, zone: Zone, how: Connection["how"]): Promise<Connection> {
	const fetch = http(ctx);
	const areas = {} as Connection["areas"];
	for (const a of AREAS) areas[a] = await checkArea(fetch, token, zone.id, a);
	const c: Connection = {
		zoneId: zone.id,
		zoneName: zone.name,
		plan: zone.plan,
		accountId: zone.accountId,
		how,
		areas,
		checkedAt: new Date().toISOString(),
		tokenRev,
	};
	await ctx.kv.set(K.connection, c);
	await ctx.kv.delete(K.pending);
	return c;
}

/** Refresh the cache. ~7 bridge calls. Records a calm error instead of throwing. */
async function refresh(ctx: PluginContext): Promise<void> {
	const t = await getToken(ctx);
	const c = await ctx.kv.get<Connection>(K.connection);
	if (!t || !c) return;
	if (t.rev !== c.tokenRev) {
		// Token was changed outside our settings page (generated settings form): re-validate first.
		await revalidate(ctx, t.token, t.rev);
		return;
	}
	try {
		const snap = await buildSnapshot(http(ctx), t.token, c.zoneId, c.zoneName);
		await ctx.kv.set(K.snapshot, snap);
		await ctx.kv.delete(K.lastError);
	} catch (e) {
		const kind = e instanceof CfError && e.kind === "unauthorized" ? "revoked" : errKind(e);
		await ctx.kv.set(K.lastError, { kind, at: new Date().toISOString() } satisfies LastError);
	}
}

async function revalidate(ctx: PluginContext, token: string, rev: string): Promise<void> {
	try {
		const zones = await listZones(http(ctx), token);
		const zone = matchZone(zones, hostOf(ctx)) ?? (zones.length === 1 ? zones[0] : undefined);
		if (!zone) {
			await ctx.kv.set(K.lastError, { kind: zones.length ? "choose_zone" : "no_zones", at: new Date().toISOString() });
			return;
		}
		await connectZone(ctx, token, rev, zone, matchZone(zones, hostOf(ctx)) ? "detected" : "only");
		await ctx.kv.delete(K.lastError);
	} catch (e) {
		await ctx.kv.set(K.lastError, { kind: e instanceof CfError && e.kind === "unauthorized" ? "revoked" : errKind(e), at: new Date().toISOString() });
	}
}

function hostOf(ctx: PluginContext): string {
	try {
		return new URL(ctx.site.url).hostname;
	} catch {
		return "";
	}
}

// ---------- settings page ----------

async function renderSettings(ctx: PluginContext, banner?: Block, toast?: BlockResponse["toast"]): Promise<BlockResponse> {
	const [t, connection, pending, minutes] = await Promise.all([
		ctx.settings.getVersioned<string>("apiToken"),
		ctx.kv.get<Connection>(K.connection),
		ctx.kv.get<Pending>(K.pending),
		refreshMinutes(ctx),
	]);
	const res = settingsPage({ hasToken: !!t?.value, connection, pending, refreshMinutes: minutes, banner });
	if (toast) res.toast = toast;
	return res;
}

async function onConnect(ctx: PluginContext, values: Record<string, unknown>): Promise<BlockResponse> {
	const raw = values.apiToken;
	const token = typeof raw === "string" ? raw.trim() : "";
	if (token === "") return renderSettings(ctx); // untouched secret field: nothing to do
	if (!looksLikeToken(token)) return renderSettings(ctx, errorBanner("format"));

	let zones: Zone[];
	try {
		zones = await listZones(http(ctx), token);
	} catch (e) {
		return renderSettings(ctx, errorBanner(errKind(e)));
	}
	if (zones.length === 0) return renderSettings(ctx, errorBanner("no_zones"));

	try {
		await ctx.settings.set("apiToken", token);
	} catch (e) {
		return renderSettings(ctx, errorBanner(errKind(e)));
	}
	const saved = await getToken(ctx);
	const rev = saved?.rev ?? "";

	const zone = matchZone(zones, hostOf(ctx)) ?? (zones.length === 1 ? zones[0] : undefined);
	if (!zone) {
		await ctx.kv.delete(K.connection);
		await ctx.kv.set(K.pending, { zones, tokenRev: rev } satisfies Pending);
		return renderSettings(ctx);
	}
	const how = matchZone(zones, hostOf(ctx)) ? "detected" : "only";
	await connectZone(ctx, token, rev, zone, how);
	await schedule(ctx);
	await refresh(ctx);
	return renderSettings(ctx, undefined, { message: `Connected to ${zone.name}`, type: "success" });
}

async function onChooseZone(ctx: PluginContext, values: Record<string, unknown>): Promise<BlockResponse> {
	const pending = await ctx.kv.get<Pending>(K.pending);
	const t = await getToken(ctx);
	const zone = pending?.zones.find((z) => z.id === values.zoneId);
	if (!pending || !t || !zone) return renderSettings(ctx);
	await connectZone(ctx, t.token, t.rev, zone, "chosen");
	await schedule(ctx);
	await refresh(ctx);
	return renderSettings(ctx, undefined, { message: `Connected to ${zone.name}`, type: "success" });
}

async function onRecheck(ctx: PluginContext): Promise<BlockResponse> {
	const t = await getToken(ctx);
	const c = await ctx.kv.get<Connection>(K.connection);
	if (!t || !c) return renderSettings(ctx);
	try {
		// Re-list zones to prove the token still works and refresh the plan.
		const zones = await listZones(http(ctx), t.token);
		const zone = zones.find((z) => z.id === c.zoneId);
		if (!zone) return renderSettings(ctx, errorBanner("no_zones"));
		await connectZone(ctx, t.token, t.rev, zone, c.how);
		return renderSettings(ctx, undefined, { message: "Checked", type: "success" });
	} catch (e) {
		const kind = e instanceof CfError && e.kind === "unauthorized" ? "revoked" : errKind(e);
		return renderSettings(ctx, errorBanner(kind));
	}
}

async function onDisconnect(ctx: PluginContext): Promise<BlockResponse> {
	await ctx.settings.delete("apiToken");
	await Promise.all([K.connection, K.pending, K.snapshot, K.lastError].map((k) => ctx.kv.delete(k)));
	await ctx.cron?.cancel(CRON_TASK);
	return renderSettings(ctx, undefined, { message: "Disconnected. Delete the token in Cloudflare too.", type: "info" });
}

async function onSavePrefs(ctx: PluginContext, values: Record<string, unknown>): Promise<BlockResponse> {
	const m = Number(values.refreshMinutes);
	const minutes = m === 30 || m === 60 ? m : DEFAULT_REFRESH;
	await ctx.settings.set("refreshMinutes", minutes);
	if (await ctx.kv.get(K.connection)) await schedule(ctx, minutes);
	return renderSettings(ctx, undefined, { message: "Saved", type: "success" });
}

// ---------- overview + widget ----------

async function readCache(ctx: PluginContext) {
	const [snap, connection, lastError, hidden] = await Promise.all([
		ctx.kv.get<Snapshot>(K.snapshot),
		ctx.kv.get<Connection>(K.connection),
		ctx.kv.get<LastError>(K.lastError),
		ctx.kv.get<string[]>(K.hidden),
	]);
	return { snap, connection, lastError, hidden: Array.isArray(hidden) ? hidden : [] };
}

async function onRefreshNow(ctx: PluginContext): Promise<BlockResponse> {
	const before = await ctx.kv.get<Snapshot>(K.snapshot);
	if (before && Date.now() - Date.parse(before.fetchedAt) < MIN_MANUAL_REFRESH_MS) {
		const c = await readCache(ctx);
		return { ...overviewPage(c.snap, c.connection, c.lastError), toast: { message: "Already up to date", type: "info" } };
	}
	await refresh(ctx);
	const c = await readCache(ctx);
	return overviewPage(c.snap, c.connection, c.lastError);
}

/** "Why was this blocked?" Live lookup, ≤3 GraphQL calls + 5 reads. */
async function onLookupRay(ctx: PluginContext, values: Record<string, unknown>, canManage: boolean): Promise<BlockResponse> {
	const input = typeof values.ray === "string" ? values.ray.trim().slice(0, 200) : "";
	const ray = parseRayId(input);
	const view: RayLookupView = { input, ray };
	const c = await readCache(ctx);
	if (ray && c.connection) {
		const t = await getToken(ctx);
		if (!t) view.errorKind = "revoked";
		else {
			try {
				view.result = await lookupRay(http(ctx), t.token, c.connection.zoneId, ray);
			} catch (e) {
				view.errorKind = e instanceof CfError && e.kind === "unauthorized" ? "revoked" : errKind(e);
			}
		}
	}
	return overviewPage(c.snap, c.connection, c.lastError, view, canManage);
}

// ---------- routing ----------

interface Interaction {
	type: "page_load" | "block_action" | "form_submit";
	page?: string;
	action_id?: string;
	values?: Record<string, unknown>;
	value?: unknown;
}

function parseInteraction(input: unknown): Interaction | null {
	if (!input || typeof input !== "object") return null;
	const i = input as Record<string, unknown>;
	if (i.type !== "page_load" && i.type !== "block_action" && i.type !== "form_submit") return null;
	return {
		type: i.type,
		page: typeof i.page === "string" ? i.page : undefined,
		action_id: typeof i.action_id === "string" ? i.action_id : undefined,
		values: i.values && typeof i.values === "object" ? (i.values as Record<string, unknown>) : {},
		value: i.value,
	};
}

const CHECK_ID = /^[a-z0-9:_-]{1,100}$/;
const MAX_HIDDEN = 50;

/** Hide or show one check on the Checks page. Admin-only (it changes what everyone sees). */
async function onToggleCheck(ctx: PluginContext, value: unknown, hide: boolean): Promise<BlockResponse> {
	const c = await readCache(ctx);
	const id = typeof value === "string" && CHECK_ID.test(value) ? value : null;
	if (!id) return checksPage(c.snap, c.connection, true, c.hidden);
	const next = hide ? [...new Set([...c.hidden, id])].slice(-MAX_HIDDEN) : c.hidden.filter((h) => h !== id);
	await ctx.kv.set(K.hidden, next);
	return {
		...checksPage(c.snap, c.connection, true, next),
		toast: { message: hide ? "Hidden. You can show it again under “Hidden on this site”." : "Shown again.", type: "success" },
	};
}

/** Role 50 = Admin. The route itself is open to Editors (plugins:read). */
const ADMIN_ROLE = 50;

async function handleAdmin(input: unknown, ctx: PluginContext, canManage: boolean): Promise<BlockResponse> {
	const i = parseInteraction(input);
	if (!i) return { blocks: [] };

	if (i.page === "widget:summary") {
		const c = await readCache(ctx);
		return widget(c.snap, c.connection, c.lastError, canManage, c.hidden);
	}

	if (i.page === "/checks") {
		if (i.type === "block_action" && canManage && (i.action_id === "hide_check" || i.action_id === "unhide_check")) {
			return onToggleCheck(ctx, i.value, i.action_id === "hide_check");
		}
		const c = await readCache(ctx);
		return checksPage(c.snap, c.connection, canManage, c.hidden);
	}

	if (i.page === "/settings") {
		// Token, zone and schedule changes are Admin-only, enforced here, not just hidden.
		if (!canManage) return adminOnlyPage();
		if (i.type === "form_submit" && i.action_id === "connect") return onConnect(ctx, i.values ?? {});
		if (i.type === "form_submit" && i.action_id === "choose_zone") return onChooseZone(ctx, i.values ?? {});
		if (i.type === "form_submit" && i.action_id === "save_prefs") return onSavePrefs(ctx, i.values ?? {});
		if (i.type === "block_action" && i.action_id === "recheck") return onRecheck(ctx);
		if (i.type === "block_action" && i.action_id === "disconnect") return onDisconnect(ctx);
		return renderSettings(ctx);
	}

	// "/overview" and anything else
	if (i.type === "block_action" && i.action_id === "refresh_now" && canManage) return onRefreshNow(ctx);
	// Editors may look up Ray IDs: they are the ones who hit "Sorry, you have been blocked".
	if (i.type === "form_submit" && i.action_id === "lookup_ray") return onLookupRay(ctx, i.values ?? {}, canManage);
	const c = await readCache(ctx);
	return overviewPage(c.snap, c.connection, c.lastError, undefined, canManage);
}

// ---------- MCP tools (off until an Admin enables them) ----------

async function mcpSummary(ctx: PluginContext) {
	const c = await readCache(ctx);
	return summaryJson(c.snap, c.connection, c.hidden);
}

async function mcpRay(ctx: PluginContext, input: unknown) {
	const raw = input && typeof input === "object" ? (input as Record<string, unknown>).rayId : undefined;
	const ray = typeof raw === "string" ? parseRayId(raw.trim().slice(0, 200)) : null;
	if (!ray) return { error: "not_a_ray_id", advice: "A Ray ID is 16 letters and digits from the bottom of Cloudflare's block page, e.g. a664123a9f520881-LJU." };
	const connection = await ctx.kv.get<Connection>(K.connection);
	if (!connection) return { error: "not_connected", advice: "An administrator connects Edge Watch in Edge Watch → Settings." };
	const t = await getToken(ctx);
	if (!t) return { error: "token_revoked", advice: "The Cloudflare token is missing or revoked; an administrator replaces it in Edge Watch → Settings." };
	try {
		return rayJson(ray, await lookupRay(http(ctx), t.token, connection.zoneId, ray));
	} catch (e) {
		return { error: e instanceof CfError && e.kind === "unauthorized" ? "token_revoked" : errKind(e) };
	}
}

/** JSON routes behind the MCP tools: never throw a raw error, log the kind only. */
function jsonRoute(fn: (ctx: PluginContext, input: unknown) => Promise<unknown>) {
	return {
		permission: "plugins:read" as const,
		handler: async (routeCtx: { input?: unknown }, ctx: PluginContext) => {
			try {
				return await fn(ctx, routeCtx.input);
			} catch (e) {
				ctx.log.error("mcp route failed", { kind: errKind(e) });
				return { error: errKind(e) };
			}
		},
	};
}

const plugin: SandboxedPlugin = {
	hooks: {
		"plugin:activate": async (_event, ctx) => {
			if (await ctx.kv.get(K.connection)) await schedule(ctx);
		},
		cron: {
			// A refresh is 5 Cloudflare calls; the host's 5 s default timed out on a Pi
			// (workerd runner, 2026-12-07). Stay under the sandbox's 30 s wall time.
			timeout: 25_000,
			handler: async (event, ctx) => {
				if (event.name === CRON_TASK) await refresh(ctx);
			},
		},
	},
	routes: {
		admin: {
			// Editors and up may read (widget, Overview, Checks, Ray lookup); handleAdmin gates changes to Admins.
			permission: "plugins:read",
			handler: async (routeCtx, ctx) => {
				try {
					const canManage = (routeCtx.user?.role ?? 0) >= ADMIN_ROLE;
					return await handleAdmin(routeCtx.input, ctx, canManage);
				} catch (e) {
					// Never show a raw error card; log the kind only (no token, no payloads).
					ctx.log.error("admin route failed", { kind: errKind(e) });
					return { blocks: [errorBanner(errKind(e))] };
				}
			},
		},
		summary: jsonRoute((ctx) => mcpSummary(ctx)),
		ray: jsonRoute((ctx, input) => mcpRay(ctx, input)),
	},
	mcp: {
		tools: {
			security_summary: {
				description:
					"What Cloudflare blocked on this site in the last 24 hours and 7 days, sorted by kind and path, plus the security checks (Cloudflare Security Insights, HTTPS/TLS, EmDash). Read-only, from Edge Watch's cache.",
				route: "summary",
				input: z.object({}),
			},
			lookup_ray: {
				description:
					"Explain why Cloudflare blocked one request: give the Ray ID from the block page ('Sorry, you have been blocked'). Returns which Cloudflare feature acted, the path, the part of the site and what to do. Read-only.",
				route: "ray",
				input: z.object({ rayId: z.string().max(200) }),
			},
		},
	},
};

export default plugin;
