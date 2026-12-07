import type { Block, BlockResponse } from "@emdash-cms/blocks/server";

import { AREAS, type Area, type AreaStatus, type RayResult } from "./cf.js";
import { actionText, CATEGORY_TEXT, type Category, categorize, isEditorRoute, isProbePath, ROUTE_TEXT, routeOf, sourceInfo, topN } from "./explain.js";
import { buildChecks, type Check, needsLook, STATUS_LABEL } from "./checks.js";
import type { SecurityEvent } from "./refresh.js";
import type { Connection, LastError, Pending, Snapshot } from "./state.js";

/**
 * All user-facing text lives here (English for v1; one place to translate later).
 * Tone: calm, plain, no fear words.
 */
export const TOKEN_URL =
	"https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=" +
	encodeURIComponent(
		JSON.stringify(
			[
				"zone",
				"analytics",
				"zone_settings",
				"zone_waf",
				"bot_management",
				"zone_security_center_insights",
			].map((key) => ({ key, type: "read" })),
		),
	) +
	"&name=" +
	encodeURIComponent("Edge Watch (read-only)");

const AREA_TEXT: Record<Area, { what: string; permission: string }> = {
	analytics: { what: "Blocked requests and Ray ID lookup", permission: "Analytics Read" },
	insights: { what: "Cloudflare's security checks (Security Insights)", permission: "Security Center Insights Read" },
	settings: { what: "HTTPS and TLS settings", permission: "Zone Settings Read" },
	waf: { what: "Firewall rule names", permission: "Zone WAF Read" },
	bots: { what: "Bot protection status", permission: "Bot Management Read" },
};

const HOW_TEXT: Record<Connection["how"], string> = {
	detected: "found from the site address",
	only: "the only domain this token can see",
	chosen: "chosen by you",
};

const STATUS_TEXT: Record<AreaStatus, string> = { ok: "OK", missing: "Missing permission", error: "Couldn't check" };

export const ERROR_TEXT: Record<string, { title: string; description: string }> = {
	format: {
		title: "That doesn't look like a Cloudflare API token",
		description: "Copy the token from the page Cloudflare shows right after you create it. Nothing was saved.",
	},
	unauthorized: {
		title: "Cloudflare didn't accept this token",
		description: "It may be mistyped, expired or deleted. Create a new one with the button below. Nothing was saved.",
	},
	no_zones: {
		title: "This token can't see any domain",
		description: "When creating the token, set Zone Resources to Include → Specific zone → your domain. Nothing was saved.",
	},
	encryption_key: {
		title: "EmDash can't store secrets yet",
		description:
			"The site has no EMDASH_ENCRYPTION_KEY, so the token can't be stored safely. Generate one with `npx emdash secrets generate`, add it to your deployment (for Workers: `wrangler secret put EMDASH_ENCRYPTION_KEY`), then try again. Nothing was saved.",
	},
	rate_limited: {
		title: "Cloudflare asked us to slow down",
		description: "Too many API requests in the last few minutes. Edge Watch will try again at the next refresh.",
	},
	network: {
		title: "Couldn't reach Cloudflare",
		description: "The request to api.cloudflare.com failed. Edge Watch will try again at the next refresh.",
	},
	api: {
		title: "Cloudflare returned an error",
		description: "Edge Watch will try again at the next refresh. If this stays, check Cloudflare's status page.",
	},
	revoked: {
		title: "The saved token stopped working",
		description: "Cloudflare no longer accepts it (deleted, expired or rolled). Paste a new token in Settings.",
	},
	choose_zone: {
		title: "Choose your domain",
		description: "The token is saved. Pick the Cloudflare domain this site runs on.",
	},
	not_connected: {
		title: "Not connected yet",
		description: "Connect a read-only Cloudflare token to see what Cloudflare blocked on this site and why.",
	},
};

export function errorBanner(kind: string, variant: "default" | "alert" | "error" = "error"): Block {
	const t = ERROR_TEXT[kind] ?? ERROR_TEXT.api!;
	return { type: "banner", variant, title: t.title, description: t.description };
}

export function ago(isoTime: string, now = Date.now()): string {
	const s = Math.max(0, Math.round((now - Date.parse(isoTime)) / 1000));
	if (s < 60) return "just now";
	const m = Math.round(s / 60);
	if (m < 60) return `${m} min ago`;
	const h = Math.round(m / 60);
	if (h < 48) return `${h} h ago`;
	return `${Math.round(h / 24)} days ago`;
}

const n = (v: number) => v.toLocaleString("en-US");

function tokenForm(hasToken: boolean): Block {
	return {
		type: "form",
		block_id: "token",
		fields: [
			{
				type: "secret_input",
				action_id: "apiToken",
				label: hasToken ? "Replace token" : "Cloudflare API token",
				placeholder: "Paste the token here",
				has_value: hasToken,
			},
		],
		submit: { label: hasToken ? "Replace and check" : "Connect", action_id: "connect" },
	};
}

function howToBlocks(): Block[] {
	return [
		{
			type: "section",
			text: "Edge Watch needs a read-only Cloudflare API token for this site's domain. It can't change anything in Cloudflare.",
			accessory: {
				type: "link",
				label: "Create the token in Cloudflare",
				target: { kind: "external", url: TOKEN_URL },
				appearance: "primary",
			},
		},
		{
			type: "context",
			text: "The link opens Cloudflare with 6 read-only permissions already selected. Before you click Create, set Zone Resources to Include → Specific zone → your domain (Cloudflare can't preselect it). Then copy the token and paste it below.",
		},
	];
}

export function settingsPage(opts: {
	hasToken: boolean;
	connection: Connection | null;
	pending: Pending | null;
	refreshMinutes: number;
	banner?: Block;
}): BlockResponse {
	const blocks: Block[] = [{ type: "header", text: "Edge Watch settings" }];
	if (opts.banner) blocks.push(opts.banner);

	if (opts.pending) {
		blocks.push(errorBanner("choose_zone", "default"), {
			type: "form",
			block_id: "zone",
			fields: [
				{
					type: "select",
					action_id: "zoneId",
					label: "Domain",
					options: opts.pending.zones.map((z) => ({ label: z.name, value: z.id })),
					initial_value: opts.pending.zones[0]?.id,
				},
			],
			submit: { label: "Use this domain", action_id: "choose_zone" },
		});
		blocks.push({ type: "divider" }, ...howToBlocks(), tokenForm(true));
		return { blocks };
	}

	const c = opts.connection;
	if (!c) {
		blocks.push(...howToBlocks(), tokenForm(opts.hasToken));
		return { blocks };
	}

	blocks.push({
		type: "fields",
		fields: [
			{ label: "Domain", value: `${c.zoneName} (${HOW_TEXT[c.how]})` },
			{ label: "Cloudflare plan", value: planName(c.plan) },
			{ label: "Token", value: "Saved, encrypted by EmDash" },
			{ label: "Last checked", value: ago(c.checkedAt) },
		],
	});

	blocks.push({
		type: "table",
		block_id: "areas",
		page_action_id: "noop",
		columns: [
			{ key: "what", label: "What Edge Watch shows" },
			{ key: "status", label: "Status", format: "badge" },
			{ key: "permission", label: "Token permission" },
		],
		rows: AREAS.map((a) => ({ what: AREA_TEXT[a].what, status: STATUS_TEXT[c.areas[a]], permission: AREA_TEXT[a].permission })),
	});
	const missing = AREAS.filter((a) => c.areas[a] === "missing");
	if (missing.length > 0) {
		blocks.push({
			type: "context",
			text: `To fill the gaps, edit the token in Cloudflare and add: ${missing.map((a) => AREA_TEXT[a].permission).join(", ")}. Then click Check again.`,
		});
	}

	blocks.push(
		{
			type: "actions",
			elements: [
				{ type: "button", action_id: "recheck", label: "Check again" },
				{
					type: "button",
					action_id: "disconnect",
					label: "Disconnect",
					style: "danger",
					confirm: {
						title: "Disconnect Edge Watch?",
						text: "This deletes the saved token and cached data from this site. The token itself stays in Cloudflare until you delete it there.",
						confirm: "Disconnect",
						deny: "Cancel",
						style: "danger",
					},
				},
			],
		},
		{ type: "divider" },
		{
			type: "form",
			block_id: "prefs",
			fields: [
				{
					type: "select",
					action_id: "refreshMinutes",
					label: "Refresh data every",
					options: [
						{ label: "15 minutes", value: "15" },
						{ label: "30 minutes", value: "30" },
						{ label: "60 minutes", value: "60" },
					],
					initial_value: String(opts.refreshMinutes),
				},
			],
			submit: { label: "Save", action_id: "save_prefs" },
		},
		{ type: "divider" },
		tokenForm(true),
	);
	return { blocks };
}

export function planName(plan: string): string {
	const names: Record<string, string> = { free: "Free", pro: "Pro", business: "Business", enterprise: "Enterprise" };
	return names[plan] ?? plan;
}

function notConnected(title: string, canManage = true): BlockResponse {
	const t = ERROR_TEXT.not_connected!;
	return {
		blocks: [
			{ type: "header", text: title },
			canManage
				? {
						type: "empty",
						title: t.title,
						description: t.description,
						actions: [{ type: "link", label: "Connect", target: { kind: "plugin-page", path: "/settings" }, appearance: "primary" }],
					}
				: { type: "empty", title: t.title, description: "An administrator can connect Edge Watch to Cloudflare in its Settings." },
		],
	};
}

/** Shown to Editors on admin-only actions and on the Settings page. */
export function adminOnlyPage(): BlockResponse {
	return {
		blocks: [
			{ type: "header", text: "Edge Watch settings" },
			{ type: "banner", variant: "default", title: "Only administrators can change these settings", description: "You can still use the Overview and Checks pages." },
		],
	};
}

function dash(c: Connection, path: string): string {
	return `https://dash.cloudflare.com/${encodeURIComponent(c.accountId)}/${encodeURIComponent(c.zoneName)}${path}`;
}

function checkRow(c: Check, conn: Connection, act?: { action_id: string; label: string }): Record<string, unknown> {
	const link = c.link
		? c.link.page
			? { type: "link", label: c.link.label, target: { kind: "plugin-page", path: c.link.page } }
			: { type: "link", label: c.link.label, target: { kind: "external", url: dash(conn, c.link.dash ?? "") } }
		: "";
	const row: Record<string, unknown> = { status: STATUS_LABEL[c.status], check: c.title, meaning: c.meaning, fix: link };
	if (act) row.act = { type: "button", action_id: act.action_id, label: act.label, value: c.id, style: "secondary" };
	return row;
}

function checkColumns(withAction: boolean) {
	return [
		{ key: "status", label: "Status", format: "badge" as const },
		{ key: "check", label: "Check" },
		{ key: "meaning", label: "What it means" },
		{ key: "fix", label: "", format: "element" as const },
		...(withAction ? [{ key: "act", label: "", format: "element" as const }] : []),
	];
}

export function checksPage(snap: Snapshot | null, connection: Connection | null, canManage: boolean, hidden: string[] = []): BlockResponse {
	if (!connection) return notConnected("Checks", canManage);
	const blocks: Block[] = [{ type: "header", text: `Checks · ${connection.zoneName}` }];
	if (!snap) {
		blocks.push({ type: "empty", title: "No data yet", description: "The first refresh runs within a few minutes." });
		return { blocks };
	}
	const all = buildChecks(snap, connection);
	const hiddenSet = new Set(hidden);
	const checks = all.filter((c) => !hiddenSet.has(c.id));
	const hiddenChecks = all.filter((c) => hiddenSet.has(c.id));
	const hide = canManage ? { action_id: "hide_check", label: "Hide" } : undefined;
	const open = checks.filter((c) => c.status === "look" || c.status === "optional");
	const passing = checks.filter((c) => c.status === "ok" || c.status === "info");
	const look = needsLook(checks);

	blocks.push({
		type: "section",
		text:
			look === 0
				? "Nothing needs a look right now."
				: `${look === 1 ? "One thing needs" : `${look} things need`} a look. Optional items are suggestions you can leave as they are.`,
	});
	if (open.length > 0) {
		blocks.push({ type: "table", block_id: "open", page_action_id: "noop", columns: checkColumns(!!hide), rows: open.map((c) => checkRow(c, connection, hide)) });
	}
	if (passing.length > 0) {
		blocks.push({
			type: "accordion",
			label: `Passing and for your information (${passing.length})`,
			default_open: open.length === 0,
			blocks: [{ type: "table", block_id: "passing", page_action_id: "noop", columns: checkColumns(!!hide), rows: passing.map((c) => checkRow(c, connection, hide)) }],
		});
	}
	if (hiddenChecks.length > 0) {
		const show = canManage ? { action_id: "unhide_check", label: "Show" } : undefined;
		blocks.push({
			type: "accordion",
			label: `Hidden on this site (${hiddenChecks.length})`,
			default_open: false,
			blocks: [
				{ type: "context", text: "An administrator hid these. They don't count in the dashboard widget." },
				{ type: "table", block_id: "hidden", page_action_id: "noop", columns: checkColumns(!!show), rows: hiddenChecks.map((c) => checkRow(c, connection, show)) },
			],
		});
	}
	const gaps: Array<[keyof Snapshot["gaps"], Area]> = [
		["insights", "insights"],
		["settings", "settings"],
		["rules", "waf"],
		["bots", "bots"],
	];
	for (const [part, area] of gaps) {
		const g = snap.gaps[part];
		if (g) blocks.push(gapBanner(area, g));
	}
	blocks.push({
		type: "context",
		text: `Cloudflare's Security Insights scan runs about once a week; Edge Watch adds the settings and EmDash checks. Dismissed findings in Cloudflare are not shown. Updated ${ago(snap.fetchedAt)}.`,
	});
	return { blocks };
}

export interface RayLookupView {
	input: string;
	ray: string | null; // null = input wasn't a Ray ID
	result?: RayResult;
	errorKind?: string;
}

function when(isoTime: string): string {
	return `${isoTime.replace("T", " ").replace(/:\d\dZ$/, "").replace(/Z$/, "")} UTC (${ago(isoTime)})`;
}

let regionNames: Intl.DisplayNames | null | undefined;
export function countryName(code: string): string {
	if (!code || code === "XX" || code === "T1") return code === "T1" ? "Tor network" : "Unknown";
	if (regionNames === undefined) {
		try {
			regionNames = new Intl.DisplayNames(["en"], { type: "region" });
		} catch {
			regionNames = null;
		}
	}
	try {
		return regionNames?.of(code) ?? code;
	} catch {
		return code;
	}
}

function dashEventsUrl(c: Connection): string {
	return dash(c, "/security/events");
}

export function rayBlocks(view: RayLookupView, c: Connection): Block[] {
	if (!view.ray) {
		return [
			{
				type: "banner",
				variant: "alert",
				title: "That doesn't look like a Ray ID",
				description: "A Ray ID is 16 letters and digits, shown at the bottom of Cloudflare's block page, e.g. a664123a9f520881-LJU.",
			},
		];
	}
	if (view.errorKind) {
		if (view.errorKind === "forbidden") return [gapBanner("analytics", "missing")];
		return [errorBanner(view.errorKind, "alert")];
	}
	const r = view.result;
	const open: Block = {
		type: "actions",
		elements: [{ type: "link", label: "Open Security Events in Cloudflare", target: { kind: "external", url: dashEventsUrl(c) } }],
	};
	if (!r || (!r.event && !r.request)) {
		return [
			{
				type: "banner",
				variant: "default",
				title: `No record of Ray ID ${view.ray}`,
				description:
					"Cloudflare keeps a sample of requests on your plan, so some requests can't be looked up, especially older ones. It may also be older than 30 days, or from a different domain. If the person can reproduce the problem, ask for the new Ray ID.",
			},
			open,
		];
	}
	const e = r.event;
	const req = r.request;
	if (e) {
		const src = sourceInfo(e.source);
		const editor = isEditorRoute(e.path);
		const blocks: Block[] = [
			{ type: "section", text: `${actionText(e.action)} by ${src.name}.` },
			{
				type: "fields",
				fields: [
					{ label: "When", value: when(e.at) },
					{ label: "Request", value: `${e.method} ${e.path}`.trim() },
					{ label: "Part of the site", value: ROUTE_TEXT[routeOf(e.path)] },
					{ label: "From", value: countryName(e.country) },
					...(e.rule && e.rule !== e.source ? [{ label: "Rule", value: e.rule }] : []),
				],
			},
		];
		if (editor) {
			blocks.push({
				type: "banner",
				variant: "alert",
				title: "This was a request to the EmDash admin, login or API",
				description: `That makes a mistake likely. ${src.fix}`,
			});
		} else if (isProbePath(e.path)) {
			blocks.push({ type: "context", text: "This path belongs to software this site doesn't run, so it was most likely a scanner. Nothing to do." });
		} else {
			blocks.push({ type: "context", text: src.fix });
		}
		blocks.push(open);
		return blocks;
	}
	// Only in the request log
	const blockedish = req && req.securityAction !== "unknown" && req.securityAction !== "" && req.securityAction !== "allow";
	if (req && blockedish) {
		const src = sourceInfo(req.securitySource);
		return [
			{ type: "section", text: `${actionText(req.securityAction)} by ${src.name}.` },
			{
				type: "fields",
				fields: [
					{ label: "When", value: when(req.at) },
					{ label: "Request", value: `${req.method} ${req.path}`.trim() },
					{ label: "Part of the site", value: ROUTE_TEXT[routeOf(req.path)] },
					{ label: "From", value: countryName(req.country) },
				],
			},
			{ type: "context", text: src.fix },
			open,
		];
	}
	const status = req?.status ?? 0;
	return [
		{
			type: "section",
			text:
				status >= 500
					? `Cloudflare didn't block this request. It ended with status ${status}: the error came from your site or Cloudflare's connection to it, not from a security rule.`
					: `Cloudflare didn't block this request. It ended with status ${status || "unknown"}.`,
		},
		{
			type: "fields",
			fields: [
				{ label: "When", value: when(req!.at) },
				{ label: "Request", value: `${req!.method} ${req!.path}`.trim() },
				{ label: "Part of the site", value: ROUTE_TEXT[routeOf(req!.path)] },
			],
		},
	];
}

function rayForm(input: string): Block {
	return {
		type: "form",
		block_id: "ray",
		fields: [
			{
				type: "text_input",
				action_id: "ray",
				label: "Why was this blocked? Paste a Ray ID",
				placeholder: "e.g. a664123a9f520881-LJU",
				initial_value: input,
			},
		],
		submit: { label: "Look up", action_id: "lookup_ray" },
	};
}

const RECENT_ROWS = 10;

const w = (e: SecurityEvent) => e.weight ?? 1;

export function pct(part: number, total: number): string {
	if (total <= 0 || part <= 0) return "0%";
	const p = (part / total) * 100;
	return p < 1 ? "<1%" : `${Math.round(p)}%`;
}

function breakdownBlocks(events: SecurityEvent[]): Block[] {
	const counts: Record<Category, number> = { editors: 0, probes: 0, exploits: 0, other: 0 };
	let total = 0;
	for (const e of events) {
		counts[categorize(e)] += w(e);
		total += w(e);
	}
	const order: Category[] = ["editors", "probes", "exploits", "other"];
	const rows = order
		.filter((c) => counts[c] > 0)
		.map((c) => ({ what: CATEGORY_TEXT[c].label, share: pct(counts[c], total), meaning: CATEGORY_TEXT[c].meaning }));

	const share = (t: { key: string; count: number }) => pct(t.count, total);
	const paths = topN(events, (e) => e.path, 5, w).map((t) => ({ path: t.key, part: ROUTE_TEXT[routeOf(t.key)], share: share(t) }));
	const rules = topN(events, (e) => e.rule || sourceInfo(e.source).name, 5, w).map((t) => ({ rule: t.key, share: share(t) }));
	const countries = topN(events, (e) => e.country, 5, w).map((t) => ({ country: countryName(t.key), share: share(t) }));
	const recent = events.slice(0, RECENT_ROWS).map((e) => ({
		at: e.at,
		path: `${e.method} ${e.path}`.trim(),
		why: e.rule || sourceInfo(e.source).name,
		ray: e.ray,
	}));

	const table = (id: string, columns: TableColumnLike[], rowsIn: Array<Record<string, unknown>>): Block => ({
		type: "table",
		block_id: id,
		page_action_id: "noop",
		columns,
		rows: rowsIn,
		empty_text: "Nothing in this period.",
	});

	return [
		{ type: "header", text: "What was blocked" },
		table("kinds", [{ key: "what", label: "Kind" }, { key: "share", label: "Share" }, { key: "meaning", label: "What it means" }], rows),
		{
			type: "tab",
			block_id: "top",
			panels: [
				{ label: "Paths", blocks: [table("paths", [{ key: "path", label: "Path", format: "code" }, { key: "part", label: "Part of the site" }, { key: "share", label: "Share" }], paths)] },
				{ label: "Rules", blocks: [table("rules", [{ key: "rule", label: "Rule or feature" }, { key: "share", label: "Share" }], rules)] },
				{ label: "Countries", blocks: [table("countries", [{ key: "country", label: "Country" }, { key: "share", label: "Share" }], countries)] },
				{
					label: "Latest",
					blocks: [
						table(
							"recent",
							[
								{ key: "at", label: "When", format: "relative_time" },
								{ key: "path", label: "Request", format: "code" },
								{ key: "why", label: "Why" },
								{ key: "ray", label: "Ray ID", format: "code" },
							],
							recent,
						),
					],
				},
			],
		},
	];
}

type TableColumnLike = { key: string; label: string; format?: "text" | "badge" | "relative_time" | "number" | "code" | "element" };

export function overviewPage(
	snap: Snapshot | null,
	connection: Connection | null,
	lastError: LastError | null,
	ray?: RayLookupView,
	canManage = true,
): BlockResponse {
	if (!connection) return notConnected("Edge Watch", canManage);
	const blocks: Block[] = [{ type: "header", text: `Edge Watch · ${connection.zoneName}` }];
	if (lastError) blocks.push(errorBanner(lastError.kind, lastError.kind === "revoked" ? "error" : "alert"));
	if (!snap) {
		blocks.push({ type: "empty", title: "No data yet", description: "The first refresh runs within a few minutes." });
		blocks.push(rayForm(ray?.input ?? ""), ...(ray ? rayBlocks(ray, connection) : []));
		return { blocks };
	}

	const events = snap.events ?? [];
	const editorBlocks = events.filter((e) => categorize(e) === "editors").reduce((sum, e) => sum + w(e), 0);
	if (editorBlocks > 0) {
		blocks.push({
			type: "banner",
			variant: "alert",
			title: `${editorBlocks === 1 ? "A blocked request" : `About ${n(editorBlocks)} blocked requests`} to the EmDash admin, login or API in the last 7 days`,
			description: CATEGORY_TEXT.editors.meaning,
		});
	}

	if (snap.day && snap.week) {
		blocks.push({
			type: "stats",
			items: [
				{ label: "Blocked, last 24 h", value: n(snap.day.blocked) },
				{ label: "Challenged, last 24 h", value: n(snap.day.challenged) },
				{ label: "Blocked, last 7 days", value: n(snap.week.blocked), description: `of ${n(snap.week.total)} requests` },
			],
		});
	} else if (snap.gaps.counts) {
		blocks.push(gapBanner("analytics", snap.gaps.counts));
	}

	blocks.push(rayForm(ray?.input ?? ""));
	if (ray) blocks.push(...rayBlocks(ray, connection));

	if (events.length > 0) {
		blocks.push(...breakdownBlocks(events));
		blocks.push({
			type: "context",
			text: `Shares are estimated from ${events.length} events in Cloudflare's sampled log for the last 7 days; the numbers at the top are exact. Updated ${ago(snap.fetchedAt)}.`,
		});
	} else if (!snap.gaps.events) {
		blocks.push({ type: "context", text: `Nothing was blocked in the last 7 days. Updated ${ago(snap.fetchedAt)}.` });
	}

	blocks.push({
		type: "actions",
		elements: [
			...(canManage ? [{ type: "button" as const, action_id: "refresh_now", label: "Refresh now" }] : []),
			{ type: "link", label: "Checks", target: { kind: "plugin-page", path: "/checks" }, appearance: "secondary" },
			...(canManage ? [{ type: "link" as const, label: "Settings", target: { kind: "plugin-page" as const, path: "/settings" }, appearance: "secondary" as const }] : []),
		],
	});
	return { blocks };
}

function gapBanner(area: Area, gap: "missing" | "error"): Block {
	return gap === "missing"
		? { type: "banner", variant: "alert", title: `${AREA_TEXT[area].what}: not available`, description: `The token is missing "${AREA_TEXT[area].permission}". Add it in Cloudflare, then click Check again in Settings.` }
		: { type: "banner", variant: "alert", title: `${AREA_TEXT[area].what}: couldn't load`, description: "Edge Watch will try again at the next refresh." };
}

export function widget(snap: Snapshot | null, connection: Connection | null, lastError: LastError | null, canManage = true, hidden: string[] = []): BlockResponse {
	if (!connection) {
		return {
			blocks: [
				{ type: "context", text: canManage ? "Not connected to Cloudflare yet." : "Not connected to Cloudflare yet. An administrator can connect it." },
				...(canManage ? [{ type: "actions" as const, elements: [{ type: "link" as const, label: "Connect", target: { kind: "plugin-page" as const, path: "/settings" } }] }] : []),
			],
		};
	}
	const blocks: Block[] = [];
	if (snap?.day) {
		blocks.push({
			type: "stats",
			items: [
				{ label: "Blocked, 24 h", value: n(snap.day.blocked) },
				{ label: "Checks to look at", value: needsLook(buildChecks(snap, connection).filter((c) => !hidden.includes(c.id))) },
			],
		});
	}
	const status = lastError ? ERROR_TEXT[lastError.kind]?.title ?? "Last refresh failed" : snap ? `Updated ${ago(snap.fetchedAt)}` : "First refresh pending";
	blocks.push(
		{ type: "context", text: `${connection.zoneName} · ${status}` },
		{
			type: "actions",
			elements: [
				{ type: "link", label: "Overview", target: { kind: "plugin-page", path: "/overview" }, appearance: "secondary" },
				{ type: "link", label: "Checks", target: { kind: "plugin-page", path: "/checks" }, appearance: "secondary" },
			],
		},
	);
	return { blocks };
}
