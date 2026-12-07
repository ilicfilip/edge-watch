/**
 * MCP tools: the same read-only data the admin pages show, as JSON for agents.
 * The site's MCP endpoint lists them only after an Admin enables Edge Watch's
 * tools and consents to this exact list. Both run as the calling user and need
 * plugins:read (Editor and up), like the admin pages.
 *
 * Pure shaping, no I/O: the routes in plugin.ts read the cache and call Cloudflare.
 */

import type { RayResult } from "./cf.js";
import { buildChecks, STATUS_LABEL } from "./checks.js";
import { actionText, CATEGORY_TEXT, type Category, categorize, isEditorRoute, isProbePath, ROUTE_TEXT, routeOf, sourceInfo, topN } from "./explain.js";
import type { SecurityEvent, Snapshot } from "./refresh.js";
import type { Connection } from "./state.js";

const w = (e: SecurityEvent) => e.weight ?? 1;

export function summaryJson(snap: Snapshot | null, connection: Connection | null, hidden: string[]) {
	if (!connection) return { connected: false, note: "Edge Watch isn't connected to Cloudflare yet. An administrator connects it in Edge Watch → Settings." };
	if (!snap) return { connected: true, domain: connection.zoneName, note: "No data yet: the first refresh hasn't finished." };

	const events = snap.events ?? [];
	const total = events.reduce((n, e) => n + w(e), 0);
	const byCat: Record<Category, number> = { editors: 0, probes: 0, exploits: 0, other: 0 };
	for (const e of events) byCat[categorize(e)] += w(e);
	const share = (n: number) => (total > 0 && n > 0 ? Math.max(1, Math.round((n / total) * 100)) : 0);

	const hiddenSet = new Set(hidden);
	const checks = buildChecks(snap, connection)
		.filter((c) => !hiddenSet.has(c.id))
		.map((c) => ({ id: c.id, status: STATUS_LABEL[c.status], title: c.title, meaning: c.meaning }));

	return {
		connected: true,
		domain: snap.zoneName,
		plan: connection.plan,
		dataFrom: snap.fetchedAt,
		last24h: snap.day ? { blocked: snap.day.blocked, challenged: snap.day.challenged, requests: snap.day.total } : null,
		last7days: snap.week ? { blocked: snap.week.blocked, challenged: snap.week.challenged, requests: snap.week.total } : null,
		blockedByKind: (Object.keys(byCat) as Category[])
			.filter((k) => byCat[k] > 0)
			.map((k) => ({ kind: CATEGORY_TEXT[k].label, sharePercent: share(byCat[k]), meaning: CATEGORY_TEXT[k].meaning })),
		topPaths: topN(events, (e) => e.path, 5, w).map((t) => ({ path: t.key, part: ROUTE_TEXT[routeOf(t.key)], sharePercent: share(t.count) })),
		checks,
		hiddenChecks: hidden.length,
		notes: [
			"Event shares come from Cloudflare's sampled security log; counts are exact.",
			...Object.entries(snap.gaps).map(([part, why]) => `${part}: ${why === "missing" ? "the token lacks this permission" : "Cloudflare didn't answer"}`),
		],
	};
}

export function rayJson(ray: string, r: RayResult) {
	const e = r.event;
	if (e) {
		const src = sourceInfo(e.source);
		return {
			ray,
			found: true,
			blocked: true,
			what: `${actionText(e.action)} by ${src.name}.`,
			at: e.at,
			request: `${e.method} ${e.path}`.trim(),
			partOfSite: ROUTE_TEXT[routeOf(e.path)],
			country: e.country,
			rule: e.rule || null,
			advice: isEditorRoute(e.path)
				? `A request to the EmDash admin, login or API, so a mistake is likely. ${src.fix}`
				: isProbePath(e.path)
					? "This path belongs to software this site doesn't run, so it was most likely a scanner. Nothing to do."
					: src.fix,
		};
	}
	const q = r.request;
	if (q) {
		return {
			ray,
			found: true,
			blocked: false,
			at: q.at,
			request: `${q.method} ${q.path}`.trim(),
			partOfSite: ROUTE_TEXT[routeOf(q.path)],
			country: q.country,
			status: q.status,
			advice: "Cloudflare's security features didn't block this request. If it failed, the cause is elsewhere (the site, the host or the browser).",
		};
	}
	return {
		ray,
		found: false,
		advice: "No record. Cloudflare samples requests on this plan, so some can't be looked up; it may also be older than 30 days or from another domain. Ask for a new Ray ID if the problem repeats.",
	};
}
