import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { createPluginRuntimeTestHost, type PluginRuntimeTestHost } from "@emdash-cms/plugin-test";
import { validateBlockResponse } from "@emdash-cms/blocks/server";

import {
	API,
	botSettings,
	customRules,
	noCustomRules,
	forbidden,
	gqlSnapshot,
	gqlZoneTag,
	insights,
	invalidToken,
	ok,
	rayHit,
	rayMiss,
	rayNotBlocked,
	testEncryptionKey,
	TOKEN,
	ZONE_ID,
	zoneSettings,
	zonesFree,
} from "./fixtures.js";

const env = (globalThis as unknown as { process: { env: Record<string, string | undefined> } }).process.env;
const ADMIN = { id: "u1", email: "admin@example.com", name: "Admin", role: 50, createdAt: "2026-01-01T00:00:00Z" };
const EDITOR = { id: "u2", email: "editor@example.com", name: "Editor", role: 40, createdAt: "2026-01-01T00:00:00Z" };
const AUTHOR = { id: "u3", email: "author@example.com", name: "Author", role: 30, createdAt: "2026-01-01T00:00:00Z" };

let host: PluginRuntimeTestHost | undefined;

beforeEach(() => {
	env.EMDASH_ENCRYPTION_KEY = testEncryptionKey();
});

afterEach(async () => {
	await host?.dispose();
	host = undefined;
	delete env.EMDASH_ENCRYPTION_KEY;
});

async function makeHost(url = "https://suncevatrpeza.com") {
	host = await createPluginRuntimeTestHost({ site: { url, name: "Test" } });
	return host;
}

/** Queue the 5 area checks (all OK) and one full refresh. */
async function queueConnectOk(h: PluginRuntimeTestHost) {
	await h.http.respond(`${API}/zones?per_page=50&status=active`, zonesFree());
	await h.http.respond(`${API}/graphql`, gqlZoneTag());
	await h.http.respond(`${API}/zones/${ZONE_ID}/security-center/insights?per_page=1`, insights());
	await h.http.respond(`${API}/zones/${ZONE_ID}/settings/ssl`, ok({ id: "ssl", value: "strict" }));
	await h.http.respond(`${API}/zones/${ZONE_ID}/rulesets`, ok([]));
	await h.http.respond(`${API}/zones/${ZONE_ID}/bot_management`, ok({ fight_mode: false }));
	await queueRefresh(h);
}

async function queueRefresh(h: PluginRuntimeTestHost, rules?: Response) {
	await h.http.respond(`${API}/graphql`, gqlSnapshot());
	await h.http.respond(`${API}/zones/${ZONE_ID}/security-center/insights?dismissed=false&per_page=50`, insights());
	await h.http.respond(`${API}/zones/${ZONE_ID}/settings`, zoneSettings());
	await h.http.respond(`${API}/zones/${ZONE_ID}/rulesets/phases/http_request_firewall_custom/entrypoint`, rules ?? noCustomRules());
	await h.http.respond(`${API}/zones/${ZONE_ID}/bot_management`, botSettings());
}

function text(res: unknown): string {
	return JSON.stringify(res);
}

function assertValid(res: unknown) {
	const v = validateBlockResponse(res, {} as never) as { valid?: boolean; errors?: unknown[] };
	expect(v.errors ?? []).toEqual([]);
}

describe("settings: connect flow", () => {
	it("shows the token link and form when not connected", async () => {
		const h = await makeHost();
		const res = await h.admin.loadPage("/settings", { user: ADMIN });
		assertValid(res);
		expect(text(res)).toContain("permissionGroupKeys");
		expect(text(res)).toContain("zone_security_center_insights");
		// least privilege: verified 2026-12-07 that these aren't needed
		expect(text(res)).not.toContain("ssl_and_certificates");
		expect(text(res)).not.toContain("firewall_services");
		expect(text(res)).toContain("Specific zone");
	});

	it("rejects text that is not a token without any network call", async () => {
		const h = await makeHost();
		const res = await h.admin.submit("/settings", "connect", { apiToken: "! ~/Projects/something > file" }, { user: ADMIN });
		expect(text(res)).toContain("doesn't look like a Cloudflare API token");
		expect(h.http.requests()).toHaveLength(0);
		expect(await h.inspect.settings.raw("apiToken")).toBeNull();
	});

	it("does not save a token Cloudflare rejects", async () => {
		const h = await makeHost();
		await h.http.respond(`${API}/zones?per_page=50&status=active`, invalidToken());
		const res = await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		expect(text(res)).toContain("didn't accept this token");
		expect(await h.inspect.settings.raw("apiToken")).toBeNull();
	});

	it("connects, detects the zone from the site URL, stores the token encrypted and fills the cache", async () => {
		const h = await makeHost("https://www.suncevatrpeza.com");
		await queueConnectOk(h);
		const res = await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		assertValid(res);
		expect(res.toast?.message).toBe("Connected to suncevatrpeza.com");
		expect(text(res)).toContain("found from the site address");
		expect(text(res)).not.toContain(TOKEN);

		const raw = await h.inspect.settings.raw("apiToken");
		expect(raw).not.toBeNull();
		expect(JSON.stringify(raw)).not.toContain(TOKEN);

		// Every request went to api.cloudflare.com with the bearer token
		for (const r of h.http.requests()) {
			expect(r.url.startsWith(API)).toBe(true);
			expect(r.headers.authorization).toBe(`Bearer ${TOKEN}`);
		}

		const tasks = await h.inspect.scheduledTasks();
		expect(JSON.stringify(tasks)).toContain("*/15 * * * *");

		const overview = await h.admin.loadPage("/overview", { user: ADMIN });
		assertValid(overview);
		expect(text(overview)).toContain('"value":"31"');
		expect(text(overview)).toContain('"value":"230"');
	});

	it("asks which domain to use when the site URL matches none of the token's zones", async () => {
		const h = await makeHost("http://localhost:4321");
		await h.http.respond(`${API}/zones?per_page=50&status=active`, zonesFree(["suncevatrpeza.com", "ilic.sh"]));
		const res = await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		expect(text(res)).toContain("Choose your domain");
		expect(text(res)).toContain("ilic.sh");

		await h.http.respond(`${API}/graphql`, gqlZoneTag());
		await h.http.respond(`${API}/zones/${ZONE_ID}/security-center/insights?per_page=1`, insights());
		await h.http.respond(`${API}/zones/${ZONE_ID}/settings/ssl`, ok({}));
		await h.http.respond(`${API}/zones/${ZONE_ID}/rulesets`, ok([]));
		await h.http.respond(`${API}/zones/${ZONE_ID}/bot_management`, ok({}));
		await queueRefresh(h);
		const chosen = await h.admin.submit("/settings", "choose_zone", { zoneId: ZONE_ID }, { user: ADMIN });
		expect(chosen.toast?.message).toBe("Connected to suncevatrpeza.com");
		expect(text(chosen)).toContain("chosen by you");
	});

	it("uses the token's only domain when the site URL doesn't match it (e.g. a local site)", async () => {
		const h = await makeHost("http://localhost:4321");
		await queueConnectOk(h);
		const res = await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		expect(res.toast?.message).toBe("Connected to suncevatrpeza.com");
		expect(text(res)).toContain("the only domain this token can see");
	});

	it("lists a missing permission with the name to add in Cloudflare", async () => {
		const h = await makeHost();
		await h.http.respond(`${API}/zones?per_page=50&status=active`, zonesFree());
		await h.http.respond(`${API}/graphql`, gqlZoneTag());
		await h.http.respond(`${API}/zones/${ZONE_ID}/security-center/insights?per_page=1`, forbidden());
		await h.http.respond(`${API}/zones/${ZONE_ID}/settings/ssl`, ok({}));
		await h.http.respond(`${API}/zones/${ZONE_ID}/rulesets`, ok([]));
		await h.http.respond(`${API}/zones/${ZONE_ID}/bot_management`, ok({}));
		await h.http.respond(`${API}/graphql`, gqlSnapshot());
		await h.http.respond(`${API}/zones/${ZONE_ID}/security-center/insights?dismissed=false&per_page=50`, forbidden());
		await h.http.respond(`${API}/zones/${ZONE_ID}/settings`, zoneSettings());
		const res = await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		expect(text(res)).toContain("Missing permission");
		expect(text(res)).toContain("add: Security Center Insights Read");
	});

	it("explains a missing EMDASH_ENCRYPTION_KEY and saves nothing", async () => {
		delete env.EMDASH_ENCRYPTION_KEY;
		const h = await makeHost();
		await h.http.respond(`${API}/zones?per_page=50&status=active`, zonesFree());
		const res = await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		expect(text(res)).toContain("EMDASH_ENCRYPTION_KEY");
		expect(await h.inspect.settings.raw("apiToken")).toBeNull();
	});

	it("disconnect removes token, state and cache", async () => {
		const h = await makeHost();
		await queueConnectOk(h);
		await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		const res = await h.admin.act("/settings", "disconnect", { user: ADMIN });
		expect(res.toast?.type).toBe("info");
		expect(await h.inspect.settings.raw("apiToken")).toBeNull();
		expect(await h.inspect.kv.get("cache:snapshot")).toBeNull();
		expect(text(await h.admin.loadPage("/overview", { user: ADMIN }))).toContain("Not connected yet");
	});
});

describe("refresh", () => {
	it("marks the token as revoked when Cloudflare starts rejecting it", async () => {
		const h = await makeHost();
		await queueConnectOk(h);
		await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		await h.http.respond(`${API}/graphql`, invalidToken());
		await h.transport.invokeHook("cron", { name: "refresh", scheduledAt: new Date().toISOString() });
		const overview = await h.admin.loadPage("/overview", { user: ADMIN });
		expect(text(overview)).toContain("The saved token stopped working");
		// old numbers stay visible
		expect(text(overview)).toContain('"value":"31"');
	});

	it("widget reads only the cache (no HTTP)", async () => {
		const h = await makeHost();
		await queueConnectOk(h);
		await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		h.http.clear();
		const w = await h.admin.loadWidget("summary", { user: ADMIN });
		assertValid(w);
		expect(h.http.requests()).toHaveLength(0);
		expect(text(w)).toContain("Blocked, 24 h");
		// 2 "Needs a look": the SPF finding and the unknown Moderate one; Optional ones don't count
		expect(text(w)).toContain('"value":2');
		expect(text(w)).toContain("/checks");
	});
});

describe("overview: why was this blocked", () => {
	async function connected(url = "https://suncevatrpeza.com") {
		const h = await makeHost(url);
		await queueConnectOk(h);
		await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		h.http.clear();
		return h;
	}

	it("shows kinds and top lists from the cached sample", async () => {
		const h = await connected();
		const res = await h.admin.loadPage("/overview", { user: ADMIN });
		assertValid(res);
		const t = text(res);
		expect(t).toContain("Probes for software this site doesn't run");
		expect(t).toContain("/wp-config.php");
		expect(t).toContain("Taiwan");
		expect(t).not.toContain("to the EmDash admin, login or API in the last 7 days");
		expect(h.http.requests()).toHaveLength(0);
	});

	it("explains a blocked scanner probe in plain language", async () => {
		const h = await connected();
		await h.http.respond(`${API}/graphql`, rayHit());
		const res = await h.admin.submit("/overview", "lookup_ray", { ray: "Ray ID: a664123a9f520881-LJU" }, { user: ADMIN });
		assertValid(res);
		const t = text(res);
		expect(t).toContain("Blocked by Cloudflare Managed Rules");
		expect(t).toContain("most likely a scanner");
		expect(t).toContain("Belgium");
		expect(t).toContain("/security/events");
		// the ray filter was sent
		const body = new TextDecoder().decode(h.http.requests()[0]!.body);
		expect(body).toContain("a664123a9f520881");
	});

	it("flags a block on an EmDash route as a likely mistake with the fix", async () => {
		const h = await connected();
		await h.http.respond(`${API}/graphql`, rayHit("/_emdash/api/media/upload", "firewallManaged", "OWASP - Anomaly score"));
		const res = await h.admin.submit("/overview", "lookup_ray", { ray: "a664123a9f520881" }, { user: ADMIN });
		const t = text(res);
		expect(t).toContain("This was a request to the EmDash admin, login or API");
		expect(t).toContain("skips the managed rules for this path");
		expect(t).toContain("Media uploads");
	});

	it("searches older windows before giving up, and explains sampling", async () => {
		const h = await connected();
		await h.http.respond(`${API}/graphql`, rayMiss());
		await h.http.respond(`${API}/graphql`, rayMiss());
		await h.http.respond(`${API}/graphql`, rayMiss());
		const res = await h.admin.submit("/overview", "lookup_ray", { ray: "a664123a9f520881" }, { user: ADMIN });
		expect(h.http.requests()).toHaveLength(3);
		expect(text(res)).toContain("No record of Ray ID a664123a9f520881");
		expect(text(res)).toContain("keeps a sample");
	});

	it("says when Cloudflare didn't block the request at all", async () => {
		const h = await connected();
		await h.http.respond(`${API}/graphql`, rayNotBlocked(502));
		const res = await h.admin.submit("/overview", "lookup_ray", { ray: "a664123a9f520881" }, { user: ADMIN });
		expect(text(res)).toContain("Cloudflare didn't block this request");
		expect(text(res)).toContain("not from a security rule");
	});

	it("rejects input that isn't a Ray ID without calling Cloudflare", async () => {
		const h = await connected();
		const res = await h.admin.submit("/overview", "lookup_ray", { ray: "sorry you have been blocked" }, { user: ADMIN });
		expect(text(res)).toContain("doesn't look like a Ray ID");
		expect(h.http.requests()).toHaveLength(0);
	});
});

describe("checks", () => {
	async function connected(rules?: Response) {
		const h = await makeHost();
		await h.http.respond(`${API}/zones?per_page=50&status=active`, zonesFree());
		await h.http.respond(`${API}/graphql`, gqlZoneTag());
		await h.http.respond(`${API}/zones/${ZONE_ID}/security-center/insights?per_page=1`, insights());
		await h.http.respond(`${API}/zones/${ZONE_ID}/settings/ssl`, ok({ id: "ssl", value: "strict" }));
		await h.http.respond(`${API}/zones/${ZONE_ID}/rulesets`, ok([]));
		await h.http.respond(`${API}/zones/${ZONE_ID}/bot_management`, ok({ fight_mode: false }));
		await queueRefresh(h, rules);
		await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		h.http.clear();
		return h;
	}

	it("lists findings in our own words, needs-a-look first, passing in a closed accordion", async () => {
		const h = await connected();
		const res = await h.admin.loadPage("/checks", { user: ADMIN });
		assertValid(res);
		const t = text(res);
		expect(t).toContain("2 things need a look");
		expect(t).toContain("Your SPF email record needs too many lookups");
		expect(t).toContain("include:suncevatrpeza.com."); // deduped offending text
		expect(t).toContain("Brand new finding"); // unknown class: humanized
		expect(t).toContain("Turn on the new thing."); // Cloudflare's first sentence
		expect(t).not.toContain("It helps a lot");
		expect(t).toContain("Bot Fight Mode is off");
		expect(t).toContain("HSTS is off");
		expect(t).toContain("Oldest TLS version allowed: 1.0");
		expect(t).toContain('"type":"accordion"');
		expect(t).toContain("Encryption to your server: Full (strict)");
		expect(t).toContain("No custom rule for EmDash paths");
		expect(t).toContain("AI crawlers are allowed");
		expect(t).toContain("https://dash.cloudflare.com/acc1/suncevatrpeza.com/dns/records");
		// order: the first status badge is "Needs a look"
		expect(t.indexOf("Needs a look")).toBeLessThan(t.indexOf('"status":"Optional"'));
		expect(h.http.requests()).toHaveLength(0);
	});

	it("notices a custom rule for EmDash paths", async () => {
		const h = await connected(customRules());
		const t = text(await h.admin.loadPage("/checks", { user: ADMIN }));
		expect(t).toContain("A custom rule covers EmDash paths");
	});
});

describe("roles", () => {
	it("lets Editors use the widget, Overview, Checks and Ray lookup", async () => {
		const h = await makeHost();
		await queueConnectOk(h);
		await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		h.http.clear();

		const w = await h.admin.loadWidget("summary", { user: EDITOR });
		expect(text(w)).toContain("Blocked, 24 h");

		const o = await h.admin.loadPage("/overview", { user: EDITOR });
		assertValid(o);
		expect(text(o)).toContain("Look up");
		expect(text(o)).not.toContain("refresh_now");
		expect(text(o)).not.toContain('"path":"/settings"');

		expect(text(await h.admin.loadPage("/checks", { user: EDITOR }))).toContain("Checks · suncevatrpeza.com");

		await h.http.respond(`${API}/graphql`, rayHit());
		const r = await h.admin.submit("/overview", "lookup_ray", { ray: "a664123a9f520881" }, { user: EDITOR });
		expect(text(r)).toContain("Blocked by Cloudflare Managed Rules");
	});

	it("keeps token, zone and refresh changes Admin-only, enforced on the server", async () => {
		const h = await makeHost();
		await queueConnectOk(h);
		await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		h.http.clear();

		const s = await h.admin.loadPage("/settings", { user: EDITOR });
		expect(text(s)).toContain("Only administrators can change these settings");
		expect(text(s)).not.toContain("apiToken");

		const d = await h.admin.act("/settings", "disconnect", { user: EDITOR });
		expect(text(d)).toContain("Only administrators");
		expect(await h.inspect.kv.get("state:connection")).toBeTruthy();

		const c = await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: EDITOR });
		expect(text(c)).toContain("Only administrators");

		await h.admin.act("/overview", "refresh_now", { user: EDITOR });
		expect(h.http.requests()).toHaveLength(0);
	});

	it("is closed to Authors (host enforces plugins:read)", async () => {
		const h = await makeHost();
		let denied = false;
		try {
			const res = await h.admin.loadWidget("summary", { user: AUTHOR });
			denied = /403|forbidden|permission/i.test(text(res));
		} catch (e) {
			denied = /403|forbidden|permission/i.test(String(e));
		}
		expect(denied).toBe(true);
	});
});

describe("hiding checks", () => {
	async function connected() {
		const h = await makeHost();
		await queueConnectOk(h);
		await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		h.http.clear();
		return h;
	}

	it("lets an Admin hide a check, which then stops counting in the widget, and show it again", async () => {
		const h = await connected();
		const before = text(await h.admin.loadPage("/checks", { user: ADMIN }));
		expect(before).toContain('"action_id":"hide_check"');
		expect(text(await h.admin.loadWidget("summary", { user: ADMIN }))).toContain('"value":2');

		const res = await h.admin.act("/checks", "hide_check", { user: ADMIN, value: "cf:spf_record_too_many_lookups" });
		assertValid(res);
		const t = text(res);
		expect(t).toContain("Hidden on this site (1)");
		expect(t).toContain("One thing needs a look");
		expect(t).toContain('"action_id":"unhide_check"');
		expect(await h.inspect.kv.get("state:hiddenChecks")).toEqual(["cf:spf_record_too_many_lookups"]);
		expect(text(await h.admin.loadWidget("summary", { user: ADMIN }))).toContain('"value":1');

		const back = text(await h.admin.act("/checks", "unhide_check", { user: ADMIN, value: "cf:spf_record_too_many_lookups" }));
		expect(back).not.toContain("Hidden on this site");
		expect(back).toContain("2 things need a look");
		expect(h.http.requests()).toHaveLength(0);
	});

	it("keeps hidden checks across Disconnect (a site preference)", async () => {
		const h = await connected();
		await h.admin.act("/checks", "hide_check", { user: ADMIN, value: "hsts" });
		await h.admin.act("/settings", "disconnect", { user: ADMIN });
		expect(await h.inspect.kv.get("state:hiddenChecks")).toEqual(["hsts"]);
	});

	it("ignores ids that aren't check ids", async () => {
		const h = await connected();
		await h.admin.act("/checks", "hide_check", { user: ADMIN, value: "<script>" });
		await h.admin.act("/checks", "hide_check", { user: ADMIN, value: { evil: true } });
		expect(await h.inspect.kv.get("state:hiddenChecks")).toBeFalsy();
	});

	it("doesn't let Editors hide or show checks", async () => {
		const h = await connected();
		const page = text(await h.admin.loadPage("/checks", { user: EDITOR }));
		expect(page).not.toContain("hide_check");
		await h.admin.act("/checks", "hide_check", { user: EDITOR, value: "hsts" });
		expect(await h.inspect.kv.get("state:hiddenChecks")).toBeFalsy();
		await h.admin.act("/checks", "hide_check", { user: ADMIN, value: "hsts" });
		const ed = text(await h.admin.loadPage("/checks", { user: EDITOR }));
		expect(ed).toContain("Hidden on this site (1)");
		expect(ed).not.toContain("unhide_check");
	});
});

describe("MCP tools", () => {
	async function call(h: PluginRuntimeTestHost, route: string, body: unknown, user = EDITOR) {
		const res = await h.actions.routes.request(route, { method: "POST", body, user, headers: { "X-EmDash-Request": "1" } });
		const json = (await res.json()) as Record<string, any>;
		return { status: res.status, data: (json.data ?? json) as Record<string, any> };
	}

	it("security_summary says when Edge Watch isn't connected", async () => {
		const h = await makeHost();
		const r = await call(h, "summary", {});
		expect(r.status).toBe(200);
		expect(r.data.connected).toBe(false);
	});

	it("security_summary returns counts, kinds and visible checks from the cache only", async () => {
		const h = await makeHost();
		await queueConnectOk(h);
		await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		await h.admin.act("/checks", "hide_check", { user: ADMIN, value: "hsts" });
		h.http.clear();
		const r = await call(h, "summary", {});
		expect(r.data.domain).toBe("suncevatrpeza.com");
		expect(r.data.last7days.blocked).toBeGreaterThan(0);
		expect(r.data.blockedByKind.length).toBeGreaterThan(0);
		expect(r.data.checks.some((c: { id: string }) => c.id === "cf:spf_record_too_many_lookups")).toBe(true);
		expect(r.data.checks.some((c: { id: string }) => c.id === "hsts")).toBe(false);
		expect(r.data.hiddenChecks).toBe(1);
		expect(JSON.stringify(r.data)).not.toContain(TOKEN);
		expect(h.http.requests()).toHaveLength(0);
	});

	it("lookup_ray explains a blocked request and rejects non-Ray input without calling Cloudflare", async () => {
		const h = await makeHost();
		await queueConnectOk(h);
		await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		h.http.clear();
		const bad = await call(h, "ray", { rayId: "hello" });
		expect(bad.data.error).toBe("not_a_ray_id");
		expect(h.http.requests()).toHaveLength(0);

		await h.http.respond(`${API}/graphql`, rayHit());
		const r = await call(h, "ray", { rayId: "a664123a9f520881-LJU" });
		expect(r.data.found).toBe(true);
		expect(r.data.blocked).toBe(true);
		expect(r.data.what).toContain("Cloudflare Managed Rules");
		expect(r.data.advice).toContain("most likely a scanner");
	});

	it("lookup_ray says when Edge Watch isn't connected, without calling Cloudflare", async () => {
		const h = await makeHost();
		const r = await call(h, "ray", { rayId: "a664123a9f520881-LJU" });
		expect(r.data.error).toBe("not_connected");
		expect(h.http.requests()).toHaveLength(0);
	});

	it("lookup_ray reports a revoked token and a miss in plain words", async () => {
		const h = await makeHost();
		await queueConnectOk(h);
		await h.admin.submit("/settings", "connect", { apiToken: TOKEN }, { user: ADMIN });
		h.http.clear();
		await h.http.respond(`${API}/graphql`, invalidToken());
		expect((await call(h, "ray", { rayId: "a664123a9f520881" })).data.error).toBe("token_revoked");

		for (let i = 0; i < 3; i++) await h.http.respond(`${API}/graphql`, rayMiss());
		const miss = await call(h, "ray", { rayId: "a664123a9f520881" });
		expect(miss.data.found).toBe(false);
		expect(miss.data.advice).toContain("samples requests");
	});

	it("refuses Authors, like the admin pages", async () => {
		const h = await makeHost();
		const r = await call(h, "summary", {}, AUTHOR);
		expect(r.status).toBe(403);
	});
});
