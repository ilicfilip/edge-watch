/** Cloudflare API response shapes recorded from the M0 spike (Free zone), trimmed. */

export const API = "https://api.cloudflare.com/client/v4";
export const ZONE_ID = "0123456789abcdef0123456789abcdef";
export const TOKEN = "cfut_" + "a".repeat(48);

export const json = (body: unknown, status = 200) =>
	new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

export const ok = (result: unknown) => json({ success: true, errors: [], result });

export const zonesFree = (names = ["suncevatrpeza.com"]) =>
	ok(names.map((name, i) => ({ id: i === 0 ? ZONE_ID : `zone${i}`, name, plan: { legacy_id: "free" }, account: { id: "acc1" } })));

export const invalidToken = () => json({ success: false, errors: [{ code: 1000, message: "Invalid API Token" }], result: null }, 401);
export const forbidden = () => json({ success: false, errors: [{ code: 10000, message: "Authentication error" }], result: null }, 403);

export const gqlZoneTag = () => json({ data: { viewer: { zones: [{ zoneTag: ZONE_ID }] } }, errors: null });

export const gqlSnapshot = () =>
	json({
		data: {
			viewer: {
				zones: [
					{
						day: [
							{ count: 5000, dimensions: { securityAction: "unknown" } },
							{ count: 31, dimensions: { securityAction: "block" } },
							{ count: 4, dimensions: { securityAction: "managed_challenge" } },
						],
						week: [
							{ count: 38226, dimensions: { securityAction: "unknown" } },
							{ count: 230, dimensions: { securityAction: "block" } },
						],
						events: [
							{
								rayName: "a664123a9f520881",
								datetime: "2026-12-07T14:02:59Z",
								action: "block",
								source: "bic",
								ruleId: "bic",
								description: "",
								clientRequestHTTPMethodName: "GET",
								clientRequestPath: "/.git/HEAD",
								clientCountryName: "TW",
								sampleInterval: 1,
							},
							{
								rayName: "a6640000000000aa",
								datetime: "2026-12-07T10:00:00Z",
								action: "block",
								source: "firewallManaged",
								ruleId: "9ce4e284",
								description: "Wordpress - Broken Access Control, File Inclusion",
								clientRequestHTTPMethodName: "GET",
								clientRequestPath: "/wp-config.php",
								clientCountryName: "BE",
							},
						],
					},
				],
			},
		},
		errors: null,
	});

export const insights = () =>
	ok({
		count: 4,
		page: 1,
		per_page: 50,
		issues: [
			{ issue_class: "manage_bot_fight_mode", issue_type: "configuration_suggestion", severity: "Moderate", subject: "suncevatrpeza.com", since: "2026-04-23T23:21:06Z" },
			{ issue_class: "security_txt_not_enabled", issue_type: "configuration_suggestion", severity: "Low", subject: "suncevatrpeza.com", since: "2026-04-10T22:24:21Z" },
			{
				issue_class: "spf_record_too_many_lookups",
				issue_type: "email_security",
				severity: "Low",
				subject: "suncevatrpeza.com",
				since: "2026-04-10T22:24:21Z",
				resolve_text: "",
				payload: { offending_text: "include:suncevatrpeza.com include:suncevatrpeza.com" },
			},
			{ issue_class: "brand_new_finding", issue_type: "configuration_suggestion", severity: "Moderate", subject: "suncevatrpeza.com", since: "2026-12-01T00:00:00Z", resolve_text: "Turn on the new thing. It helps a lot." },
		],
	});

export const zoneSettings = () =>
	ok([
		{ id: "ssl", value: "strict" },
		{ id: "min_tls_version", value: "1.0" },
		{ id: "always_use_https", value: "on" },
		{ id: "security_header", value: { strict_transport_security: { enabled: false } } },
		{ id: "cache_level", value: "aggressive" },
	]);

/** A valid EMDASH_ENCRYPTION_KEY for tests. */
export function testEncryptionKey(): string {
	const bytes = crypto.getRandomValues(new Uint8Array(32));
	const b64 = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
	return "emdash_enc_v1_" + b64;
}

export const rayHit = (path = "/wp-config.php", source = "firewallManaged", rule = "Wordpress - Broken Access Control, File Inclusion") =>
	json({
		data: {
			viewer: {
				zones: [
					{
						fe: [{ datetime: "2026-12-07T14:02:59Z", action: "block", source, ruleId: "9ce4", description: rule, clientRequestHTTPMethodName: "GET", clientRequestPath: path, clientCountryName: "BE" }],
						hr: [{ datetime: "2026-12-07T14:02:59Z", securityAction: "block", securitySource: source, edgeResponseStatus: 403, clientRequestHTTPMethodName: "GET", clientRequestPath: path, clientCountryName: "BE" }],
					},
				],
			},
		},
		errors: null,
	});

export const rayMiss = () => json({ data: { viewer: { zones: [{ fe: [], hr: [] }] } }, errors: null });

export const rayNotBlocked = (status = 502) =>
	json({
		data: {
			viewer: {
				zones: [
					{
						fe: [],
						hr: [{ datetime: "2026-12-07T14:02:59Z", securityAction: "unknown", securitySource: "", edgeResponseStatus: status, clientRequestHTTPMethodName: "POST", clientRequestPath: "/_emdash/api/content/posts", clientCountryName: "SI" }],
					},
				],
			},
		},
		errors: null,
	});

/** Phase entrypoint that doesn't exist yet: Cloudflare's way of saying "no custom rules". */
export const noCustomRules = () => json({ success: false, errors: [{ code: 10003, message: "could not find entrypoint ruleset" }], result: null }, 404);

export const customRules = (expression = '(http.request.uri.path contains "/_emdash/api/media")') =>
	ok({ rules: [{ expression, action: "skip", enabled: true }] });

export const botSettings = (ai = "disabled") => ok({ fight_mode: false, ai_bots_protection: ai, is_robots_txt_managed: false });
