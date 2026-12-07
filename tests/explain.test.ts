import { describe, expect, it } from "vitest";

import { actionText, categorize, isProbePath, parseRayId, routeOf, sourceInfo, topN } from "../src/explain.js";

describe("parseRayId", () => {
	it("accepts what people paste from the block page", () => {
		expect(parseRayId("a664123a9f520881")).toBe("a664123a9f520881");
		expect(parseRayId("Ray ID: A664123A9F520881-LJU")).toBe("a664123a9f520881");
		expect(parseRayId("  a664123a9f520881-ams  ")).toBe("a664123a9f520881");
	});
	it("rejects other text", () => {
		expect(parseRayId("hello")).toBeNull();
		expect(parseRayId("a664123a9f52088")).toBeNull(); // 15 chars
		expect(parseRayId("")).toBeNull();
	});
});

describe("routeOf", () => {
	it("labels EmDash routes", () => {
		expect(routeOf("/_emdash/admin/content/posts")).toBe("admin");
		expect(routeOf("/_emdash/api/auth/passkey/verify")).toBe("login");
		expect(routeOf("/_emdash/api/media/upload")).toBe("media");
		expect(routeOf("/_emdash/api/content/posts")).toBe("api");
		expect(routeOf("/blog/hello")).toBe("page");
	});
});

describe("categorize", () => {
	it("puts EmDash routes first, even when the path also looks like a probe", () => {
		expect(categorize({ path: "/_emdash/api/media/upload.php", rule: "x" })).toBe("editors");
	});
	it("recognises scanner probes", () => {
		for (const p of ["/wp-config.php", "/wp-config.php~", "/wp-config.php.bak", "/.git/HEAD", "/.env", "/xmlrpc.php", "/vendor/phpunit/x", "/backup.sql"]) {
			expect(isProbePath(p), p).toBe(true);
			expect(categorize({ path: p, rule: "" })).toBe("probes");
		}
	});
	it("does not call normal pages probes", () => {
		for (const p of ["/", "/blog/how-to-php", "/about", "/images/photo.jpg", "/feed.xml"]) expect(isProbePath(p), p).toBe(false);
	});
	it("recognises exploit rules on normal paths", () => {
		expect(categorize({ path: "/", rule: "React - RCE - CVE:CVE-2025-55182" })).toBe("exploits");
		expect(categorize({ path: "/contact", rule: "" })).toBe("other");
	});
});

describe("plain language", () => {
	it("maps sources and actions", () => {
		expect(sourceInfo("firewallManaged").name).toContain("Managed Rules");
		expect(sourceInfo("bic").name).toBe("Browser Integrity Check");
		expect(sourceInfo("somethingNew").name).toContain("somethingNew");
		expect(actionText("block")).toBe("Blocked");
		expect(actionText("managed_challenge")).toContain("challenge");
	});
});

describe("topN", () => {
	it("weights and sorts", () => {
		const r = topN(
			[
				{ k: "a", w: 1 },
				{ k: "b", w: 10 },
				{ k: "a", w: 1 },
			],
			(x) => x.k,
			5,
			(x) => x.w,
		);
		expect(r).toEqual([
			{ key: "b", count: 10 },
			{ key: "a", count: 2 },
		]);
	});
});
