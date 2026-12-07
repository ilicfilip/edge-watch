import { describe, expect, it } from "vitest";

import manifest from "../dist/manifest.json";
import plugin from "../src/plugin.js";

describe("manifest", () => {
	it("gives the cron refresh more than the host's 5 s default, within the sandbox's 30 s wall time", () => {
		const cron = plugin.hooks?.cron as { timeout?: number } | undefined;
		expect(cron?.timeout).toBeGreaterThan(5_000);
		expect(cron?.timeout).toBeLessThan(30_000);
		expect(manifest.hooks).toContainEqual({ name: "cron", timeout: cron?.timeout });
	});

	it("only talks to api.cloudflare.com", () => {
		expect(manifest.allowedHosts).toEqual(["api.cloudflare.com"]);
		expect(manifest.capabilities).toEqual(["network:request"]);
	});
});
