import { describe, expect, it } from "vitest";

import { summaryJson } from "../src/mcp.js";
import type { SecurityEvent, Snapshot } from "../src/refresh.js";
import type { Connection } from "../src/state.js";

const conn = { zoneId: "z", zoneName: "example.com", plan: "free", accountId: "a", how: "only", areas: {}, checkedAt: "" } as unknown as Connection;
const ev = (path: string, weight: number): SecurityEvent => ({ ray: "r", at: "", action: "block", source: "firewallManaged", rule: "", method: "GET", path, country: "BE", weight });
const snap = (events: SecurityEvent[]): Snapshot => ({
	fetchedAt: "2026-12-07T00:00:00Z",
	zoneName: "example.com",
	day: null,
	week: null,
	events,
	insights: null,
	settings: null,
	rules: null,
	bots: null,
	gaps: {},
});

describe("summaryJson", () => {
	it("weights sampled events and never rounds a present kind down to 0%", () => {
		const d = summaryJson(snap([ev("/wp-login.php", 999), ev("/some-page", 1)]), conn, []);
		const kinds = Object.fromEntries((("blockedByKind" in d && d.blockedByKind) || []).map((k) => [k.kind, k.sharePercent]));
		expect(Object.values(kinds)).toContain(100);
		expect(Object.values(kinds)).toContain(1);
		expect(Object.values(kinds)).not.toContain(0);
	});

	it("reports missing parts instead of failing", () => {
		const s = snap([]);
		s.gaps = { insights: "missing" };
		const d = summaryJson(s, conn, []);
		expect(("notes" in d && d.notes?.join(" ")) || "").toContain("insights: the token lacks this permission");
	});
});
