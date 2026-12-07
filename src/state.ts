import type { PluginContext } from "emdash/plugin";

import type { Area, AreaStatus, Zone } from "./cf.js";
import type { Snapshot } from "./refresh.js";

/** KV keys. Settings hold only the encrypted token and the refresh interval. */
export const K = {
	connection: "state:connection",
	pending: "state:pending",
	lastError: "state:lastError",
	snapshot: "cache:snapshot",
	/** Check ids an Admin chose to hide on this site. Kept on Disconnect: it is a site preference. */
	hidden: "state:hiddenChecks",
} as const;

export interface Connection {
	zoneId: string;
	zoneName: string;
	plan: string;
	accountId: string;
	/** "detected" from the site URL, the "only" zone the token sees, or "chosen" by the admin. */
	how: "detected" | "only" | "chosen";
	areas: Record<Area, AreaStatus>;
	checkedAt: string;
	/** Revision of the apiToken setting these checks were made with. */
	tokenRev: string;
}

/** Token saved, but the site's domain is not among the token's zones: admin must choose. */
export interface Pending {
	zones: Zone[];
	tokenRev: string;
}

export interface LastError {
	kind: string;
	at: string;
}

export async function getToken(ctx: PluginContext): Promise<{ token: string; rev: string } | null> {
	const v = await ctx.settings.getVersioned<string>("apiToken");
	if (!v || typeof v.value !== "string" || v.value === "") return null;
	return { token: v.value, rev: v.revision };
}

export const DEFAULT_REFRESH = 15;

export function cronExpr(minutes: number): string {
	if (minutes >= 60) return "0 * * * *";
	return `*/${minutes} * * * *`;
}

export type { Snapshot };
