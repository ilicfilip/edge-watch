/**
 * Plain-language explanations of Cloudflare security events for site owners.
 * Pure functions, no I/O. All user-facing strings for M2 live here or in ui.ts.
 */

export interface SourceInfo {
	name: string; // what Cloudflare feature did it
	fix: string; // what to do if the block was a mistake
}

const SOURCES: Record<string, SourceInfo> = {
	firewallmanaged: {
		name: "Cloudflare Managed Rules (Web Application Firewall)",
		fix: "If this was a real person or a tool you use, add a custom rule in Cloudflare (Security → Security rules) that skips the managed rules for this path, as narrow as you can make it.",
	},
	waf: {
		name: "Cloudflare Web Application Firewall",
		fix: "If this was a real person or a tool you use, add a skip rule for this path in Cloudflare's security rules.",
	},
	firewallcustom: {
		name: "One of your own custom rules",
		fix: "A rule you (or someone on your account) created did this. Check the rule in Cloudflare → Security → Security rules.",
	},
	firewallrules: {
		name: "One of your own firewall rules",
		fix: "A rule on your account did this. Check it in Cloudflare → Security → Security rules.",
	},
	ratelimit: {
		name: "A rate limiting rule",
		fix: "Too many requests came from one visitor in a short time. If a real tool needs more, raise the limit or exclude its path in the rule.",
	},
	bic: {
		name: "Browser Integrity Check",
		fix: "The request had missing or unusual browser headers, typical for scripts and scanners. If a service you rely on (uptime monitor, webhook) was blocked, turn the check off for that path with a Configuration Rule.",
	},
	securitylevel: {
		name: "Security Level (visitor IP reputation)",
		fix: "The visitor's IP has a poor reputation. If real visitors are affected, lower the Security Level in Cloudflare → Security → Settings.",
	},
	botfight: {
		name: "Bot Fight Mode",
		fix: "Bot Fight Mode can't be skipped for single paths. If it blocks a service you need, turn Bot Fight Mode off in Cloudflare → Security → Settings.",
	},
	botmanagement: {
		name: "Bot Management",
		fix: "Cloudflare scored this request as a bot. Review your bot settings if a service you need is affected.",
	},
	l7ddos: {
		name: "DDoS protection",
		fix: "Cloudflare treated this as part of an attack. Usually nothing to do; if real visitors were affected, contact Cloudflare support.",
	},
	asn: { name: "An IP Access rule (network)", fix: "An IP Access rule on your account blocks this network. Check Cloudflare → Security → Security rules → IP Access rules." },
	country: { name: "An IP Access rule (country)", fix: "An IP Access rule on your account blocks this country. Check Cloudflare → Security → Security rules → IP Access rules." },
	ip: { name: "An IP Access rule (IP address)", fix: "An IP Access rule on your account blocks this address. Check Cloudflare → Security → Security rules → IP Access rules." },
	iprange: { name: "An IP Access rule (IP range)", fix: "An IP Access rule on your account blocks this range. Check Cloudflare → Security → Security rules → IP Access rules." },
	uablock: { name: "A User Agent Blocking rule", fix: "A User Agent Blocking rule on your account matched this browser string." },
	zonelockdown: { name: "A Zone Lockdown rule", fix: "Zone Lockdown allows only listed IPs to this path." },
	hot: { name: "Hotlink Protection", fix: "Another site tried to embed your images. Usually nothing to do." },
	validation: { name: "Request validation", fix: "The request was malformed. Usually nothing to do." },
};

export function sourceInfo(source: string): SourceInfo {
	return (
		SOURCES[source.toLowerCase()] ?? {
			name: `Cloudflare security feature "${source}"`,
			fix: "Open the event in Cloudflare's Security Events to see the details.",
		}
	);
}

export function actionText(action: string): string {
	const a = action.toLowerCase();
	if (a === "block") return "Blocked";
	if (a === "managed_challenge" || a === "managedchallenge") return "Shown a challenge (managed)";
	if (a === "jschallenge" || a === "js_challenge") return "Shown a JavaScript challenge";
	if (a === "challenge") return "Shown a challenge";
	if (a.includes("solved") || a.includes("bypassed")) return "Challenge passed";
	if (a === "log") return "Logged only (not blocked)";
	if (a === "skip" || a === "allow") return "Allowed by a rule";
	if (a === "connectionclose" || a === "connection_close") return "Connection closed";
	return action;
}

/** Which part of an EmDash site a path belongs to. */
export type Route = "admin" | "login" | "media" | "api" | "preview" | "page";

export function routeOf(path: string): Route {
	const p = path.toLowerCase();
	if (p.startsWith("/_emdash/admin")) return "admin";
	if (p.startsWith("/_emdash/api/auth") || p.startsWith("/_emdash/api/setup")) return "login";
	if (p.startsWith("/_emdash/api/media")) return "media";
	if (p.startsWith("/_emdash/api") || p.startsWith("/_emdash/mcp") || p.startsWith("/_emdash/")) return "api";
	if (p.includes("_preview") || p.includes("preview=")) return "preview";
	return "page";
}

export const ROUTE_TEXT: Record<Route, string> = {
	admin: "EmDash admin",
	login: "Login and setup",
	media: "Media uploads",
	api: "EmDash API",
	preview: "Preview",
	page: "Public page",
};

export function isEditorRoute(path: string): boolean {
	const r = routeOf(path);
	return r !== "page";
}

/**
 * Paths for software an EmDash site doesn't run: scanners looking for
 * WordPress, PHP apps, leaked config files and repositories.
 */
const PROBE = [
	/^\/wp-/i,
	/\/wp-(admin|login|content|includes|config|json)/i,
	/xmlrpc\.php/i,
	/\.php\d?(\b|$|\?)/i,
	/\/\.(git|env|svn|hg|aws|ssh|docker|vscode|idea|ds_store)/i,
	/\/(vendor|phpunit|cgi-bin|phpmyadmin|pma|adminer|boaform|actuator|solr|owa|hnap1|autodiscover)\b/i,
	/\.(bak|old|sql|swp|save|orig|tar|gz|zip|rar|7z)(\b|$|~)/i,
	/~$/,
	/\/(config|backup|db|database|dump)\.(json|yml|yaml|ini|xml)$/i,
];

export function isProbePath(path: string): boolean {
	return PROBE.some((re) => re.test(path));
}

const EXPLOIT_RULE = /\b(CVE|RCE|remote code|injection|xss|sqli|traversal|file inclusion|log4j|deserializ)/i;

export type Category = "editors" | "probes" | "exploits" | "other";

/** One bucket per event; EmDash routes win, so false positives are never hidden. */
export function categorize(e: { path: string; rule: string }): Category {
	if (isEditorRoute(e.path)) return "editors";
	if (isProbePath(e.path)) return "probes";
	if (EXPLOIT_RULE.test(e.rule)) return "exploits";
	return "other";
}

export const CATEGORY_TEXT: Record<Category, { label: string; meaning: string }> = {
	editors: {
		label: "Requests to the EmDash admin, login or API",
		meaning: "These could be you or your editors. If someone saw “Sorry, you have been blocked”, look up their Ray ID below.",
	},
	probes: {
		label: "Probes for software this site doesn't run",
		meaning: "Scanners looking for WordPress, PHP files, backups or leaked config. Nothing to do.",
	},
	exploits: {
		label: "Known attack patterns",
		meaning: "Requests matching known exploits (CVEs, code injection). Blocked as intended.",
	},
	other: {
		label: "Other blocked requests to your pages",
		meaning: "Worth a glance if visitors report problems.",
	},
};

/** Extract a Ray ID from what a user pastes: "Ray ID: a664123a9f520881-LJU" → "a664123a9f520881". */
export function parseRayId(input: string): string | null {
	const m = input.toLowerCase().match(/\b([0-9a-f]{16})(?:-[a-z]{3})?\b/);
	return m ? m[1]! : null;
}

export function topN<T>(items: T[], key: (t: T) => string, n = 5, weight: (t: T) => number = () => 1): Array<{ key: string; count: number }> {
	const counts = new Map<string, number>();
	for (const it of items) {
		const k = key(it);
		if (k) counts.set(k, (counts.get(k) ?? 0) + weight(it));
	}
	return [...counts.entries()]
		.sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
		.slice(0, n)
		.map(([k, count]) => ({ key: k, count }));
}
