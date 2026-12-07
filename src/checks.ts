/**
 * Checks: Cloudflare's Security Insights findings in our own words, plus a few
 * settings checks and EmDash-specific ones. Pure, no I/O: input is the cached
 * snapshot. No score and no colours; four plain words for status.
 */

import type { Insight } from "./cf.js";
import { categorize } from "./explain.js";
import type { Snapshot } from "./refresh.js";

export type CheckStatus = "look" | "optional" | "ok" | "info";

export const STATUS_LABEL: Record<CheckStatus, string> = {
	look: "Needs a look",
	optional: "Optional",
	ok: "OK",
	info: "Info",
};

const ORDER: CheckStatus[] = ["look", "optional", "ok", "info"];

export interface Check {
	id: string;
	status: CheckStatus;
	title: string;
	meaning: string;
	/** Dashboard path after https://dash.cloudflare.com/{account}/{zone}, or a plugin page. */
	link?: { label: string; dash?: string; page?: string };
	from: "cloudflare" | "edge-watch";
}

interface ZoneRef {
	plan: string;
}

type InsightCopy = (i: Insight, z: ZoneRef) => Omit<Check, "id" | "from">;

/** Our copy per Cloudflare issue_class. Unknown classes fall back to Cloudflare's text. */
const INSIGHTS: Record<string, InsightCopy> = {
	manage_bot_fight_mode: () => ({
		status: "optional",
		title: "Bot Fight Mode is off",
		meaning:
			"Turning it on challenges known bots for free. It can't be skipped for single paths, so it may also block uptime monitors, webhooks or other tools you rely on.",
		link: { label: "Bot settings", dash: "/security/bots" },
	}),
	no_challenge_ai_bots: () => ({
		status: "optional",
		title: "AI Labyrinth is off",
		meaning: "When on, AI crawlers that ignore your rules get lost in generated decoy pages. A choice, not a fix.",
		link: { label: "Security settings", dash: "/security/settings" },
	}),
	security_txt_not_enabled: () => ({
		status: "optional",
		title: "No security.txt",
		meaning: "A security.txt file tells researchers how to report a problem with your site. Cloudflare can serve one for you.",
		link: { label: "Security settings", dash: "/security/settings" },
	}),
	polish_not_enabled: (_i, z) => ({
		status: z.plan === "free" ? "info" : "optional",
		title: "Image optimization (Polish) is off",
		meaning:
			z.plan === "free"
				? "A speed feature on paid plans, not a security issue. Nothing to do on the Free plan."
				: "A speed feature, not a security issue: Cloudflare can compress images for you.",
		link: { label: "Speed settings", dash: "/speed/optimization" },
	}),
	spf_record_too_many_lookups: (i) => ({
		status: "look",
		title: "Your SPF email record needs too many lookups",
		meaning: `Mail servers stop after 10 DNS lookups, so checks on email from your domain fail and it may land in spam.${
			i.detail ? ` Cloudflare points at: ${dedupeWords(i.detail)}.` : ""
		} A record that includes your own domain loops.`,
		link: { label: "DNS records", dash: "/dns/records" },
	}),
	spf_record_missing: () => ({
		status: "look",
		title: "No SPF email record",
		meaning: "Without SPF, anyone can send email that claims to come from your domain. If the domain sends no email, publish \"v=spf1 -all\".",
		link: { label: "DNS records", dash: "/dns/records" },
	}),
	dmarc_record_missing: () => ({
		status: "look",
		title: "No DMARC email record",
		meaning: "DMARC tells mail servers what to do with email that fails SPF/DKIM checks for your domain.",
		link: { label: "DNS records", dash: "/dns/records" },
	}),
};

function dedupeWords(s: string): string {
	return [...new Set(s.split(/\s+/).filter(Boolean))].join(" ").slice(0, 120);
}

function humanize(issueClass: string): string {
	const s = issueClass.replace(/_/g, " ").trim();
	return s ? s[0]!.toUpperCase() + s.slice(1) : "Cloudflare finding";
}

/** Settings our own checks cover; Insights about the same thing are dropped to avoid doubles. */
const COVERED = /always_use_https|hsts|min_tls|ssl_mode/;

function fromInsight(i: Insight, z: ZoneRef): Check {
	const copy = INSIGHTS[i.issueClass];
	if (copy) return { id: `cf:${i.issueClass}`, from: "cloudflare", ...copy(i, z) };
	const sev = i.severity.toLowerCase();
	return {
		id: `cf:${i.issueClass}`,
		from: "cloudflare",
		status: sev === "low" ? "optional" : "look",
		title: humanize(i.issueClass),
		meaning: firstSentence(i.resolveText) || "Cloudflare suggests a change. Open Security Insights for the details.",
		link: { label: "Security overview", dash: "/security" },
	};
}

function firstSentence(s: string): string {
	const t = s.replace(/\s+/g, " ").trim();
	const m = t.match(/^.{1,240}?[.!?](\s|$)/);
	return (m ? m[0] : t.slice(0, 240)).trim();
}

function settingsChecks(st: Record<string, unknown>): Check[] {
	const out: Check[] = [];
	const ssl = String(st.ssl ?? "");
	if (ssl) {
		const ok = ssl === "strict" || ssl === "origin_pull";
		out.push({
			id: "ssl",
			from: "edge-watch",
			status: ok ? "ok" : "look",
			title: ok ? "Encryption to your server: Full (strict)" : `Encryption to your server: ${sslName(ssl)}`,
			meaning: ok
				? "Cloudflare encrypts traffic to your server and checks its certificate."
				: ssl === "full"
					? "Traffic to your server is encrypted, but its certificate isn't checked. Choose Full (strict) if your host has a valid certificate. Sites on Cloudflare Workers can ignore this."
					: "Visitors see HTTPS, but traffic between Cloudflare and your server isn't encrypted. Choose Full (strict) if your host has a certificate. Sites on Cloudflare Workers can ignore this.",
			link: { label: "SSL/TLS", dash: "/ssl-tls/configuration" },
		});
	}
	const https = st.always_use_https;
	if (https === "on" || https === "off") {
		out.push({
			id: "always_https",
			from: "edge-watch",
			status: https === "on" ? "ok" : "look",
			title: https === "on" ? "Always Use HTTPS is on" : "Always Use HTTPS is off",
			meaning: https === "on" ? "Plain http:// links are redirected to https://." : "Visitors who type http:// stay on an unencrypted page. Turn it on.",
			link: { label: "Edge Certificates", dash: "/ssl-tls/edge-certificates" },
		});
	}
	const tls = String(st.min_tls_version ?? "");
	if (tls) {
		const old = tls === "1.0" || tls === "1.1";
		out.push({
			id: "min_tls",
			from: "edge-watch",
			status: old ? "optional" : "ok",
			title: `Oldest TLS version allowed: ${tls}`,
			meaning: old
				? "Browsers dropped TLS 1.0 and 1.1 years ago. Raising the minimum to 1.2 costs real visitors nothing."
				: "Outdated TLS versions are refused.",
			link: { label: "Edge Certificates", dash: "/ssl-tls/edge-certificates" },
		});
	}
	const hsts = (st.security_header as { strict_transport_security?: { enabled?: boolean } } | undefined)?.strict_transport_security;
	if (hsts) {
		out.push({
			id: "hsts",
			from: "edge-watch",
			status: hsts.enabled ? "ok" : "optional",
			title: hsts.enabled ? "HSTS is on" : "HSTS is off",
			meaning: hsts.enabled
				? "Browsers remember to use HTTPS for your site."
				: "HSTS makes browsers always use HTTPS for your site. Turn it on only when HTTPS works everywhere, subdomains included: it is hard to undo.",
			link: { label: "Edge Certificates", dash: "/ssl-tls/edge-certificates" },
		});
	}
	return out;
}

function sslName(v: string): string {
	return v === "full" ? "Full" : v === "flexible" ? "Flexible" : v === "off" ? "Off" : v;
}

function emdashChecks(snap: Snapshot): Check[] {
	const out: Check[] = [];
	if (snap.events) {
		const n = snap.events.filter((e) => categorize(e) === "editors").length;
		out.push({
			id: "emdash_blocks",
			from: "edge-watch",
			status: n > 0 ? "look" : "ok",
			title: n > 0 ? "Blocks on the EmDash admin, login or API" : "No blocks on the EmDash admin, login or API",
			meaning:
				n > 0
					? "Blocks there are often mistakes that stop you or your editors (uploads are a common case). Look them up on the Overview."
					: "In the last 7 days of Cloudflare's sampled log, nothing on EmDash's own paths was blocked.",
			link: { label: "Overview", page: "/overview" },
		});
	}
	if (snap.rules) {
		out.push({
			id: "emdash_rules",
			from: "edge-watch",
			status: "info",
			title: snap.rules.mentionsEmdash ? "A custom rule covers EmDash paths" : "No custom rule for EmDash paths",
			meaning: snap.rules.mentionsEmdash
				? "One of your security rules mentions /_emdash/. Check it still does what you meant."
				: "Not required: EmDash login uses passkeys. To add a layer, protect /_emdash/admin with Cloudflare Access or a challenge rule.",
			link: { label: "Security rules", dash: "/security/security-rules" },
		});
	}
	if (snap.bots && snap.bots.aiBots !== "unknown") {
		const blocking = snap.bots.aiBots === "block";
		out.push({
			id: "ai_crawlers",
			from: "edge-watch",
			status: "info",
			title: blocking ? "AI crawlers are blocked" : "AI crawlers are allowed",
			meaning: blocking
				? "Cloudflare blocks known AI crawlers. Your content won't be used for AI training or appear in some AI answers."
				: "Known AI crawlers can read your site. Blocking them is one switch in Cloudflare; it's a choice, not a fix.",
			link: { label: "Bot settings", dash: "/security/bots" },
		});
	}
	return out;
}

/** All checks for the snapshot, "Needs a look" first. */
export function buildChecks(snap: Snapshot, zone: ZoneRef): Check[] {
	const checks: Check[] = [
		...emdashChecks(snap),
		...(snap.settings ? settingsChecks(snap.settings) : []),
		...(snap.insights ?? []).filter((i) => !COVERED.test(i.issueClass)).map((i) => fromInsight(i, zone)),
	];
	return checks.sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status));
}

export function needsLook(checks: Check[]): number {
	return checks.filter((c) => c.status === "look").length;
}
