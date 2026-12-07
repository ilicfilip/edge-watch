**What Edge Watch reads.** With your read-only token, from `api.cloudflare.com` only: request counts, the sampled security event log (time, path, method, country, rule; never visitor IP addresses), Security Insights findings, HTTPS/TLS settings, bot settings, and how many custom rules you have (not their contents).

**Where data goes.** Nowhere else. Edge Watch talks to `api.cloudflare.com` only, enforced by its declared `allowedHosts`. There is no telemetry and no third-party service. The latest snapshot is cached in your site's own plugin storage.

**The token.** Stored as an EmDash secret setting, encrypted with your site's `EMDASH_ENCRYPTION_KEY`. It is never shown again after saving, and never written to logs, pages or the cache. **Disconnect** removes it from the site; delete it in Cloudflare too.

**Capabilities.** `network:request` to `api.cloudflare.com`. No content, media, user or comment access. The MCP tools return the same read-only data as the admin pages and need the same role.

**Reporting a vulnerability.** Please use [GitHub private vulnerability reporting](https://github.com/ilicfilip/edge-watch/security/advisories/new). Don't open a public issue.
