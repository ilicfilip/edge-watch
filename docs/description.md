Your site is behind Cloudflare, and somebody gets **"Sorry, you have been blocked"**. Edge Watch shows what Cloudflare blocked on your site and why, inside the EmDash admin, with a read-only API token.

**Why was this blocked?** Paste the Ray ID from Cloudflare's block page. Edge Watch tells you which Cloudflare feature blocked the request, which part of your site it hit, and what to do if it was a mistake.

**What was blocked** in the last 7 days, sorted into kinds:

- requests to the EmDash admin, login or API (the ones that may have stopped you or your editors);
- probes for software your site doesn't run (WordPress, PHP, leaked config files);
- known attack patterns;
- everything else.

Plus top paths, rules and countries, and the latest blocks with their Ray IDs.

**Checks:** Cloudflare's own Security Insights findings in plain words, plus HTTPS and TLS settings and a few EmDash-specific checks. Statuses are words ("Needs a look", "Optional", "OK"), with no score.

**Dashboard widget:** blocks in the last 24 hours and the number of checks that need a look. Administrators can hide a check that doesn't apply to the site.

**MCP tools** (off until an Administrator enables them): `security_summary` and `lookup_ray`, so an AI assistant connected to your site can answer "why was I blocked?".

Works on every Cloudflare plan, including Free. Edge Watch reads only; it can't change anything in Cloudflare.

Edge Watch is an independent project, not made by or affiliated with Cloudflare.
