# Changelog

## 0.1.1 (2026-12-08)

- Screenshots show example.com instead of the test site's domain. No code changes.

## 0.1.0 (2026-12-08)

First release.

- **Connect** with a read-only Cloudflare API token through a link that preselects the 6 read-only permissions it needs. The token is checked before it is saved, stored encrypted, and the site's domain is found automatically.
- **Why was this blocked?** Ray ID lookup over the last 30 days. It explains the Cloudflare feature, the part of the EmDash site, and what to do if the block was a mistake, and also recognises requests Cloudflare didn't block.
- **Overview:** exact blocked and challenged counts; the last 7 days sorted into requests to the EmDash admin/login/API, probes for software the site doesn't run, known attacks and other; top paths, rules and countries; latest blocks with Ray IDs.
- **Checks:** Cloudflare Security Insights in plain words, plus SSL mode, Always Use HTTPS, minimum TLS, HSTS and EmDash-specific checks, each linking to the right Cloudflare dashboard page.
- **Dashboard widget** with blocks in the last 24 hours and checks that need a look.
- **Hide a check** that doesn't apply to your site (Administrators); hidden checks stay listed and stop counting in the widget.
- **MCP tools** `security_summary` and `lookup_ray` for AI assistants, off until an Administrator enables them for the site.
- Editors can read and look up Ray IDs; only Administrators can connect or change settings.
