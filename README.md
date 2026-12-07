# Edge Watch

**See what Cloudflare blocked on your EmDash site, and why.** An unofficial [EmDash](https://emdashcms.com) plugin that works with a read-only Cloudflare API token, on every plan including Free.

![Edge Watch overview](docs/screenshots/overview.png)

When an editor gets "Sorry, you have been blocked" while uploading an image, the answer is in Cloudflare's dashboard, which most editors can't open. Edge Watch puts it in the EmDash admin:

- **Why was this blocked?** Paste a Ray ID and get the Cloudflare feature that blocked it, the part of your site it hit, and what to do if it was a mistake.
- **What was blocked:** the last 7 days sorted into requests to the EmDash admin/login/API, probes for software you don't run, known attacks and the rest, with top paths, rules and countries.
- **Checks:** Cloudflare's Security Insights in plain words, plus HTTPS/TLS and EmDash-specific checks, each linking to the right Cloudflare page.
- **Dashboard widget:** blocks in the last 24 hours and checks that need a look. Administrators can hide checks that don't apply to the site.
- **MCP tools** for AI assistants: `security_summary` and `lookup_ray`, read-only and off until an Administrator enables them.

It only reads. Every change stays in Cloudflare's own dashboard.

| Ray ID lookup | Checks | Widget |
|---|---|---|
| ![Ray ID lookup](docs/screenshots/ray-lookup.png) | ![Checks](docs/screenshots/checks.png) | ![Widget](docs/screenshots/widget.png) |

## Install

See [docs/installation.md](docs/installation.md). In short:

1. Make sure the site has `EMDASH_ENCRYPTION_KEY` (`npx emdash secrets generate`).
2. Install from the EmDash plugin registry, or `npm install emdash-plugin-edge-watch` and add it to `emdash({ plugins: [edgeWatch] })`.
3. In **Edge Watch → Settings**, click **Create the token in Cloudflare**, choose your domain under *Zone Resources → Specific zone*, create the token and paste it.

## Permissions

The token link preselects these 6 permissions, all **Read**:

| Permission | Used for |
|---|---|
| Zone | Finding your domain |
| Analytics | Blocked counts, the security event log and Ray ID lookup |
| Zone Settings | SSL mode, HTTPS, TLS and HSTS checks |
| Zone WAF | Whether custom rules cover EmDash paths |
| Bot Management | Bot and AI crawler settings |
| Security Center Insights | Cloudflare's own security findings |

If one is missing, Settings shows which part is unavailable; the rest keeps working.

## Privacy and security

Edge Watch talks to `api.cloudflare.com` only, never stores visitor IP addresses, and keeps the token encrypted with your site's key. Details: [docs/security.md](docs/security.md). Report vulnerabilities privately: [SECURITY.md](SECURITY.md).

## Limits

- On the Free plan Cloudflare samples its security event log. Counts at the top of the Overview are exact; kinds and top lists are estimates, shown as shares.
- Ray ID lookups reach back 30 days and can miss requests Cloudflare didn't keep in its sample.
- One domain per site.

More in the [FAQ](docs/faq.md).

## Develop

```sh
npm install
npm run validate && npm run typecheck && npm test && npm run build
```

`npm test` builds the plugin and runs it through EmDash's production sandbox wrapper and host bridge.

## License

MIT. Edge Watch is an independent project and is not made by, endorsed by or affiliated with Cloudflare. Cloudflare is a trademark of Cloudflare, Inc.
