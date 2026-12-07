**Can Edge Watch change my Cloudflare settings?**
No. The token it asks for is read-only, and Edge Watch makes no write calls. Every fix links to the right page in the Cloudflare dashboard for you to change it yourself.

**Why are some numbers exact and others percentages?**
The blocked and challenged counts come from Cloudflare's aggregated request data and are exact. The kinds and top lists come from Cloudflare's security event log, which is sampled, so they are shown as shares.

**A Ray ID lookup found nothing. Why?**
Cloudflare keeps a sample of requests, not every one, especially on the Free plan, and only for 30 days. The request may also belong to another domain, or it wasn't a security block at all. Ask the person for a new Ray ID if they can reproduce the problem.

**It says the request wasn't blocked by Cloudflare.**
Then the error came from your site or from Cloudflare's connection to it (for example a 5xx status), not from a security rule.

**Which plans does it work on?**
Free, Pro, Business and Enterprise. Free has the most sampling; the exact counts work on every plan.

**Does it work with more than one domain?**
One domain per site: the one the site runs on. If the token can see several, Edge Watch asks which one.

**How many API calls does it make?**
5 per refresh, plus up to 3 per Ray ID lookup. At the default 15 minutes that is about 480 a day, far below Cloudflare's limit of 1,200 per 5 minutes.

**Can an AI assistant use it?**
Yes, through your site's MCP endpoint: `security_summary` and `lookup_ray`. They are read-only, off until an Administrator enables Edge Watch's tools, and run with the caller's own role (Editor and up).

**Why can Editors see it?**
Editors are usually the ones who hit "you have been blocked". They can look up a Ray ID and see the overview, but only Administrators can connect, disconnect or change settings.
