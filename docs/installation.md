**You need:** an EmDash site (1.5 or later) whose domain is on Cloudflare, and `EMDASH_ENCRYPTION_KEY` set on the site, so the token is stored encrypted. If it isn't set: `npx emdash secrets generate`, then add the value to your deployment (on Workers: `wrangler secret put EMDASH_ENCRYPTION_KEY`).

**1. Install the plugin**

- From the registry, in your EmDash admin. Sandboxed plugins on Cloudflare need a sandbox runner (Workers Paid).
- Or from npm. The plugin then runs in-process with your site, so it doesn't need a sandbox runner:

  ```sh
  npm install emdash-plugin-edge-watch
  ```

  ```js
  // astro.config.mjs
  import edgeWatch from "emdash-plugin-edge-watch";
  // …
  emdash({ plugins: [edgeWatch] })
  ```

**2. Create the token.** Open Edge Watch → Settings and click **Create the token in Cloudflare**. Cloudflare opens with 6 read-only permissions already selected. Under Zone Resources, choose **Include → Specific zone → your domain**, then create the token and copy it.

**3. Paste the token** into Settings and click **Connect**. Edge Watch checks the token, finds your domain, and shows which permissions it has. The first numbers appear right away; after that they refresh every 15 minutes (or 30 or 60, your choice).

Only Administrators can connect or change Edge Watch. Editors can use the Overview, the Checks and the Ray ID lookup.
