# Sandstone HQ: Cloudflare version

Static site (public/) + API (functions/api/[[path]].js) + D1 database + R2 file storage.

## First, important
- Starting passwords are written in `functions/api/[[path]].js` (top of file). Keep your repo PRIVATE.
- After your first login as Admin, change ALL four passwords (Admin panel > Admin commands).

## Option A: Wrangler (about 10 minutes)
1. Install Node.js, then: `npm i -g wrangler` and `wrangler login`
2. `wrangler d1 create sandstone-db`  -> copy the database_id into `wrangler.toml`
3. `wrangler r2 bucket create sandstone-files`  (Cloudflare may ask you to add a payment method to enable R2; check their current free allowance)
4. `wrangler d1 execute sandstone-db --remote --file=schema.sql`
5. `wrangler pages deploy public --project-name sandstone`
Your site: https://sandstone.pages.dev

## Option B: GitHub + Cloudflare dashboard
1. Push this folder to a PRIVATE GitHub repo.
2. Cloudflare dashboard > Workers & Pages > Create > Pages > Connect to Git. Build command: none. Output directory: `public`.
3. Create a D1 database `sandstone-db` and an R2 bucket `sandstone-files`.
4. D1 > your database > Console: paste everything from `schema.sql` and run it.
5. Pages project > Settings > Bindings: add D1 binding named `DB` and R2 binding named `FILES`. Then redeploy.

Note: dragging a zip into the dashboard only uploads static files and skips the API folder, so use A or B.

## Limits
- Files: 95 MB each (Cloudflare request limit is about 100 MB on the free plan).
- The page checks for updates every 5 seconds while the tab is open (not real-time push).
