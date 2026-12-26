# Northstar Demo Platform 2.0

This is an independent, synthetic-data demonstration platform. It is not RBC, is not affiliated with a bank, does not connect to banking systems, and does not provide payments, transfers, deposits, or other financial execution.

## Architecture

- `apps/client-portal`: independently built read-only client application.
- `apps/admin-console`: independently built administrator application.
- `server`: shared API, authentication, role enforcement, PostgreSQL access, and audit logging.
- Existing `server/db.js` schema and seed data are retained. Startup performs the existing additive `auth_version` migration; it does not drop or recreate existing business tables.

Both browser applications are separate Render Static Sites. The API is a separate Render Web Service. The API uses an explicit CORS/Origin allow-list and session cookies. Render's `onrender.com` hostname is on the Public Suffix List, so separate `*.onrender.com` services are cross-site for cookie purposes. Split mode therefore uses a host-only `SameSite=None; Secure` API session cookie, credentialed fetch, and strict CORS/Origin allow-lists; it does not attempt to set a cookie on the shared `.onrender.com` suffix. Some browsers or managed environments block third-party cookies even with `SameSite=None`. If sign-in does not persist in your target browsers, the reliable fix is to put the client, admin and API under one domain you own (for example `client.example.com`, `admin.example.com`, `api.example.com`) or change to a carefully designed bearer-token architecture. Do not promise cross-browser persistence on temporary Render subdomains until tested.

## Safe staging deployment (keep the current production untouched)

Do **not** push this update to `main` and do not point new Render services at the existing production database yet.

1. In the existing Git repository, create a separate branch named `northstar-v2-staging` from the current working tree. Commit the 2.0 files to that branch and push only that branch. Leave `main` unchanged so the existing Render service continues to run the old portal.
2. Create a separate Render PostgreSQL database for staging. Use its `DATABASE_URL` for the new API. Do not reuse the current production database during initial validation.
3. Create three new Render services, all selecting branch `northstar-v2-staging` and root directory `readonly-portal`.

### 1. API Web Service

- Name: `northstar-api-staging`
- Build Command: `npm install --include=dev`
- Start Command: `npm start`
- Environment: `SPLIT_PORTAL=true`, `SERVE_LEGACY_PORTAL=false`, `NODE_ENV=production`
- Environment: staging `DATABASE_URL`, `SESSION_SECRET` (random, at least 32 characters), `ADMIN_USERNAME`, `ADMIN_PASSWORD`.

After creation, record the API service URL. The API must not be made public to real customer data; this is synthetic demonstration data only.

### 2. Client Static Site

- Name: `northstar-client-staging`
- Build Command: `npm install --include=dev && npm run build:client`
- Publish Directory: `apps/client-portal/dist`
- Build-time environment variable: `VITE_API_BASE_URL=https://<northstar-api-staging-url>`

### 3. Admin Static Site

- Name: `northstar-admin-staging`
- Build Command: `npm install --include=dev && npm run build:admin`
- Publish Directory: `apps/admin-console/dist`
- Build-time environment variable: `VITE_API_BASE_URL=https://<northstar-api-staging-url>`

After both static sites are created, copy their exact Render URLs into the API Web Service environment:

- `CLIENT_ORIGIN=https://<northstar-client-staging-url>`
- `ADMIN_ORIGIN=https://<northstar-admin-staging-url>`

Save/redeploy the API after both origins are set. In production split mode, the API refuses to start unless both origins are configured.

**Cookie limitation:** separate temporary `*.onrender.com` hostnames may be treated as cross-site, and browsers or managed environments can block third-party cookies. `SameSite=None; Secure` and CORS configuration do not guarantee that a session cookie will persist in every browser. Test the actual target browsers before accepting the deployment. If session persistence is blocked, use a domain you control with client/admin/api subdomains, or redesign authentication around short-lived tokens with a full security review. Do not weaken CORS or disable browser protections as a workaround.

Only after staging acceptance, take a fresh backup and plan a separate production migration. Do not switch the existing production service or database as part of the staging test.

### Admin bootstrap

At API startup, if `ADMIN_USERNAME` and `ADMIN_PASSWORD` are set and the username does not exist, the server creates an administrator. It does not overwrite an existing user's password. Use a unique strong password, store it in a password manager, and never commit it to Git or paste it into chat. If that username already exists but its password is unknown, use a controlled password-reset procedure rather than expecting the environment variables to overwrite it.

## Local checks

From `readonly-portal`:

```powershell
npm install
npm run check
npm run build:legacy
npm run build:client
npm run build:admin
```

For local development, set `DATABASE_URL`, `SESSION_SECRET`, `ADMIN_USERNAME`, and `ADMIN_PASSWORD`, then run `npm run dev` to start the API and both Vite applications. Client runs on port 5173 and Admin runs on port 5174. In Windows PowerShell, use `npm.cmd` if the shell blocks `npm.ps1` (for example, `npm.cmd run dev`). The API allows localhost Vite origins only outside production.

## Security and acceptance checklist

1. Client portal login accepts only `viewer` accounts; admin portal login accepts only `admin` accounts.
2. Client frontend contains no admin console or admin-management screens.
3. Admin endpoints remain protected by server-side `requireAdmin`, regardless of frontend URL.
4. Browser API requests use credentialed fetch and API CORS is restricted to the two configured exact origins. Test session persistence in every browser your leadership team uses because `onrender.com` subdomains are cross-site.
5. All state-changing API requests require an approved Origin.
6. Verify password reset invalidates old sessions; verify deactivated users lose access.
7. Verify a viewer can see only explicitly assigned accounts and cannot access `/api/admin/*`.
8. Verify existing account and transaction records remain intact.
9. Keep the original portal online until all checks pass.

## Important limitation

This package is a code and deployment update. It cannot create Render services or change your Render environment from this workspace. Create the services in Render and use the exact generated URLs in the environment variables above.
