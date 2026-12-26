# Northstar 2.0.1 repair overlay

This is an overlay update, not a replacement repository. Extract it into the existing `readonly-portal` project folder and allow the files to overwrite matching paths. It intentionally does not include the legacy `client/` directory, `.env`, database files, or `node_modules`.

## Included changes

- Bind split-mode sessions to the originating client/admin portal; validate portal and role on authenticated requests and `/api/auth/me`.
- Require the login portal to match the approved browser Origin.
- Save regenerated sessions before returning successful login.
- Make audit writes best-effort so an audit database error does not falsely report a committed account/user change as failed; errors are logged by the API process. This is not a durable audit outbox and is not production-grade compliance logging.
- Ensure logout destroys the server session even if audit logging fails.
- Restrict account assignment to active `viewer` users and validate the assignment inside a transaction.
- Fix client transaction request races and stale account selection after refresh.
- Fix admin create-user/create-account flows so forms are only cleared after successful writes.
- Choose only active viewer users in the assignment selector.
- Require `VITE_API_BASE_URL` in production builds instead of silently calling the visitor's localhost.
- Add a working `npm run dev` script and staging-only deployment guidance. Keep `main` and the existing production database untouched.

## Local validation

From the existing `readonly-portal` folder:

```powershell
npm.cmd install --include=dev
npm.cmd run check
npm.cmd run build
```

`check` validates backend JavaScript syntax. `build` is the required frontend JSX/Vite compilation check. Do not deploy unless all three commands pass on your machine.

For local development, copy `.env.example` to `.env`, configure a local/staging PostgreSQL database and strong local secrets, then run `npm.cmd run dev`.

## Important

This update has not been deployed. The build could not be executed in the packaging environment because the package registry was unavailable; backend syntax and JSX parsing were checked separately. Run the commands above locally before proceeding. Use a separate `northstar-v2-staging` branch and a separate staging database. Do not push to `main` or attach the new API to the existing production database during testing.
