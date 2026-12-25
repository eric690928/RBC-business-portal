# Northstar Business Portal (Demo)

A full-stack, read-only business-account portal starter for a clearly independent demonstration environment. It uses synthetic data only and is not affiliated with RBC or any financial institution.

## Features
- React + TypeScript-ready Vite frontend (JSX currently used for fast iteration)
- Express API and PostgreSQL persistence
- Username/password authentication with bcrypt password hashes
- PostgreSQL-backed sessions; secure, HTTP-only cookies
- Viewer and administrator roles
- Account and transaction views; no payment/transfer endpoints exist
- Admin user creation, deactivation, role changes, password resets
- Audit events for sign-in, sign-out and transaction views
- Login rate limiting, input validation, Helmet security headers

## Local setup
1. Install Node.js 20+ and PostgreSQL.
2. Copy `.env.example` to `.env` and set a unique `SESSION_SECRET` and administrator credentials.
3. Create a PostgreSQL database and set `DATABASE_URL`.
4. Run `npm install`.
5. Run `npm run dev` (Vite on port 5173; API on port 3000).
6. Sign in using `ADMIN_USERNAME` and `ADMIN_PASSWORD` from `.env`.

For local development, Vite proxies `/api` to `localhost:3000`.

## Deploy to GitHub + Render
1. Create a private GitHub repository and push this project.
2. In Render, create a **PostgreSQL** database.
3. Create a **Web Service** from the repository and link the database.
4. Build command: `npm install && npm run build`
5. Start command: `npm start`
6. Add environment variables:
   - `NODE_ENV=production`
   - `DATABASE_URL` (use Render's internal database URL)
   - `SESSION_SECRET` (generate a unique random value of 32+ characters)
   - `ADMIN_USERNAME` (choose a non-obvious administrator username)
   - `ADMIN_PASSWORD` (use a unique password of 16+ characters)
7. Deploy. The server initializes the schema and seeds synthetic demonstration data on first run.

## Important deployment notes
- Do not use real customer data, real bank account numbers, or real bank credentials.
- Do not use a bank's name, logo, or login-page design in a way that implies affiliation.
- The first administrator is created only if the configured username does not already exist. To rotate the initial password, use the admin user-management screen or update the user securely in the database.
- This is a starter/demo application, not a production banking system. Before any real institutional use, require a security review, threat model, CSRF strategy appropriate to the deployment, MFA, account-assignment UI, secrets rotation, monitoring, backups, accessibility review, and formal authorization from the relevant institution.
- Viewers see only accounts explicitly assigned in `user_accounts`. The initial demo administrator can see all synthetic demo accounts. An admin can create viewers, but account assignment currently requires a database insert; a dedicated assignment screen is a sensible next increment.
