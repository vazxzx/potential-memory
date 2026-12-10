# Common Fund — Council Dashboard

A mobile-friendly dashboard with shared contribution records, bank confirmation for Google Form submissions, and an expense register with Google Drive bill links. The existing response sheet is preconnected. Additional read-only response tabs can be added from **Manage sheets**.

## What it tracks

- **Total Collected:** bank-confirmed sheet contributions plus manually entered contributions.
- **Total Expenses:** amounts paid against expense records.
- **Balance:** Total Collected minus Total Expenses.
- **Total Contributors:** confirmed contribution entries (each payment entry counts once).
- **Expense Register:** date, description, department, required amount, paid amount, automatic Pending/Paid status, and a Google Drive bill link.

Sheet rows marked `Paid` are imported as awaiting bank confirmation. Use **Review contributions** after checking the incoming credit in the council bank statement. Manually added contributions count immediately; enter them after confirming receipt. This app does not query Google Pay or verify UPI transaction IDs.

## Run locally

Install a current Node.js version, open a terminal in this folder, then run:

```powershell
Copy-Item .dev.vars.example .dev.vars
npx wrangler@latest d1 migrations apply commonfund-ledger --local
npx wrangler@latest pages dev .
```

Open the local URL printed by Wrangler. Local development bypasses sign-in and uses Wrangler's local D1 database. Do not set `LOCAL_DEV=true` on the published Pages project.

## Publish from GitHub with Cloudflare Pages

1. Connect the GitHub repository to a Cloudflare Pages project. Set the production branch to `main`, leave the build command empty, and use `.` as the output directory.
2. The D1 database `commonfund-ledger` is provisioned for this Cloudflare account and its ID is recorded in `wrangler.toml`. Apply any unapplied migrations remotely:

   ```powershell
   npx wrangler@latest d1 migrations apply commonfund-ledger --remote
   ```

3. Bind the D1 database as `DB` in the Pages project, for both production and preview environments.
4. Set `COUNCIL_PASSWORD` as a Pages secret to the shared council password. Set `COUNCIL_SESSION_SECRET` as a separate random secret of at least 32 characters. Do not put either secret in GitHub files. Sign-in sessions are stored in secure, HTTP-only cookies and expire after 12 hours.
5. Deploy the project from GitHub. The dashboard is public, but its API and financial records require the shared password. GitHub commits trigger updates.

Cloudflare's Free plan has usage limits for D1 and Workers. Review current limits before opening the site to a wider audience.

## Google Sheets

The first configured source is the `Form Responses 1` tab (`gid=205110995`) in the council response sheet. Connect additional response tabs using their Google Sheets URLs. Tabs must be readable without a Google sign-in. The importer reads a numeric amount column or infers a fixed amount such as `₹980` from a payment-question header, then imports rows that indicate `Paid` when a status/response column is present. Imported entries are matched during refresh so a council member's bank confirmation is retained.

Publishing a tab makes its contents readable to anyone with the link. Connect only tabs that contain the ledger fields needed (name, amount/payment response, and date); do not publish email addresses, phone numbers, payment screenshots, or other private form responses. UPI transaction IDs and sheet row numbers are not stored or displayed by this app.



Bill handling currently stores a Google Drive file link only. Upload bills to Drive separately and paste the link into the expense form; council members still need Drive permission to open it. The app does not upload files to Drive automatically yet.

## Shared storage and access

Expenses, manual contributions, connected sources, imported contribution confirmations, and bill links are stored in D1. To attach a bill, upload it to Google Drive and paste its file link in the expense form. Council members must have permission to view the file in Drive. The app only opens Google Drive file links after checking the council sign-in; Google Drive still enforces its own file permissions. Disconnecting a sheet stops future imports but keeps already imported entries in the ledger.

The earlier single-file prototype saved manual changes only in that browser. Its local browser entries do not automatically transfer to the shared Cloudflare database. Keep any records that need preserving before switching to the published dashboard.
