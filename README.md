# Common Fund — Council Dashboard

A mobile-friendly dashboard with shared contribution records, bank confirmation for Google Form submissions, and an expense register with private bill image uploads to Google Drive. The existing response sheet is preconnected. Additional read-only response tabs can be added from **Manage sheets**.

## What it tracks

- **Total Collected:** bank-confirmed sheet contributions plus manually entered contributions.
- **Total Expenses:** amounts paid against expense records.
- **Balance:** Total Collected minus Total Expenses.
- **Total Contributors:** confirmed contribution entries (each payment entry counts once).
- **Expense Register:** date, description, department, required amount, paid amount, automatic Pending/Paid status, and a private Google Drive bill image.
- **Contributors:** approved and pending contributions from connected sheets, plus manually entered records. Entries can be removed; removed sheet entries remain hidden after later syncs.
- **Year filters:** imported contributors can be filtered by the year in the connected spreadsheet title. Manually entered records appear only in the unfiltered list.
- **Declined payments:** declined pending entries stay listed separately and can be restored to contribution review.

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

## Shared storage and access

Expenses, manual contributions, connected sources, imported contribution confirmations, removed contribution markers, and Drive file IDs are stored in D1. Expenses can be deleted from the register, and contributions can be removed from the Contributors page. The app syncs sheets once after page load; use **Refresh** to sync again on demand.

To connect the council's Google account, use **Connect Google Drive** in the expense form. The app requests the limited `drive.file` scope, creates a private `Council Finance Bills` folder, and uploads resized bill images there. Files are streamed through the signed-in API, so other council members do not need Drive access. The Google refresh token is encrypted in D1 using `COUNCIL_SESSION_SECRET`.

For the production Pages project, set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` as secret environment variables. Add this exact Google OAuth redirect URI: `https://commonfund-council-ledger.pages.dev/api/drive/callback`. Apply any unapplied migration before deploying. Disconnecting a sheet stops future imports but keeps already imported entries in the ledger.

The earlier single-file prototype saved manual changes only in that browser. Its local browser entries do not automatically transfer to the shared Cloudflare database. Keep any records that need preserving before switching to the published dashboard.

