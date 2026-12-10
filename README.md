# Common Fund — Council Dashboard

A mobile-friendly dashboard with shared contribution records, bank confirmation for Google Form submissions, an expense register, and private bill image storage. The existing response sheet is preconnected. Additional read-only response tabs can be added from **Manage sheets**.

## What it tracks

- **Total Collected:** bank-confirmed sheet contributions plus manually entered contributions.
- **Total Expenses:** amounts paid against expense records.
- **Balance:** Total Collected minus Total Expenses.
- **Total Contributors:** confirmed contribution entries (each payment entry counts once).
- **Expense Register:** date, description, department, required amount, paid amount, automatic Pending/Paid status, and an authenticated bill-image link.

Sheet rows marked `Paid` are imported as awaiting bank confirmation. Use **Review contributions** after checking the incoming credit in the council bank statement. Manually added contributions count immediately; enter them after confirming receipt. This app does not query Google Pay or verify UPI transaction IDs.

## Run locally

Install a current Node.js version, open a terminal in this folder, then run:

```powershell
Copy-Item .dev.vars.example .dev.vars
npx wrangler@latest d1 migrations apply commonfund-ledger --local
npx wrangler@latest pages dev .
```

Open the local URL printed by Wrangler. Local development bypasses sign-in and uses Wrangler's local D1 and R2 storage. Do not set `LOCAL_DEV=true` on the published Pages project.

## Publish from GitHub with Cloudflare Pages

1. Create a GitHub repository and place the contents of this `outputs` folder at the repository root (`index.html`, `functions/`, `migrations/`, and the configuration files).
2. In Cloudflare, create a Pages project connected to that repository. Set the project root to `/`, leave the build command empty, and use `.` as the output directory.
3. Create a D1 database named `commonfund-ledger` and an R2 bucket named `commonfund-bills`.
4. Put the D1 database ID in `wrangler.toml`, then apply the migration remotely:

   ```powershell
   npx wrangler@latest d1 migrations apply commonfund-ledger --remote
   ```

5. Bind the D1 database as `DB` and the R2 bucket as `BILLS` in the Pages project settings, for both production and preview environments.
6. Set Pages environment variables `CF_ACCESS_TEAM_DOMAIN` (for example, `your-team.cloudflareaccess.com`) and `CF_ACCESS_AUD` (the audience tag from the Access application).
7. In Cloudflare Access, protect the full Pages hostname and allow only council members' email addresses. Enable the one-time PIN email sign-in option. The app verifies the Access JWT on every API request.
8. Deploy the project from GitHub. The live site will use a Cloudflare Pages URL; commits pushed to GitHub will trigger updates.

Cloudflare's Free plan has usage limits for D1, Workers, and R2. Review current limits before storing a large number of receipts or opening the site to a wider audience.

## Google Sheets

The first configured source is the `Form Responses 1` tab (`gid=205110995`) in the council response sheet. Connect additional response tabs using their Google Sheets URLs. Tabs must be readable without a Google sign-in. The importer reads a numeric amount column or infers a fixed amount such as `₹980` from a payment-question header, then imports rows that indicate `Paid` when a status/response column is present. Imported entries are matched during refresh so a council member's bank confirmation is retained.

Publishing a tab makes its contents readable to anyone with the link. Connect only tabs that contain the ledger fields needed (name, amount/payment response, and date); do not publish email addresses, phone numbers, payment screenshots, or other private form responses. UPI transaction IDs and sheet row numbers are not stored or displayed by this app.

## Shared storage and access

Expenses, manual contributions, connected sources, imported contribution confirmations, and bill image metadata are stored in D1. Bill images are stored in a private R2 bucket and are streamed through the signed-in API; they do not receive public URLs. Disconnecting a sheet stops future imports but keeps already imported entries in the ledger.

The earlier single-file prototype saved manual changes only in that browser. Its local browser entries do not automatically transfer to the shared Cloudflare database. Keep any records that need preserving before switching to the published dashboard.
