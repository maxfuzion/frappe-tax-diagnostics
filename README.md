# frappe-tax-diagnostics

**Read-only FBR Pakistan & ZATCA Saudi Arabia e-Invoicing Readiness, TLV QR Decoder & Sales Invoice Validator for Frappe & ERPNext v15/v16.**

Built and maintained under the **MIT License** by [MaxFuzion Custom Solutions](https://maxfuzion.com).

- **Live Browser Sandbox (EN / RU, no login):** https://maxfuzion.com/tools/tax-diagnostics

## Features
- **ZATCA TLV Base64 QR Decoder & Validator**: Inspects Tags 1–9, checks 15-digit Saudi VAT (`3...3`), ISO-8601 timestamp format, and VAT math consistency.
- **FBR Digital Invoicing (Pakistan) Validator**: Audits Seller/Buyer NTN & CNIC formats, 8-digit PCT/HS codes on line items, and tax totals across submitted Sales Invoices.
- **100% Read-Only Desk Console**: Zero invoice mutations or live tax-authority submissions—safe for pre-audit diagnostics.

## Installation

### Option 1: Frappe Cloud Marketplace
Install **Frappe Tax Diagnostics** onto your Frappe v15 or v16 bench from the Frappe Cloud Marketplace, then open **Tax Diagnostics Console** (`/app/tax-diagnostics-console`) from Desk search.

### Option 2: Self-Hosted Bench
```bash
bench get-app --branch main https://github.com/maxfuzion/frappe-tax-diagnostics.git
bench --site your-site.com install-app frappe_tax_diagnostics
bench --site your-site.com migrate
```

## MaxFuzion Open-Source Frappe Suite (MIT)
- [frappe-sec-audit](https://github.com/maxfuzion/frappe-sec-audit) — 24-check Security, RBAC & MariaDB Auditor ([Sandbox](https://maxfuzion.com/tools/sec-audit))
- [frappe-rtl-shield](https://github.com/maxfuzion/frappe-rtl-shield) — Scoped Urdu (`ur`) & Arabic (`ar`) RTL UI Hygiene ([Sandbox](https://maxfuzion.com/tools/rtl-shield))
- [frappe-backup-verifier](https://github.com/maxfuzion/frappe-backup-verifier) — Backup Integrity & ISO-27001 RPO Guard ([Sandbox](https://maxfuzion.com/tools/backup-verifier))
- [frappe-tax-diagnostics](https://github.com/maxfuzion/frappe-tax-diagnostics) — ZATCA TLV QR & FBR Pakistan E-Invoicing Validator ([Sandbox](https://maxfuzion.com/tools/tax-diagnostics))

## License
MIT © MaxFuzion Custom Solutions
