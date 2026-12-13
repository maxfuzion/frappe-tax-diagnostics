# frappe-tax-diagnostics

**Read-only 6-Region E-Invoicing, Fiscal QR, GS1 DataMatrix & Sales Invoice Validator for Frappe & ERPNext v15/v16.**

Covers **ZATCA (Saudi Arabia)**, **FBR Digital Invoicing (Pakistan)**, **Russia (FNS 54-FZ & Chestny ZNAK)**, **Belarus (SKNO / SKKO & UNP)**, **Kazakhstan (OFD / IS ESF & BIN/IIN)**, and **Uzbekistan (Soliq OFD & 17-digit IKPU/MXIK)**.

Built and maintained under the **MIT License** by [MaxFuzion Custom Solutions](https://maxfuzion.com).

- **Live Browser Sandbox (EN / RU, no login):** https://maxfuzion.com/tools/tax-diagnostics

## Supported Regions & Offline Diagnostics (Zero External Calls)
- **ZATCA (Saudi Arabia):** Base64 TLV QR Decoder (Tags 1–9), 15-digit VAT (`3...3`), ISO-8601 timestamps, SAR & VAT math.
- **FBR Digital Invoicing (Pakistan):** 7-digit NTN / 13-digit CNIC, 8-digit PCT/HS codes on invoice line items, and tax reconciliation.
- **Russia (FNS 54-FZ & Chestny ZNAK):** 54-FZ fiscal receipt QR decoder (`t`, `s`, `fn`, `i`, `fp`, `n`), official 10/12-digit **INN** mod-11 checksums, KPP, and **GS1 DataMatrix** GTIN-14 mod-10 + crypto block checks.
- **Belarus (SKNO / SKKO & Electronic Sign):** SKNO receipt URL/24-hex UID decoder, official 9-char **UNP (УНП)** Ministry of Taxes mod-11 checksum, BYN/ESChF readiness.
- **Kazakhstan (OFD / Webkassa & IS ESF):** OFD fiscal QR URL decoder (`i`, `f`, `s`, `t`), official two-pass mod-11 12-digit **BIN/IIN** checksum, KZT & IS ESF readiness.
- **Uzbekistan (Soliq OFD & Asl Belgisi):** `ofd.soliq.uz` fiscal QR URL decoder (`t`, `r`, `c`, `s`), 9-digit **STIR** / 14-digit **PINFL**, and **17-digit IKPU / MXIK** item code checks.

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
- [frappe-tax-diagnostics](https://github.com/maxfuzion/frappe-tax-diagnostics) — 6-Region Fiscal QR, GS1 Marking & E-Invoicing Validator ([Sandbox](https://maxfuzion.com/tools/tax-diagnostics))

## License
MIT © MaxFuzion Custom Solutions
