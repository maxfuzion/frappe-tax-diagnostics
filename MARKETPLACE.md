# Frappe Cloud Marketplace Submission Kit — `frappe_tax_diagnostics` (v1.1.0)

- **Title**: Frappe Tax Diagnostics
- **Documentation**: `https://github.com/maxfuzion/frappe-tax-diagnostics#readme`
- **Website**: `https://maxfuzion.com/tools/tax-diagnostics`
- **Support**: `https://github.com/maxfuzion/frappe-tax-diagnostics/issues`
- **Terms of Service**: `https://maxfuzion.com/terms`
- **Privacy Policy**: `https://maxfuzion.com/privacy`
- **Icon**: `frappe_tax_diagnostics/public/images/app-icon.png` (512×512 PNG, circular-safe)

## Short Summary (80 chars)
Read-only 6-region e-invoicing, fiscal QR & GS1 validator (KSA/PK/RU/BY/KZ/UZ).

## Long Description (Compliant: Zero CLI Commands)

Validate your ERPNext v15/v16 Sales Invoices, fiscal QR strings, and GS1 DataMatrix marking codes across **6 regional tax regimes** directly inside Frappe Desk—with 100% offline checksum verification and zero risk of mutating live accounting records.

### Supported Tax & Fiscal Regimes
- **Saudi Arabia (ZATCA Phase 1/2):** Base64 TLV QR Decoder (Tags 1–9), 15-digit Saudi VAT formatting, ISO-8601 timestamps, and VAT reconciliation.
- **Pakistan (FBR Digital Invoicing):** 7-digit NTN / 13-digit CNIC checks, 8-digit PCT/HS codes across invoice line items, and tax math validation.
- **Russia (FNS 54-FZ & Chestny ZNAK):** 54-FZ receipt QR parser, official 10/12-digit INN mod-11 checksums, and EAEU GS1 DataMatrix GTIN-14 validation.
- **Belarus (SKNO / SKKO & ESChF):** SKNO fiscal check URL/UID parser, official 9-character UNP mod-11 checksum, and BYN/ESChF readiness.
- **Kazakhstan (OFD / Webkassa & IS ESF):** OFD fiscal QR URL parser, official two-pass mod-11 12-digit BIN/IIN checksum, and KZT invoice checks.
- **Uzbekistan (Soliq OFD & IKPU):** `ofd.soliq.uz` receipt QR parser, 9-digit STIR / 14-digit PINFL, and mandatory 17-digit IKPU (MXIK) item code checks.

### Built for Finance & Compliance Teams
- **Auto-Detecting Fiscal Inspector:** Paste any supported receipt QR or GS1 marking string in Desk to decode fields and highlight errors instantly.
- **Board & Finance Exports:** Print a clean compliance readiness summary directly from Desk for pre-submission audits.
