from __future__ import annotations

import base64
import re
from typing import Any

_ZATCA_VAT_RE = re.compile(r"^3\d{13}3$")
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})?$")
_FBR_NTN_RE = re.compile(r"^(\d{7}(-\d)?|\d{13})$")
_HS_CODE_RE = re.compile(r"^\d{4}\.\d{4}$|^\d{8}$")

ZATCA_TAG_NAMES = {
    1: "Seller Name",
    2: "VAT Registration Number",
    3: "Invoice Timestamp (ISO-8601)",
    4: "Invoice Total (with VAT)",
    5: "VAT Total",
    6: "XML Invoice Hash (Phase 2)",
    7: "ECDSA Signature (Phase 2)",
    8: "ECDSA Public Key (Phase 2)",
    9: "ZATCA Stamp Signature (Phase 2)",
}


def encode_zatca_tlv(
    seller_name: str,
    vat_number: str,
    timestamp: str,
    invoice_total: str | float,
    vat_total: str | float,
) -> str:
    """Encode ZATCA Phase 1/2 TLV tags 1..5 into Base64 QR string."""
    pairs = [
        (1, str(seller_name)),
        (2, str(vat_number)),
        (3, str(timestamp)),
        (4, f"{float(invoice_total):.2f}"),
        (5, f"{float(vat_total):.2f}"),
    ]
    out = bytearray()
    for tag, val in pairs:
        raw = val.encode("utf-8")
        if len(raw) > 255:
            raise ValueError(f"TLV tag {tag} exceeds 255 bytes")
        out.append(tag)
        out.append(len(raw))
        out.extend(raw)
    return base64.b64encode(bytes(out)).decode("ascii")


def decode_zatca_tlv(b64_payload: str) -> dict[str, Any]:
    """Decode and validate a Base64 ZATCA TLV QR string."""
    issues: list[str] = []
    tags: dict[int, str] = {}

    if not b64_payload or not str(b64_payload).strip():
        return {"valid": False, "tags": {}, "issues": ["Empty QR payload"]}

    try:
        raw = base64.b64decode(str(b64_payload).strip(), validate=True)
    except Exception:
        return {"valid": False, "tags": {}, "issues": ["Invalid Base64 encoding"]}

    i = 0
    while i < len(raw):
        if i + 2 > len(raw):
            issues.append(f"Truncated TLV header at byte offset {i}")
            break
        tag = raw[i]
        length = raw[i + 1]
        i += 2
        if i + length > len(raw):
            issues.append(f"Tag {tag} length ({length}) exceeds payload bounds")
            break
        val_bytes = raw[i : i + length]
        i += length
        if tag in (1, 2, 3, 4, 5):
            try:
                tags[tag] = val_bytes.decode("utf-8")
            except UnicodeDecodeError:
                issues.append(f"Tag {tag} is not valid UTF-8")
        else:
            tags[tag] = f"<{length} bytes binary>"

    for required in (1, 2, 3, 4, 5):
        if required not in tags or not str(tags[required]).strip():
            issues.append(f"Missing required Tag {required} ({ZATCA_TAG_NAMES[required]})")

    if 2 in tags and not _ZATCA_VAT_RE.match(tags[2]):
        issues.append("Tag 2 (VAT Number) must be 15 digits starting and ending with '3'")

    if 3 in tags and not _ISO_TS_RE.match(tags[3]):
        issues.append("Tag 3 (Timestamp) must follow ISO-8601 (YYYY-MM-DDTHH:MM:SSZ)")

    for num_tag in (4, 5):
        if num_tag in tags:
            try:
                val = float(tags[num_tag])
                if val < 0:
                    issues.append(f"Tag {num_tag} cannot be negative")
            except ValueError:
                issues.append(f"Tag {num_tag} must be a valid decimal number")

    if 4 in tags and 5 in tags:
        try:
            if float(tags[5]) > float(tags[4]):
                issues.append("Tag 5 (VAT Total) exceeds Tag 4 (Invoice Total)")
        except ValueError:
            pass

    return {
        "valid": len(issues) == 0,
        "phase": "Phase 2 (Cryptographic Tags Present)" if any(t in tags for t in (6, 7, 8)) else "Phase 1 (Tags 1–5)",
        "tags": {ZATCA_TAG_NAMES.get(k, f"Tag {k}"): v for k, v in sorted(tags.items())},
        "issues": issues,
    }


def validate_zatca_invoice(inv: dict[str, Any]) -> dict[str, Any]:
    """Read-only ZATCA KSA readiness validator on an ERPNext Sales Invoice dict."""
    errors: list[str] = []
    warnings: list[str] = []

    seller_vat = str(inv.get("company_tax_id") or "").strip()
    if not seller_vat:
        errors.append("Company Tax ID (15-digit ZATCA VAT) is missing")
    elif not _ZATCA_VAT_RE.match(seller_vat):
        errors.append(f"Company VAT '{seller_vat}' must be 15 digits starting & ending with 3")

    currency = str(inv.get("currency") or "").upper()
    if currency and currency != "SAR":
        warnings.append(f"Invoice currency is {currency}; ZATCA requires SAR tax reporting amounts")

    net = float(inv.get("net_total") or 0)
    tax = float(inv.get("total_taxes_and_charges") or 0)
    grand = float(inv.get("grand_total") or 0)
    if abs((net + tax) - grand) > 0.05:
        errors.append(f"Math mismatch: net ({net:.2f}) + tax ({tax:.2f}) != grand_total ({grand:.2f})")

    if inv.get("customer_type") == "Company" and not str(inv.get("customer_tax_id") or "").strip():
        errors.append("B2B Standard Tax Invoice requires Buyer VAT Registration Number")

    if not inv.get("posting_date"):
        errors.append("Missing posting_date for ISO-8601 timestamp")

    return {
        "invoice": inv.get("name", "UNSAVED"),
        "regime": "ZATCA (Saudi Arabia)",
        "status": "FAIL" if errors else ("WARNING" if warnings else "PASS"),
        "errors": errors,
        "warnings": warnings,
    }


def validate_fbr_invoice(inv: dict[str, Any]) -> dict[str, Any]:
    """Read-only FBR Pakistan Digital Invoicing readiness validator on an ERPNext Sales Invoice dict."""
    errors: list[str] = []
    warnings: list[str] = []

    seller_ntn = str(inv.get("company_tax_id") or "").strip()
    if not seller_ntn:
        errors.append("Company NTN/CNIC is missing on Company master")
    elif not _FBR_NTN_RE.match(seller_ntn):
        errors.append(f"Company NTN '{seller_ntn}' does not match 7-digit NTN or 13-digit CNIC format")

    buyer_ntn = str(inv.get("customer_tax_id") or "").strip()
    if not buyer_ntn:
        warnings.append("Buyer NTN/CNIC missing (mandatory for registered B2B / FBR Annex-C credit)")
    elif not _FBR_NTN_RE.match(buyer_ntn):
        errors.append(f"Buyer NTN/CNIC '{buyer_ntn}' has invalid format")

    items: list[dict[str, Any]] = inv.get("items") or []
    if not items:
        errors.append("Invoice has 0 line items")
    else:
        missing_hs = [
            it.get("item_code") or "Row"
            for it in items
            if not _HS_CODE_RE.match(str(it.get("hs_code") or "").strip())
        ]
        if missing_hs:
            errors.append(f"Missing/invalid 8-digit PCT/HS Code on {len(missing_hs)} item(s): {', '.join(missing_hs[:3])}")

    net = float(inv.get("net_total") or 0)
    tax = float(inv.get("total_taxes_and_charges") or 0)
    grand = float(inv.get("grand_total") or 0)
    if abs((net + tax) - grand) > 1.0:
        errors.append(f"Invoice math mismatch: net ({net:.2f}) + tax ({tax:.2f}) != grand_total ({grand:.2f})")

    return {
        "invoice": inv.get("name", "UNSAVED"),
        "regime": "FBR Digital Invoicing (Pakistan)",
        "status": "FAIL" if errors else ("WARNING" if warnings else "PASS"),
        "errors": errors,
        "warnings": warnings,
    }
