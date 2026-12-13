from __future__ import annotations

from typing import Any

import frappe
from frappe_tax_diagnostics.engine.validators import (
    decode_zatca_tlv,
    inspect_fiscal_string,
    validate_by_invoice,
    validate_fbr_invoice,
    validate_kz_invoice,
    validate_ru_invoice,
    validate_uz_invoice,
    validate_zatca_invoice,
)


@frappe.whitelist()
def inspect_zatca_qr(b64_payload: str) -> dict[str, Any]:
    """Decode and validate a Base64 ZATCA TLV QR string (backward-compatible v1.0 endpoint)."""
    frappe.only_for(("System Manager", "Accounts Manager"))
    return decode_zatca_tlv(b64_payload)


@frappe.whitelist()
def inspect_fiscal_qr(payload: str, fmt: str = "auto") -> dict[str, Any]:
    """Decode and validate any supported fiscal QR / GS1 DataMatrix string (ZATCA, RU 54-FZ, GS1, BY SKNO, KZ OFD, UZ Soliq)."""
    frappe.only_for(("System Manager", "Accounts Manager"))
    return inspect_fiscal_string(payload, fmt=fmt)


@frappe.whitelist()
def audit_recent_invoices(regime: str = "zatca", limit: int = 25) -> dict[str, Any]:
    """Read-only compliance readiness scan over recent submitted Sales Invoices across 6 regional tax regimes."""
    frappe.only_for(("System Manager", "Accounts Manager"))
    safe_limit = max(1, min(100, int(limit or 25)))
    regime_key = str(regime or "zatca").strip().lower()

    if not frappe.db.exists("DocType", "Sales Invoice"):
        return {
            "erpnext_installed": False,
            "regime": regime_key,
            "results": [],
            "summary": {"total": 0, "PASS": 0, "WARNING": 0, "FAIL": 0},
        }

    invoices = frappe.get_all(
        "Sales Invoice",
        filters={"docstatus": 1},
        fields=[
            "name",
            "company",
            "customer",
            "posting_date",
            "currency",
            "net_total",
            "total_taxes_and_charges",
            "grand_total",
        ],
        order_by="posting_date desc, creation desc",
        limit=safe_limit,
    )

    company_tax_map = {
        c["name"]: c.get("tax_id")
        for c in frappe.get_all("Company", fields=["name", "tax_id"], limit=100)
    }
    customer_names = list({inv["customer"] for inv in invoices if inv.get("customer")})
    cust_map = (
        {
            c["name"]: c
            for c in frappe.get_all(
                "Customer",
                filters={"name": ("in", customer_names)},
                fields=["name", "tax_id", "customer_type"],
            )
        }
        if customer_names
        else {}
    )

    validator_map = {
        "zatca": validate_zatca_invoice,
        "fbr": validate_fbr_invoice,
        "ru": validate_ru_invoice,
        "by": validate_by_invoice,
        "kz": validate_kz_invoice,
        "uz": validate_uz_invoice,
    }
    validator = validator_map.get(regime_key, validate_zatca_invoice)

    results: list[dict[str, Any]] = []
    counts = {"PASS": 0, "WARNING": 0, "FAIL": 0}

    for inv in invoices:
        cust = cust_map.get(inv.get("customer"), {})
        payload = {
            **inv,
            "company_tax_id": company_tax_map.get(inv.get("company")),
            "customer_tax_id": cust.get("tax_id"),
            "customer_type": cust.get("customer_type"),
            "items": [],
        }
        if regime_key in ("fbr", "uz"):
            item_rows = frappe.get_all(
                "Sales Invoice Item",
                filters={"parent": inv["name"]},
                fields=["item_code"],
                limit=50,
            )
            item_codes = list({r["item_code"] for r in item_rows if r.get("item_code")})
            hs_map = (
                {
                    it["name"]: it.get("customs_tariff_number")
                    for it in frappe.get_all(
                        "Item",
                        filters={"name": ("in", item_codes)},
                        fields=["name", "customs_tariff_number"],
                    )
                }
                if item_codes
                else {}
            )
            payload["items"] = [
                {
                    "item_code": r["item_code"],
                    "hs_code": hs_map.get(r["item_code"]),
                    "ikpu_code": hs_map.get(r["item_code"]),
                }
                for r in item_rows
            ]

        res = validator(payload)
        counts[res["status"]] = counts.get(res["status"], 0) + 1
        results.append(res)

    return {
        "erpnext_installed": True,
        "regime": regime_key,
        "summary": {"total": len(results), **counts},
        "results": results,
    }
