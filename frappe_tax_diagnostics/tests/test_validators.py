import unittest

from frappe_tax_diagnostics.engine.validators import (
    decode_zatca_tlv,
    encode_zatca_tlv,
    validate_fbr_invoice,
    validate_zatca_invoice,
)


class TestFrappeTaxDiagnostics(unittest.TestCase):
    def test_zatca_tlv_roundtrip_valid(self):
        b64 = encode_zatca_tlv(
            "MaxFuzion Trading LLC",
            "310122393500003",
            "2026-12-12T10:30:00Z",
            1150.00,
            150.00,
        )
        decoded = decode_zatca_tlv(b64)
        self.assertTrue(decoded["valid"])
        self.assertEqual(decoded["tags"]["VAT Registration Number"], "310122393500003")

    def test_zatca_invalid_vat_flagged(self):
        b64 = encode_zatca_tlv("Test Co", "12345", "2026-12-12T10:30:00Z", 100.0, 15.0)
        decoded = decode_zatca_tlv(b64)
        self.assertFalse(decoded["valid"])
        self.assertTrue(any("15 digits" in msg for msg in decoded["issues"]))

    def test_zatca_and_fbr_invoice_validators(self):
        ok_zatca = validate_zatca_invoice(
            {
                "name": "SINV-001",
                "company_tax_id": "310122393500003",
                "customer_type": "Company",
                "customer_tax_id": "300000000000003",
                "currency": "SAR",
                "posting_date": "2026-12-12",
                "net_total": 1000.0,
                "total_taxes_and_charges": 150.0,
                "grand_total": 1150.0,
            }
        )
        self.assertEqual(ok_zatca["status"], "PASS")

        bad_fbr = validate_fbr_invoice(
            {
                "name": "SINV-PK-01",
                "company_tax_id": "123",
                "customer_tax_id": "",
                "net_total": 1000.0,
                "total_taxes_and_charges": 180.0,
                "grand_total": 1180.0,
                "items": [{"item_code": "ITEM-1", "hs_code": ""}],
            }
        )
        self.assertEqual(bad_fbr["status"], "FAIL")
        self.assertGreaterEqual(len(bad_fbr["errors"]), 2)


if __name__ == "__main__":
    unittest.main()
