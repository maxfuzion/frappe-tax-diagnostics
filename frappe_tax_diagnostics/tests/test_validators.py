import unittest

from frappe_tax_diagnostics.engine.validators import (
    decode_by_skno_qr,
    decode_gs1_marking,
    decode_kz_ofd_qr,
    decode_ru_54fz_qr,
    decode_uz_soliq_qr,
    decode_zatca_tlv,
    encode_zatca_tlv,
    inspect_fiscal_string,
    validate_by_invoice,
    validate_by_unp,
    validate_fbr_invoice,
    validate_kz_bin_iin,
    validate_kz_invoice,
    validate_ru_inn,
    validate_ru_invoice,
    validate_uz_invoice,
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

    def test_ru_54fz_and_inn_checksum(self):
        ok_qr = decode_ru_54fz_qr("t=20261212T1430&s=15400.00&fn=9960440300123456&i=4182&fp=3190482716&n=1")
        self.assertTrue(ok_qr["valid"])
        self.assertEqual(ok_qr["format"], "ru_54fz")

        bad_qr = decode_ru_54fz_qr("t=2026-12-12&s=-10&fn=12345&i=0&fp=abc&n=9")
        self.assertFalse(bad_qr["valid"])
        self.assertGreaterEqual(len(bad_qr["issues"]), 4)

        self.assertTrue(validate_ru_inn("7707083893")[0])
        self.assertFalse(validate_ru_inn("7707083894")[0])

        inv_ok = validate_ru_invoice({
            "name": "SINV-RU-01",
            "company_tax_id": "7707083893",
            "customer_type": "Company",
            "customer_tax_id": "7736207543",
            "currency": "RUB",
            "net_total": 10000.0,
            "total_taxes_and_charges": 2000.0,
            "grand_total": 12000.0,
        })
        self.assertEqual(inv_ok["status"], "PASS")

    def test_gs1_marking_decoder(self):
        ok = decode_gs1_marking("0104607001234562215AbC987654321<GS>91EE06<GS>92dGVzdGNyeXB0b3NpZ25hdHVyZTEyMzQ1Njc4OTA=")
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["tags"]["AI (01) GTIN-14"], "04607001234562")

        bad = decode_gs1_marking("0104607001234569215AbC")
        self.assertFalse(bad["valid"])
        self.assertGreaterEqual(len(bad["issues"]), 2)

    def test_by_skno_and_unp_checksum(self):
        self.assertTrue(validate_by_unp("191763850")[0])
        self.assertFalse(validate_by_unp("191763859")[0])

        ok = decode_by_skno_qr("https://check.skko.by/?uid=A1B2-C3D4-E5F6-1029-3847-56AB&unp=191763850&s=245.50&t=20261212T1430")
        self.assertTrue(ok["valid"])

        inv_ok = validate_by_invoice({
            "name": "SINV-BY-01",
            "company_tax_id": "191763850",
            "customer_type": "Company",
            "customer_tax_id": "100234568",
            "currency": "BYN",
            "net_total": 1000.0,
            "total_taxes_and_charges": 200.0,
            "grand_total": 1200.0,
        })
        self.assertEqual(inv_ok["status"], "PASS")

    def test_kz_ofd_and_bin_checksum(self):
        self.assertTrue(validate_kz_bin_iin("180540012343")[0])
        self.assertFalse(validate_kz_bin_iin("180540012349")[0])

        ok = decode_kz_ofd_qr("https://consumer.oofd.kz?i=1234567890&f=010101234567&s=45000.00&t=20261212T143000")
        self.assertTrue(ok["valid"])

        inv_ok = validate_kz_invoice({
            "name": "SINV-KZ-01",
            "company_tax_id": "180540012343",
            "customer_type": "Company",
            "customer_tax_id": "210340056782",
            "currency": "KZT",
            "net_total": 100000.0,
            "total_taxes_and_charges": 12000.0,
            "grand_total": 112000.0,
        })
        self.assertEqual(inv_ok["status"], "PASS")

    def test_uz_soliq_and_ikpu_validator(self):
        ok = decode_uz_soliq_qr("https://ofd.soliq.uz/check?t=UZ170703100189&r=643&c=20261212143000&s=248429044289")
        self.assertTrue(ok["valid"])
        self.assertEqual(inspect_fiscal_string("https://ofd.soliq.uz/check?t=UZ170703100189&r=643&c=20261212143000&s=248429044289")["format"], "uz_soliq")

        inv_ok = validate_uz_invoice({
            "name": "SINV-UZ-01",
            "company_tax_id": "200523221",
            "customer_tax_id": "301234567",
            "currency": "UZS",
            "net_total": 1000000.0,
            "total_taxes_and_charges": 120000.0,
            "grand_total": 1120000.0,
            "items": [{"item_code": "DAIRY-01", "ikpu_code": "00401001001000001"}],
        })
        self.assertEqual(inv_ok["status"], "PASS")

        inv_bad = validate_uz_invoice({
            "name": "SINV-UZ-02",
            "company_tax_id": "12345",
            "customer_tax_id": "123",
            "currency": "UZS",
            "net_total": 1000.0,
            "total_taxes_and_charges": 120.0,
            "grand_total": 1120.0,
            "items": [{"item_code": "DAIRY-01", "ikpu_code": "1234"}],
        })
        self.assertEqual(inv_bad["status"], "FAIL")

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
