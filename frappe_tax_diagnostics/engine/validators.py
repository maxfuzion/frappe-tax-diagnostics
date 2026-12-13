from __future__ import annotations

import base64
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

# GCC & South Asia patterns
_ZATCA_VAT_RE = re.compile(r"^3\d{13}3$")
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})?$")
_FBR_NTN_RE = re.compile(r"^(\d{7}(-\d)?|\d{13})$")
_HS_CODE_RE = re.compile(r"^\d{4}\.\d{4}$|^\d{8}$")

# CIS patterns
_RU_54FZ_TS_RE = re.compile(r"^\d{8}T\d{4}(\d{2})?$")
_RU_FN_RE = re.compile(r"^\d{16}$")
_RU_FP_RE = re.compile(r"^\d{1,10}$")
_RU_KPP_RE = re.compile(r"^\d{4}[0-9A-Z]{2}\d{3}$")
_BY_UID_RE = re.compile(r"^[0-9A-Fa-f]{4}(?:-[0-9A-Fa-f]{4}){5}$|^[0-9A-Fa-f]{24}$")
_KZ_KKM_RE = re.compile(r"^\d{10,16}$")
_KZ_TS_RE = re.compile(r"^\d{8}T\d{6}$|^\d{14}$")
_UZ_TERM_RE = re.compile(r"^[A-Z]{2}\d{10,16}$|^[A-Z0-9]{10,20}$")
_UZ_TS_RE = re.compile(r"^\d{14}$")
_UZ_SIGN_RE = re.compile(r"^\d{10,16}$")
_UZ_STIR_RE = re.compile(r"^\d{9}$")
_UZ_PINFL_RE = re.compile(r"^\d{14}$")
_UZ_IKPU_RE = re.compile(r"^\d{17}$")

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

_BY_UNP_LETTER_MAP = {
    "A": 10,
    "B": 11,
    "C": 12,
    "E": 14,
    "H": 17,
    "K": 20,
    "M": 22,
}


# ---------------------------------------------------------------------------
# National Tax ID & Product Code Checksums (100% offline, deterministic)
# ---------------------------------------------------------------------------


def validate_ru_inn(inn: str) -> tuple[bool, str]:
    """Validate Russian 10-digit (org) or 12-digit (IP) INN with FNS mod-11 checksum."""
    s = str(inn or "").strip()
    if not s.isdigit() or len(s) not in (10, 12):
        return False, "Russian INN must be 10 digits (legal entity) or 12 digits (individual/IP)"
    digits = [int(c) for c in s]
    if len(digits) == 10:
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        chk = (sum(d * w for d, w in zip(digits[:9], weights)) % 11) % 10
        if chk != digits[9]:
            return False, f"Invalid 10-digit INN checksum (expected last digit {chk}, got {digits[9]})"
        return True, "Valid 10-digit Legal Entity INN"
    w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    c11 = (sum(d * w for d, w in zip(digits[:10], w11)) % 11) % 10
    c12 = (sum(d * w for d, w in zip(digits[:11], w12)) % 11) % 10
    if c11 != digits[10] or c12 != digits[11]:
        return False, f"Invalid 12-digit INN checksum (expected tail {c11}{c12}, got {digits[10]}{digits[11]})"
    return True, "Valid 12-digit Individual/IP INN"


def validate_by_unp(unp: str) -> tuple[bool, str]:
    """Validate Belarus 9-character UNP (УНП) with Ministry of Taxes mod-11 checksum."""
    s = str(unp or "").strip().upper()
    if len(s) != 9:
        return False, "Belarus UNP must be exactly 9 characters"
    weights = (29, 23, 19, 17, 13, 7, 5, 3)
    if s.isdigit():
        vals = [int(c) for c in s[:8]]
    elif s[0] in _BY_UNP_LETTER_MAP and s[1:].isdigit():
        vals = [_BY_UNP_LETTER_MAP[s[0]]] + [int(c) for c in s[1:8]]
    else:
        return False, "Belarus UNP must be 9 digits (or valid regional prefix letter + 8 digits)"
    if not s[8].isdigit():
        return False, "Last character of Belarus UNP must be a check digit"
    chk = sum(v * w for v, w in zip(vals, weights)) % 11
    if chk == 10 or chk != int(s[8]):
        return False, f"Invalid Belarus UNP checksum (computed {chk}, got {s[8]})"
    return True, "Valid 9-character Belarus UNP"


def validate_kz_bin_iin(code: str) -> tuple[bool, str]:
    """Validate Kazakhstan 12-digit BIN/IIN using the official two-pass mod-11 algorithm."""
    s = str(code or "").strip()
    if not s.isdigit() or len(s) != 12:
        return False, "Kazakhstan BIN/IIN must be exactly 12 digits"
    digits = [int(c) for c in s]
    w1 = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)
    chk = sum(d * w for d, w in zip(digits[:11], w1)) % 11
    if chk == 10:
        w2 = (3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2)
        chk = sum(d * w for d, w in zip(digits[:11], w2)) % 11
    if chk == 10 or chk != digits[11]:
        return False, f"Invalid Kazakhstan BIN/IIN checksum (computed {chk}, got {digits[11]})"
    kind = "Legal Entity BIN" if digits[4] in (4, 5, 6) else "Individual IIN"
    return True, f"Valid 12-digit Kazakhstan {kind}"


def validate_gs1_gtin14(gtin: str) -> bool:
    """Validate GS1 GTIN-14 mod-10 check digit used in Chestny ZNAK / Electronic Sign / Asl Belgisi."""
    if not gtin.isdigit() or len(gtin) != 14:
        return False
    digits = [int(c) for c in gtin]
    total = sum(d * (3 if idx % 2 == 0 else 1) for idx, d in enumerate(digits[:13]))
    chk = (10 - (total % 10)) % 10
    return chk == digits[13]


# ---------------------------------------------------------------------------
# ZATCA Phase 1/2 Base64 TLV QR Encoder & Decoder
# ---------------------------------------------------------------------------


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
        return {"valid": False, "format": "zatca_tlv", "tags": {}, "issues": ["Empty QR payload"]}

    try:
        raw = base64.b64decode(str(b64_payload).strip(), validate=True)
    except Exception:
        return {"valid": False, "format": "zatca_tlv", "tags": {}, "issues": ["Invalid Base64 encoding"]}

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
        "format": "zatca_tlv",
        "phase": "Phase 2 (Cryptographic Tags Present)" if any(t in tags for t in (6, 7, 8)) else "Phase 1 (Tags 1–5)",
        "tags": {ZATCA_TAG_NAMES.get(k, f"Tag {k}"): v for k, v in sorted(tags.items())},
        "issues": issues,
    }


# ---------------------------------------------------------------------------
# CIS Fiscal QR & GS1 DataMatrix Decoders (RU 54-FZ, GS1, BY SKNO, KZ OFD, UZ Soliq)
# ---------------------------------------------------------------------------


def decode_ru_54fz_qr(payload: str) -> dict[str, Any]:
    """Decode and validate a Russian FNS 54-FZ fiscal receipt QR string."""
    s = str(payload or "").strip()
    qs_str = urlparse(s).query if "://" in s else s.lstrip("?")
    params = {k.lower(): v[0] for k, v in parse_qs(qs_str, keep_blank_values=True).items() if v}
    issues: list[str] = []

    op_names = {"1": "1 — Income (Приход)", "2": "2 — Income Return", "3": "3 — Expense", "4": "4 — Expense Return"}
    required = {
        "t": "Receipt Timestamp (t)",
        "s": "Receipt Total (s)",
        "fn": "Fiscal Drive Number (fn)",
        "i": "Fiscal Document Number (i)",
        "fp": "Fiscal Sign / FPD (fp)",
        "n": "Operation Type (n)",
    }
    for key, label in required.items():
        if not params.get(key):
            issues.append(f"Missing required 54-FZ parameter '{key}' ({label})")

    if params.get("t") and not _RU_54FZ_TS_RE.match(params["t"]):
        issues.append("Timestamp 't' must follow YYYYMMDDTHHMM or YYYYMMDDTHHMMSS")
    if params.get("s"):
        try:
            if float(params["s"]) < 0:
                issues.append("Amount 's' cannot be negative")
        except ValueError:
            issues.append("Amount 's' must be a valid decimal number")
    if params.get("fn") and not _RU_FN_RE.match(params["fn"]):
        issues.append("Fiscal Drive 'fn' must be exactly 16 digits")
    if params.get("i") and (not params["i"].isdigit() or int(params["i"]) <= 0):
        issues.append("Fiscal Document 'i' must be a positive integer")
    if params.get("fp") and not _RU_FP_RE.match(params["fp"]):
        issues.append("Fiscal Sign 'fp' must be 1–10 digits")
    if params.get("n") and params["n"] not in op_names:
        issues.append("Operation Type 'n' must be 1 (Income), 2 (Return), 3 (Expense), or 4 (Expense Return)")

    tags = {}
    if params.get("t"):
        tags["Timestamp (t)"] = params["t"]
    if params.get("s"):
        tags["Total Amount RUB (s)"] = params["s"]
    if params.get("fn"):
        tags["Fiscal Drive / ФН (fn)"] = params["fn"]
    if params.get("i"):
        tags["Fiscal Document / ФД (i)"] = params["i"]
    if params.get("fp"):
        tags["Fiscal Sign / ФПД (fp)"] = params["fp"]
    if params.get("n"):
        tags["Operation Type (n)"] = op_names.get(params["n"], params["n"])

    return {
        "valid": len(issues) == 0,
        "format": "ru_54fz",
        "phase": "Russia FNS 54-FZ Fiscal Receipt QR",
        "tags": tags,
        "issues": issues,
    }


def decode_gs1_marking(payload: str) -> dict[str, Any]:
    """Decode EAEU/CIS GS1 DataMatrix marking code (Chestny ZNAK / Electronic Sign BY / Asl Belgisi UZ)."""
    raw = str(payload or "").strip()
    normalized = raw.replace("<GS>", "\x1d").replace("\\x1d", "\x1d").replace("\\u001d", "\x1d")
    issues: list[str] = []
    tags: dict[str, str] = {}

    if not normalized.startswith("01") or len(normalized) < 18:
        return {
            "valid": False,
            "format": "gs1_marking",
            "phase": "EAEU / CIS GS1 DataMatrix Marking",
            "tags": {},
            "issues": ["GS1 DataMatrix must begin with AI '01' + 14-digit GTIN followed by AI '21' serial"],
        }

    gtin = normalized[2:16]
    tags["AI (01) GTIN-14"] = gtin
    if not validate_gs1_gtin14(gtin):
        issues.append(f"GTIN-14 '{gtin}' failed GS1 mod-10 check digit validation")

    rest = normalized[16:]
    if not rest.startswith("21"):
        issues.append("Missing AI '21' (Serial Number) immediately after GTIN-14")
    else:
        after_21 = rest[2:]
        segments = after_21.split("\x1d") if "\x1d" in after_21 else re.split(r"\s+", after_21)
        serial = segments[0]
        if not serial:
            issues.append("AI '21' Serial Number is empty")
        else:
            tags["AI (21) Serial Number"] = serial

        has_crypto = False
        for seg in segments[1:]:
            if seg.startswith("91") and len(seg) >= 6:
                tags["AI (91) Verification Key"] = seg[2:]
            elif seg.startswith("92") and len(seg) >= 6:
                tags["AI (92) Crypto Signature"] = f"{seg[2:14]}... ({len(seg) - 2} chars)"
                has_crypto = True
            elif seg.startswith("93") and len(seg) >= 6:
                tags["AI (93) Crypto Code (4-char / Short)"] = seg[2:]
                has_crypto = True
            elif seg:
                tags[f"AI ({seg[:2]}) Extended"] = seg[2:]

        if not has_crypto:
            issues.append("Missing cryptographic verification block (AI '91'+'92' for Chestny ZNAK or AI '93' for short marking)")

    return {
        "valid": len(issues) == 0,
        "format": "gs1_marking",
        "phase": "EAEU / CIS GS1 DataMatrix (Chestny ZNAK · Electronic Sign · Asl Belgisi)",
        "tags": tags,
        "issues": issues,
    }


def decode_by_skno_qr(payload: str) -> dict[str, Any]:
    """Decode and validate a Belarus SKNO / SKKO fiscal receipt URL, pipe record, or 24-hex UID."""
    s = str(payload or "").strip()
    issues: list[str] = []
    tags: dict[str, str] = {}

    if "://" in s or "uid=" in s.lower() or "unp=" in s.lower():
        parsed = urlparse(s)
        params = {k.lower(): v[0] for k, v in parse_qs(parsed.query if "://" in s else s, keep_blank_values=True).items() if v}
        uid = params.get("uid") or params.get("ui") or ""
        unp = params.get("unp") or ""
        amount = params.get("s") or params.get("sum") or ""
        ts = params.get("t") or ""
        if parsed.netloc:
            tags["Verification Host"] = parsed.netloc
        if not uid:
            issues.append("Missing SKNO Receipt UID ('uid')")
        else:
            tags["SKNO Receipt UID"] = uid
            if not _BY_UID_RE.match(uid):
                issues.append("SKNO UID must be 24 hex characters (grouped XXXX-XXXX-XXXX-XXXX-XXXX-XXXX or continuous)")
        if not unp:
            issues.append("Missing Seller UNP ('unp')")
        else:
            tags["Seller UNP (УНП)"] = unp
            ok_unp, msg = validate_by_unp(unp)
            if not ok_unp:
                issues.append(msg)
        if amount:
            tags["Receipt Total BYN"] = amount
            try:
                if float(amount) < 0:
                    issues.append("Receipt amount cannot be negative")
            except ValueError:
                issues.append("Receipt amount must be numeric")
        if ts:
            tags["Timestamp"] = ts
            if not _RU_54FZ_TS_RE.match(ts):
                issues.append("Timestamp must follow YYYYMMDDTHHMM or YYYYMMDDTHHMMSS")
    elif _BY_UID_RE.match(s):
        tags["SKNO Receipt UID"] = s
    else:
        issues.append("Unrecognized Belarus SKNO format; expected check.skko.by URL with uid & unp or 24-hex UID")

    return {
        "valid": len(issues) == 0,
        "format": "by_skno",
        "phase": "Belarus SKNO / SKKO Fiscal Receipt & UNP",
        "tags": tags,
        "issues": issues,
    }


def decode_kz_ofd_qr(payload: str) -> dict[str, Any]:
    """Decode and validate a Kazakhstan OFD (Kazakhtelecom / Transtelecom / Webkassa) fiscal receipt QR URL."""
    s = str(payload or "").strip()
    parsed = urlparse(s)
    qs_str = parsed.query if "://" in s else s.lstrip("?")
    params = {k.lower(): v[0] for k, v in parse_qs(qs_str, keep_blank_values=True).items() if v}
    issues: list[str] = []
    tags: dict[str, str] = {}

    if parsed.netloc:
        tags["OFD Portal Host"] = parsed.netloc
        if not any(h in parsed.netloc.lower() for h in ("oofd.kz", "ofd", "kkm.kz", "kgd.gov.kz", "webkassa.kz")):
            issues.append(f"Host '{parsed.netloc}' is not a recognized Kazakhstan OFD verification domain")

    for k, lbl in (("i", "Fiscal Sign (i)"), ("f", "KKM Registration ID (f)"), ("s", "Total Amount KZT (s)"), ("t", "Timestamp (t)")):
        if not params.get(k):
            issues.append(f"Missing required Kazakhstan OFD parameter '{k}' ({lbl})")

    if params.get("i"):
        tags["Fiscal Sign / ФП (i)"] = params["i"]
        if not params["i"].isdigit():
            issues.append("Fiscal Sign 'i' must be numeric")
    if params.get("f"):
        tags["KKM Reg ID / РНМ (f)"] = params["f"]
        if not _KZ_KKM_RE.match(params["f"]):
            issues.append("KKM Registration ID 'f' must be 10–16 digits")
    if params.get("s"):
        tags["Total Amount KZT (s)"] = params["s"]
        try:
            if float(params["s"]) < 0:
                issues.append("Amount 's' cannot be negative")
        except ValueError:
            issues.append("Amount 's' must be a valid decimal number")
    if params.get("t"):
        tags["Timestamp (t)"] = params["t"]
        if not _KZ_TS_RE.match(params["t"]):
            issues.append("Timestamp 't' must follow YYYYMMDDTHHMMSS or YYYYMMDDHHMMSS")

    return {
        "valid": len(issues) == 0,
        "format": "kz_ofd",
        "phase": "Kazakhstan OFD / Webkassa Fiscal Receipt QR",
        "tags": tags,
        "issues": issues,
    }


def decode_uz_soliq_qr(payload: str) -> dict[str, Any]:
    """Decode and validate an Uzbekistan Soliq OFD (ofd.soliq.uz) fiscal receipt QR URL."""
    s = str(payload or "").strip()
    parsed = urlparse(s)
    qs_str = parsed.query if "://" in s else s.lstrip("?")
    params = {k.lower(): v[0] for k, v in parse_qs(qs_str, keep_blank_values=True).items() if v}
    issues: list[str] = []
    tags: dict[str, str] = {}

    if parsed.netloc:
        tags["Soliq OFD Host"] = parsed.netloc
        if "soliq.uz" not in parsed.netloc.lower():
            issues.append(f"Host '{parsed.netloc}' is not an official ofd.soliq.uz verification domain")

    for k, lbl in (("t", "Terminal / FM ID (t)"), ("r", "Receipt Counter (r)"), ("c", "Timestamp YYYYMMDDHHMMSS (c)"), ("s", "Fiscal Sign (s)")):
        if not params.get(k):
            issues.append(f"Missing required Uzbekistan Soliq parameter '{k}' ({lbl})")

    if params.get("t"):
        tags["Terminal / Fiscal Module ID (t)"] = params["t"]
        if not _UZ_TERM_RE.match(params["t"]):
            issues.append("Terminal ID 't' must be 10–20 uppercase alphanumeric characters (e.g. UZ170703100189)")
    if params.get("r"):
        tags["Receipt Counter (r)"] = params["r"]
        if not params["r"].isdigit() or int(params["r"]) <= 0:
            issues.append("Receipt Counter 'r' must be a positive integer")
    if params.get("c"):
        tags["Timestamp (c)"] = params["c"]
        if not _UZ_TS_RE.match(params["c"]):
            issues.append("Timestamp 'c' must be 14 digits (YYYYMMDDHHMMSS)")
    if params.get("s"):
        tags["Fiscal Sign (s)"] = params["s"]
        if not _UZ_SIGN_RE.match(params["s"]):
            issues.append("Fiscal Sign 's' must be 10–16 digits")

    return {
        "valid": len(issues) == 0,
        "format": "uz_soliq",
        "phase": "Uzbekistan Soliq OFD Fiscal Receipt QR",
        "tags": tags,
        "issues": issues,
    }


def inspect_fiscal_string(payload: str, fmt: str = "auto") -> dict[str, Any]:
    """Auto-detect or explicitly decode ZATCA TLV, RU 54-FZ, GS1 Marking, BY SKNO, KZ OFD, or UZ Soliq strings."""
    s = str(payload or "").strip()
    mode = str(fmt or "auto").strip().lower()
    if mode == "auto":
        low = s.lower()
        if "soliq.uz" in low or ("t=" in low and "r=" in low and "c=" in low and "s=" in low):
            mode = "uz_soliq"
        elif "oofd.kz" in low or "webkassa.kz" in low or "kgd.gov.kz" in low or ("i=" in low and "f=" in low and "s=" in low and "fn=" not in low):
            mode = "kz_ofd"
        elif "skko.by" in low or "unp=" in low or _BY_UID_RE.match(s):
            mode = "by_skno"
        elif "fn=" in low and "fp=" in low:
            mode = "ru_54fz"
        elif s.startswith("01") and len(s) >= 20 and s[16:18] == "21":
            mode = "gs1_marking"
        else:
            mode = "zatca_tlv"

    dispatch = {
        "zatca_tlv": decode_zatca_tlv,
        "zatca": decode_zatca_tlv,
        "ru_54fz": decode_ru_54fz_qr,
        "ru": decode_ru_54fz_qr,
        "gs1_marking": decode_gs1_marking,
        "gs1": decode_gs1_marking,
        "by_skno": decode_by_skno_qr,
        "by": decode_by_skno_qr,
        "kz_ofd": decode_kz_ofd_qr,
        "kz": decode_kz_ofd_qr,
        "uz_soliq": decode_uz_soliq_qr,
        "uz": decode_uz_soliq_qr,
    }
    fn = dispatch.get(mode, decode_zatca_tlv)
    return fn(s)


# ---------------------------------------------------------------------------
# Sales Invoice Compliance Readiness Validators (All 6 Regimes)
# ---------------------------------------------------------------------------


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


def validate_ru_invoice(inv: dict[str, Any]) -> dict[str, Any]:
    """Read-only Russia FNS / UPD / 54-FZ readiness validator (INN checksum, KPP, RUB currency, VAT math)."""
    errors: list[str] = []
    warnings: list[str] = []

    seller_inn = str(inv.get("company_tax_id") or "").strip()
    if not seller_inn:
        errors.append("Company INN (ИНН) is missing")
    else:
        ok, msg = validate_ru_inn(seller_inn)
        if not ok:
            errors.append(f"Company INN: {msg}")

    buyer_inn = str(inv.get("customer_tax_id") or "").strip()
    if inv.get("customer_type") == "Company" and not buyer_inn:
        errors.append("B2B UPD/Invoice requires Buyer INN (ИНН)")
    elif buyer_inn:
        ok, msg = validate_ru_inn(buyer_inn)
        if not ok:
            errors.append(f"Buyer INN: {msg}")

    kpp = str(inv.get("company_kpp") or "").strip()
    if kpp and not _RU_KPP_RE.match(kpp):
        errors.append(f"Company KPP '{kpp}' must be 9 characters (NNNNXXNNN)")

    currency = str(inv.get("currency") or "").upper()
    if currency and currency != "RUB":
        warnings.append(f"Invoice currency is {currency}; Russian UPD/FNS reporting requires RUB equivalent")

    net = float(inv.get("net_total") or 0)
    tax = float(inv.get("total_taxes_and_charges") or 0)
    grand = float(inv.get("grand_total") or 0)
    if abs((net + tax) - grand) > 0.05:
        errors.append(f"Math mismatch: net ({net:.2f}) + VAT ({tax:.2f}) != grand_total ({grand:.2f})")

    return {
        "invoice": inv.get("name", "UNSAVED"),
        "regime": "Russia FNS / 54-FZ",
        "status": "FAIL" if errors else ("WARNING" if warnings else "PASS"),
        "errors": errors,
        "warnings": warnings,
    }


def validate_by_invoice(inv: dict[str, Any]) -> dict[str, Any]:
    """Read-only Belarus SKNO / ESChF readiness validator (9-char UNP mod-11 checksum, BYN, VAT math)."""
    errors: list[str] = []
    warnings: list[str] = []

    seller_unp = str(inv.get("company_tax_id") or "").strip()
    if not seller_unp:
        errors.append("Company UNP (УНП) is missing")
    else:
        ok, msg = validate_by_unp(seller_unp)
        if not ok:
            errors.append(f"Company UNP: {msg}")

    buyer_unp = str(inv.get("customer_tax_id") or "").strip()
    if inv.get("customer_type") == "Company" and not buyer_unp:
        errors.append("B2B ESChF (ЭСЧФ) requires Buyer 9-char UNP (УНП)")
    elif buyer_unp:
        ok, msg = validate_by_unp(buyer_unp)
        if not ok:
            errors.append(f"Buyer UNP: {msg}")

    currency = str(inv.get("currency") or "").upper()
    if currency and currency != "BYN":
        warnings.append(f"Invoice currency is {currency}; ESChF portal requires BYN National Bank rate conversion")

    net = float(inv.get("net_total") or 0)
    tax = float(inv.get("total_taxes_and_charges") or 0)
    grand = float(inv.get("grand_total") or 0)
    if abs((net + tax) - grand) > 0.05:
        errors.append(f"Math mismatch: net ({net:.2f}) + VAT ({tax:.2f}) != grand_total ({grand:.2f})")

    return {
        "invoice": inv.get("name", "UNSAVED"),
        "regime": "Belarus SKNO / ESChF",
        "status": "FAIL" if errors else ("WARNING" if warnings else "PASS"),
        "errors": errors,
        "warnings": warnings,
    }


def validate_kz_invoice(inv: dict[str, Any]) -> dict[str, Any]:
    """Read-only Kazakhstan OFD / IS ESF readiness validator (12-digit BIN/IIN checksum, KZT, VAT math)."""
    errors: list[str] = []
    warnings: list[str] = []

    seller_bin = str(inv.get("company_tax_id") or "").strip()
    if not seller_bin:
        errors.append("Company BIN (БИН) is missing")
    else:
        ok, msg = validate_kz_bin_iin(seller_bin)
        if not ok:
            errors.append(f"Company BIN: {msg}")

    buyer_bin = str(inv.get("customer_tax_id") or "").strip()
    if inv.get("customer_type") == "Company" and not buyer_bin:
        errors.append("IS ESF (ИС ЭСФ) B2B invoice requires Buyer 12-digit BIN/IIN")
    elif buyer_bin:
        ok, msg = validate_kz_bin_iin(buyer_bin)
        if not ok:
            errors.append(f"Buyer BIN/IIN: {msg}")

    currency = str(inv.get("currency") or "").upper()
    if currency and currency != "KZT":
        warnings.append(f"Invoice currency is {currency}; IS ESF reporting requires KZT exchange rate field")

    net = float(inv.get("net_total") or 0)
    tax = float(inv.get("total_taxes_and_charges") or 0)
    grand = float(inv.get("grand_total") or 0)
    if abs((net + tax) - grand) > 0.5:
        errors.append(f"Math mismatch: net ({net:.2f}) + VAT ({tax:.2f}) != grand_total ({grand:.2f})")

    return {
        "invoice": inv.get("name", "UNSAVED"),
        "regime": "Kazakhstan OFD / IS ESF",
        "status": "FAIL" if errors else ("WARNING" if warnings else "PASS"),
        "errors": errors,
        "warnings": warnings,
    }


def validate_uz_invoice(inv: dict[str, Any]) -> dict[str, Any]:
    """Read-only Uzbekistan Soliq OFD / E-Factura validator (9-digit STIR, 14-digit PINFL, 17-digit IKPU/MXIK)."""
    errors: list[str] = []
    warnings: list[str] = []

    seller_stir = str(inv.get("company_tax_id") or "").strip()
    if not seller_stir:
        errors.append("Company STIR / INN (9 digits) is missing")
    elif not _UZ_STIR_RE.match(seller_stir):
        errors.append(f"Company STIR '{seller_stir}' must be exactly 9 digits")

    buyer_id = str(inv.get("customer_tax_id") or "").strip()
    if not buyer_id:
        warnings.append("Buyer STIR (9 digits) or PINFL (14 digits) missing for Soliq E-Factura")
    elif not (_UZ_STIR_RE.match(buyer_id) or _UZ_PINFL_RE.match(buyer_id)):
        errors.append(f"Buyer ID '{buyer_id}' must be 9-digit STIR or 14-digit PINFL")

    items: list[dict[str, Any]] = inv.get("items") or []
    if not items:
        errors.append("Invoice has 0 line items")
    else:
        bad_ikpu = [
            it.get("item_code") or "Row"
            for it in items
            if not _UZ_IKPU_RE.match(str(it.get("ikpu_code") or it.get("hs_code") or "").strip())
        ]
        if bad_ikpu:
            errors.append(f"Missing/invalid 17-digit IKPU (MXIK) code on {len(bad_ikpu)} item(s): {', '.join(bad_ikpu[:3])}")

    currency = str(inv.get("currency") or "").upper()
    if currency and currency != "UZS":
        warnings.append(f"Invoice currency is {currency}; Soliq OFD domestic receipts require UZS amounts")

    net = float(inv.get("net_total") or 0)
    tax = float(inv.get("total_taxes_and_charges") or 0)
    grand = float(inv.get("grand_total") or 0)
    if abs((net + tax) - grand) > 1.0:
        errors.append(f"Math mismatch: net ({net:.2f}) + VAT ({tax:.2f}) != grand_total ({grand:.2f})")

    return {
        "invoice": inv.get("name", "UNSAVED"),
        "regime": "Uzbekistan Soliq / IKPU",
        "status": "FAIL" if errors else ("WARNING" if warnings else "PASS"),
        "errors": errors,
        "warnings": warnings,
    }
