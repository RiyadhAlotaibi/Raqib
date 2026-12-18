# Raqib - personal data discovery and compliance scanner
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Detectors for personal data, tuned for Saudi formats.

Every value detector validates what it matches (Luhn for national IDs and cards,
mod-97 for IBANs), so random digit strings are not reported as personal data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    key: str
    label: str
    label_ar: str
    group: str
    sensitivity: str  # personal, sensitive, critical
    name_hint: str


CATEGORIES: dict[str, Category] = {c.key: c for c in [
    Category("national_id", "National ID / Iqama", "رقم الهوية / الإقامة", "identity", "critical",
             r"national.?id|\bnid\b|id.?(number|no)\b|iqama|civil.?id|identity|هوي|إقام|اقام|سجل.?مدني"),
    Category("passport", "Passport number", "رقم الجواز", "identity", "critical", r"passport|جواز"),
    Category("name", "Full name", "الاسم", "identity", "personal",
             r"^(full_?|first_?|last_?|middle_?|family_?|customer_?|patient_?|employee_?|client_?|user_?)?name(_?ar|_?en)?$|^name_|اسم"),
    Category("birth_date", "Date of birth", "تاريخ الميلاد", "identity", "personal", r"birth|\bdob\b|^dob|ميلاد"),
    Category("phone", "Mobile number", "رقم الجوال", "contact", "personal",
             r"phone|mobile|msisdn|\btel\b|^tel|cell|whatsapp|جوال|هاتف|موبايل"),
    Category("email", "Email address", "البريد الإلكتروني", "contact", "personal", r"e.?mail|بريد"),
    Category("address", "Address", "العنوان", "contact", "personal",
             r"address|street|district|postal|zip.?code|national.?address|عنوان|الحي|الشارع"),
    Category("iban", "Bank account (IBAN)", "الحساب البنكي (آيبان)", "financial", "critical", r"iban|ايبان|آيبان"),
    Category("card", "Payment card number", "رقم بطاقة الدفع", "financial", "critical",
             r"card.?(no|num)|\bpan\b|cc.?num|credit.?card|بطاقة"),
    Category("salary", "Salary / income", "الراتب / الدخل", "financial", "sensitive", r"salary|income|wage|راتب|دخل"),
    Category("health", "Health data", "بيانات صحية", "sensitive", "sensitive",
             r"diagnos|medical|health|blood|allerg|disease|condition|prescription|medication|\bicd|تشخيص|صحي|طبي|مرض|فصيلة|دواء"),
    Category("password", "Password", "كلمة المرور", "credential", "critical", r"passw|pwd|^pass$|كلمة.?(ال)?مرور"),
    Category("ip", "IP address", "عنوان IP", "online", "personal", r"(^|_)ip(_?addr(ess)?)?$|remote.?addr|client.?ip"),
]}

# Categories whose values can be recognised by content, with the pattern used to find them inside text.
VALUE_PATTERNS: dict[str, re.Pattern] = {
    "card": re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])"),
    "iban": re.compile(r"\bSA\d{2}(?: ?\d){20}\b", re.IGNORECASE),
    "national_id": re.compile(r"(?<!\d)[12]\d{9}(?!\d)"),
    "phone": re.compile(r"(?<![\d+])(?:\+966|00966|966|0)?5\d{8}(?!\d)"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "ip": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
}

HASH_PATTERNS = [
    re.compile(r"^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$"),  # bcrypt
    re.compile(r"^\$argon2(id|i|d)\$"),
    re.compile(r"^(pbkdf2|scrypt)[:$_]"),
    re.compile(r"^\$[56]\$"),  # sha-crypt
    re.compile(r"^[a-f0-9]{64}$|^[a-f0-9]{128}$", re.IGNORECASE),
]


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def digits_only(value: str) -> str:
    return re.sub(r"\D", "", value)


def valid_national_id(value: str) -> bool:
    v = value.strip()
    return len(v) == 10 and v.isdigit() and v[0] in "12" and luhn_ok(v)


def iban_checksum(iban: str) -> int:
    rearranged = iban[4:] + iban[:4]
    return int("".join(str(int(c, 36)) for c in rearranged)) % 97


def valid_iban(value: str) -> bool:
    v = value.replace(" ", "").upper()
    return bool(re.fullmatch(r"SA\d{22}", v)) and iban_checksum(v) == 1


def valid_card(value: str) -> bool:
    d = digits_only(value)
    if not 13 <= len(d) <= 19 or not re.fullmatch(r"[\d -]+", value.strip()):
        return False
    return bool(re.match(r"4|5[1-5]|2[2-7]|3[47]|6(011|5)|9", d)) and luhn_ok(d)


def valid_phone(value: str) -> bool:
    return bool(re.fullmatch(r"(?:\+966|00966|966|0)?5\d{8}", re.sub(r"[\s-]", "", value.strip())))


def valid_email(value: str) -> bool:
    return bool(re.fullmatch(VALUE_PATTERNS["email"].pattern, value.strip()))


def valid_ip(value: str) -> bool:
    return bool(re.fullmatch(VALUE_PATTERNS["ip"].pattern, value.strip()))


def valid_passport(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Z]\d{7,8}", value.strip().upper()))


VALIDATORS = {
    "card": valid_card,
    "iban": valid_iban,
    "national_id": valid_national_id,
    "phone": valid_phone,
    "email": valid_email,
    "ip": valid_ip,
}


def is_hashed(value: str) -> bool:
    return any(p.search(value.strip()) for p in HASH_PATTERNS)


def name_category(column: str) -> str | None:
    name = column.strip().lower()
    for key, cat in CATEGORIES.items():
        if re.search(cat.name_hint, name):
            return key
    return None


def find_embedded(text: str) -> dict[str, list[str]]:
    """Personal data found inside free text, validated, by category."""
    found: dict[str, list[str]] = {}
    taken: list[tuple[int, int]] = []
    for key, pattern in VALUE_PATTERNS.items():  # order matters: cards before IDs before phones
        for m in pattern.finditer(text):
            span = m.span()
            if any(a < span[1] and span[0] < b for a, b in taken):
                continue
            raw = m.group(0)
            if VALIDATORS[key](raw):
                found.setdefault(key, []).append(raw)
                taken.append(span)
    return found


def redact(value: str, category: str | None = None) -> str:
    """Show just enough of a value to recognise it, never the whole thing."""
    v = str(value).strip()
    if category == "email" and "@" in v:
        user, _, domain = v.partition("@")
        return f"{user[:1]}{'•' * 3}@{domain}"
    if category in {"password", "health", "salary"}:
        return "•" * 8
    if len(v) <= 4:
        return "•" * len(v)
    keep = 2 if len(v) < 12 else 4
    return v[:2] + "•" * (len(v) - 2 - keep) + v[-keep:]


@dataclass
class ColumnVerdict:
    category: str | None = None
    confidence: float = 0.0
    method: str = ""
    matches: int = 0
    sample: int = 0
    examples: list[str] = field(default_factory=list)
    embedded: dict[str, int] = field(default_factory=dict)
    hashed_ratio: float | None = None

    def to_dict(self) -> dict:
        return {
            "category": self.category, "confidence": round(self.confidence, 2), "method": self.method,
            "matches": self.matches, "sample": self.sample, "examples": self.examples,
            "embedded": self.embedded, "hashed_ratio": self.hashed_ratio,
        }


def classify_column(column: str, values: list) -> ColumnVerdict:
    """Decide what kind of personal data a column holds from its name and a sample of its values."""
    texts = [str(v).strip() for v in values if v is not None and str(v).strip() != ""]
    verdict = ColumnVerdict(sample=len(texts))
    hinted = name_category(column)

    best_key, best_hits = None, 0
    if texts:
        for key, check in VALIDATORS.items():
            hits = sum(1 for t in texts if check(t))
            if hits > best_hits:
                best_key, best_hits = key, hits
        if hinted == "passport":
            hits = sum(1 for t in texts if valid_passport(t))
            if hits > best_hits:
                best_key, best_hits = "passport", hits

    if best_key and best_hits / len(texts) >= 0.5:
        ratio = best_hits / len(texts)
        verdict.category, verdict.method, verdict.matches = best_key, "content", best_hits
        verdict.confidence = min(0.99, 0.6 + 0.35 * ratio + (0.05 if hinted == best_key else 0))
        verdict.examples = [redact(t, best_key) for t in texts if VALIDATORS.get(best_key, valid_passport)(t)][:2]
    elif hinted and (texts or hinted in {"password", "health"}):
        verdict.category, verdict.method = hinted, "name"
        verdict.matches = len(texts)
        verdict.confidence = 0.75 if hinted not in VALIDATORS else 0.5
        verdict.examples = [redact(t, hinted) for t in texts[:2]]

    if verdict.category == "password" and texts:
        verdict.hashed_ratio = round(sum(1 for t in texts if is_hashed(t)) / len(texts), 2)

    if verdict.category is None and texts:
        avg_len = sum(len(t) for t in texts) / len(texts)
        if avg_len >= 20 or any(" " in t for t in texts[:50]):
            counts: dict[str, int] = {}
            examples: list[str] = []
            for t in texts:
                for key, hits in find_embedded(t).items():
                    counts[key] = counts.get(key, 0) + len(hits)
                    if len(examples) < 2:
                        examples.append(f"{CATEGORIES[key].label}: {redact(hits[0], key)}")
            if counts:
                verdict.embedded = counts
                verdict.method = "free-text"
                verdict.matches = sum(counts.values())
                verdict.examples = examples
                verdict.confidence = 0.9
    return verdict
