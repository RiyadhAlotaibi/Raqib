# Raqib - personal data discovery and compliance scanner
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Make a safe copy of a SQLite database for development, testing and analytics.

Masking is deterministic for a given secret: the same national ID always becomes the same
fake national ID, so joins and duplicates still behave the same. Fake values keep their
format and pass the same checksums, so applications that validate input keep working.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import shutil
import sqlite3
from pathlib import Path

from raqib.detectors import VALIDATORS, VALUE_PATTERNS, classify_column, iban_checksum, luhn_ok


class Masker:
    def __init__(self, secret: str | None = None):
        self.key = (secret or secrets.token_hex(16)).encode()

    def _digits(self, value: str, n: int, tag: str) -> str:
        digest = hmac.new(self.key, f"{tag}:{value}".encode(), hashlib.sha256).hexdigest()
        return "".join(str(int(digest[i:i + 2], 16) % 10) for i in range(0, 2 * n, 2))

    def _luhn(self, body: str) -> str:
        return next(body + str(d) for d in range(10) if luhn_ok(body + str(d)))

    def national_id(self, v: str) -> str:
        first = v.strip()[:1] if v.strip()[:1] in "12" else "1"
        return self._luhn(first + self._digits(v, 8, "nid"))

    def phone(self, v: str) -> str:
        return "05" + self._digits(v, 8, "phone")

    def email(self, v: str) -> str:
        return f"user_{self._digits(v, 8, 'email')}@example.com"

    def iban(self, v: str) -> str:
        bban = "00" + self._digits(v, 18, "iban")
        return f"SA{98 - iban_checksum('SA00' + bban):02d}{bban}"

    def card(self, v: str) -> str:
        return self._luhn("4000" + self._digits(v, 11, "card"))

    def ip(self, v: str) -> str:
        d = self._digits(v, 6, "ip")
        return f"10.{int(d[:3]) % 256}.{int(d[3:]) % 256}.1"

    def name(self, v: str) -> str:
        return f"Person {self._digits(v, 5, 'name')}"

    def passport(self, v: str) -> str:
        return "X" + self._digits(v, 8, "passport")

    def value(self, category: str, v):
        if v is None:
            return None
        text = str(v)
        if category in {"national_id", "phone", "email", "iban", "card", "ip", "name", "passport"}:
            return getattr(self, category)(text)
        if category == "birth_date":
            return text[:4] + "-01-01" if re.match(r"\d{4}", text) else None
        if category == "salary":
            try:
                return round(float(v) / 5000) * 5000
            except ValueError:
                return None
        if category == "password":
            return "!masked"
        if category in {"address", "health"}:
            return "[masked]"
        return text

    def text(self, v):
        """Replace personal data found inside free text, keep the rest of the sentence."""
        if v is None:
            return None
        out = str(v)
        for key, pattern in VALUE_PATTERNS.items():
            out = pattern.sub(lambda m: self.value(key, m.group(0)) if VALIDATORS[key](m.group(0)) else m.group(0), out)
        return out


def mask_sqlite(src: str | Path, dst: str | Path, secret: str | None = None, sample: int = 500) -> dict:
    src, dst = Path(src), Path(dst)
    if src.resolve() == dst.resolve():
        raise ValueError("Refusing to overwrite the source database: choose a different output path")
    shutil.copyfile(src, dst)
    masker = Masker(secret)
    con = sqlite3.connect(dst)
    plan: dict[str, list[str]] = {}
    try:
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for table in tables:
            qt = '"' + table.replace('"', '""') + '"'
            cols = [r[1] for r in con.execute(f"PRAGMA table_info({qt})")]
            rows = con.execute(f"SELECT {', '.join(chr(34) + c.replace(chr(34), chr(34) * 2) + chr(34) for c in cols)} FROM {qt} LIMIT ?", (sample,)).fetchall()
            for i, col in enumerate(cols):
                verdict = classify_column(col, [r[i] for r in rows])
                qc = '"' + col.replace('"', '""') + '"'
                if verdict.category:
                    fn = f"raqib_mask_{len(plan.get(table, []))}"
                    con.create_function(fn, 1, lambda v, c=verdict.category: masker.value(c, v))
                    con.execute(f"UPDATE {qt} SET {qc} = {fn}({qc})")
                    plan.setdefault(table, []).append(f"{col} ({verdict.category})")
                elif verdict.embedded:
                    con.create_function("raqib_mask_text", 1, masker.text)
                    con.execute(f"UPDATE {qt} SET {qc} = raqib_mask_text({qc})")
                    plan.setdefault(table, []).append(f"{col} (free text)")
        con.commit()
        con.execute("VACUUM")
    finally:
        con.close()
    return {"source": str(src), "output": str(dst), "masked": plan, "columns": sum(len(v) for v in plan.values())}
