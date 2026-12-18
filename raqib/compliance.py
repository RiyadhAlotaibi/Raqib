# Raqib - personal data discovery and compliance scanner
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Compliance checks over the data inventory, mapped to PDPL, NCA ECC and PCI DSS.

The mapping is engineering guidance to help prioritise work. It is not legal advice and
does not replace an assessment by a qualified compliance professional.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

SEVERITY_WEIGHT = {"critical": 20, "high": 10, "medium": 5, "low": 2}
CONSENT_COLUMN = re.compile(r"consent|agree|opt.?in|موافق", re.I)


@dataclass
class Check:
    key: str
    severity: str
    title: str
    title_ar: str
    why: str
    why_ar: str
    fix: str
    fix_ar: str


CHECKS: dict[str, Check] = {c.key: c for c in [
    Check("plaintext_passwords", "critical",
          "Passwords stored in plain text", "كلمات مرور مخزنة بنص واضح",
          "Anyone who reads this table or a backup of it can sign in as these users.",
          "أي شخص يقرأ هذا الجدول أو نسخة احتياطية منه يقدر يدخل بحسابات المستخدمين.",
          "Store only salted hashes (Argon2id or bcrypt), force a password reset, and purge old backups.",
          "خزّن بصمة مملّحة فقط (Argon2id أو bcrypt)، وألزم المستخدمين بتغيير كلمات المرور، واحذف النسخ القديمة."),
    Check("card_numbers", "critical",
          "Full payment card numbers stored", "أرقام بطاقات دفع كاملة مخزنة",
          "Storing full card numbers puts the whole system in PCI DSS scope and makes it a target for fraud.",
          "تخزين رقم البطاقة كامل يدخل النظام كله في نطاق PCI DSS ويجعله هدفاً للاحتيال.",
          "Replace card numbers with tokens from the payment provider, or keep only the last four digits.",
          "استبدل أرقام البطاقات برموز (tokens) من مزوّد الدفع، أو احتفظ بآخر أربعة أرقام فقط."),
    Check("clear_identity", "high",
          "National ID and Iqama numbers stored in clear text", "أرقام الهوية والإقامة مخزنة بنص واضح",
          "Identity numbers enable impersonation and are among the most sensitive identifiers in the Kingdom.",
          "رقم الهوية يمكّن من انتحال الشخصية، وهو من أكثر المعرّفات حساسية في المملكة.",
          "Encrypt the column (application-level or column encryption), restrict who can read it, and mask it in every screen and report.",
          "شفّر العمود، وقيّد صلاحيات قراءته، واعرضه مقنّعاً في كل الشاشات والتقارير."),
    Check("clear_financial", "high",
          "Bank account numbers stored in clear text", "أرقام الحسابات البنكية مخزنة بنص واضح",
          "Readable IBANs make payment fraud and social engineering easier after any leak.",
          "الآيبان المقروء يسهّل الاحتيال المالي والهندسة الاجتماعية بعد أي تسريب.",
          "Encrypt IBAN columns, limit access to finance roles, and show only the last four characters.",
          "شفّر أعمدة الآيبان، وحصر الوصول على أدوار المالية، واعرض آخر أربعة خانات فقط."),
    Check("sensitive_without_consent", "high",
          "Health data with no recorded consent", "بيانات صحية بدون موافقة مسجلة",
          "Health data is sensitive personal data. These tables hold it but have no field that records the person's consent.",
          "البيانات الصحية بيانات شخصية حساسة، وهذه الجداول تحفظها بدون حقل يوثّق موافقة صاحبها.",
          "Record explicit consent (who, when, for what purpose) next to the data, and restrict access to clinical roles.",
          "وثّق الموافقة الصريحة (من، متى، ولأي غرض) مع البيانات، وحصر الوصول على الأدوار المعنية."),
    Check("pii_in_logs", "high",
          "Personal data leaking into logs and free text", "بيانات شخصية تتسرب إلى السجلات والنصوص الحرة",
          "Logs and notes are copied widely, kept for a long time and rarely protected like the main database.",
          "السجلات والملاحظات تُنسخ كثيراً وتُحفظ طويلاً ونادراً ما تُحمى مثل قاعدة البيانات.",
          "Mask personal data before it is written to logs, scrub existing logs, and shorten log retention.",
          "قنّع البيانات الشخصية قبل كتابتها في السجلات، ونظّف السجلات الحالية، وقلّل مدة الاحتفاظ بها."),
    Check("pii_in_exports", "high",
          "Personal data in exported files", "بيانات شخصية في ملفات مُصدّرة",
          "Spreadsheets and exports escape database access controls and are easy to email or upload by mistake.",
          "ملفات التصدير تخرج عن صلاحيات قاعدة البيانات ويسهل إرسالها أو رفعها بالخطأ.",
          "Delete stale exports, store needed ones encrypted with access control, and prefer masked extracts.",
          "احذف الملفات القديمة، وخزّن الضروري منها مشفّراً بصلاحيات، واستخدم نسخاً مقنّعة."),
    Check("retention_exceeded", "medium",
          "Personal data kept longer than the retention period", "بيانات شخصية محفوظة أطول من مدة الاحتفاظ",
          "Keeping personal data after its purpose ends increases breach impact and conflicts with retention limits.",
          "الاحتفاظ بالبيانات بعد انتهاء غرضها يكبّر أثر أي تسريب ويتعارض مع حدود الاحتفاظ.",
          "Define a retention period per table, then delete or anonymise records older than it on a schedule.",
          "حدّد مدة احتفاظ لكل جدول، واحذف أو أخفِ هوية السجلات الأقدم منها بشكل دوري."),
    Check("identity_sprawl", "medium",
          "The same identifiers copied across many places", "نفس المعرّفات منسوخة في أماكن كثيرة",
          "Every extra copy of an identifier is another place to secure, audit and delete on request.",
          "كل نسخة إضافية من المعرّف مكان آخر يحتاج حماية ومراجعة وحذف عند الطلب.",
          "Keep each identifier in one system of record and reference it by an internal key elsewhere.",
          "احفظ كل معرّف في مصدر واحد، واستخدم مفتاحاً داخلياً للإشارة إليه في بقية الأماكن."),
    Check("unencrypted_database", "medium",
          "Database file is not encrypted at rest", "ملف قاعدة البيانات غير مشفّر",
          "Raqib read this database file without any key, so anyone who copies the file can read the personal data in it.",
          "رقيب قرأ ملف قاعدة البيانات بدون أي مفتاح، يعني أي شخص ينسخ الملف يقدر يقرأ البيانات الشخصية فيه.",
          "Enable encryption at rest (for example SQLCipher, or disk and volume encryption) and protect backups the same way.",
          "فعّل التشفير أثناء التخزين (مثل SQLCipher أو تشفير القرص)، واحمِ النسخ الاحتياطية بنفس الطريقة."),
]}


@dataclass
class Control:
    framework: str
    ref: str
    title: str
    title_ar: str
    checks: list[str] = field(default_factory=list)
    evidence: bool = False  # satisfied by the inventory Raqib produces


CONTROLS = [
    Control("PDPL", "Inventory", "Record of personal data and processing", "سجل البيانات الشخصية وأنشطة المعالجة", evidence=True),
    Control("PDPL", "Security", "Security of personal data", "أمن البيانات الشخصية",
            ["plaintext_passwords", "card_numbers", "clear_identity", "clear_financial", "unencrypted_database"]),
    Control("PDPL", "Minimisation", "Collect and keep only what is needed", "جمع وحفظ الضروري فقط", ["identity_sprawl", "pii_in_logs", "pii_in_exports"]),
    Control("PDPL", "Retention", "Retention and destruction", "الاحتفاظ والإتلاف", ["retention_exceeded"]),
    Control("PDPL", "Sensitive data", "Sensitive data and consent", "البيانات الحساسة والموافقة", ["sensitive_without_consent"]),
    Control("PDPL", "Breach", "Breach notification readiness", "الجاهزية للإبلاغ عن التسريبات"),
    Control("PDPL", "Transfers", "Transfers outside the Kingdom", "نقل البيانات خارج المملكة"),
    Control("PDPL", "Rights", "Data subject rights (access, correction, deletion)", "حقوق صاحب البيانات"),
    Control("NCA ECC", "2-1", "Asset management", "إدارة الأصول", evidence=True),
    Control("NCA ECC", "2-2", "Identity and access management", "إدارة هويات الدخول والصلاحيات", ["plaintext_passwords"]),
    Control("NCA ECC", "2-7", "Data and information protection", "حماية البيانات والمعلومات",
            ["clear_identity", "clear_financial", "sensitive_without_consent", "pii_in_exports", "retention_exceeded"]),
    Control("NCA ECC", "2-8", "Cryptography", "التشفير", ["plaintext_passwords", "card_numbers", "unencrypted_database"]),
    Control("NCA ECC", "2-9", "Backup and recovery management", "إدارة النسخ الاحتياطية"),
    Control("NCA ECC", "2-12", "Event logs and monitoring", "إدارة سجلات الأحداث ومراقبتها", ["pii_in_logs"]),
    Control("PCI DSS", "Req. 3", "Protect stored account data", "حماية بيانات الحسابات المخزنة", ["card_numbers"]),
    Control("PCI DSS", "Req. 8", "Identify users and authenticate access", "تعريف المستخدمين والتحقق من الدخول", ["plaintext_passwords"]),
]


def _ref(ds: dict, column: str | None = None) -> str:
    return f"{ds['name']}.{column}" if column else ds["name"]


def run_checks(datasets: list[dict], sources: list[dict], retention_years: int = 5, now: datetime | None = None) -> list[dict]:
    """Turn the inventory into findings. Each check yields at most one finding with all its evidence."""
    now = now or datetime.now()
    evidence: dict[str, list[str]] = {k: [] for k in CHECKS}
    records: dict[str, int] = {k: 0 for k in CHECKS}
    seen_identity: dict[str, list[str]] = {}

    for ds in datasets:
        pii_cols = [c for c in ds["columns"] if c["category"]]
        cats = {c["category"] for c in pii_cols}
        for col in ds["columns"]:
            cat = col["category"]
            if cat == "password" and (col["hashed_ratio"] is None or col["hashed_ratio"] < 0.8):
                evidence["plaintext_passwords"].append(f"{_ref(ds, col['name'])}: {int((1 - (col['hashed_ratio'] or 0)) * 100)}% of sampled values are not hashed")
                records["plaintext_passwords"] += ds["rows"]
            if cat == "card" or col["embedded"].get("card"):
                n = col["matches"] if cat == "card" else col["embedded"]["card"]
                evidence["card_numbers"].append(f"{_ref(ds, col['name'])}: {n} valid card numbers in sample")
                records["card_numbers"] += ds["rows"]
            if cat == "national_id" and col["method"] == "content":
                evidence["clear_identity"].append(f"{_ref(ds, col['name'])}: {col['matches']} of {col['sample']} sampled values are valid IDs")
                records["clear_identity"] += ds["rows"]
            if cat == "iban" and col["method"] == "content":
                evidence["clear_financial"].append(f"{_ref(ds, col['name'])}: {col['matches']} valid IBANs in sample")
                records["clear_financial"] += ds["rows"]
            if col["embedded"]:
                kinds = ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in sorted(col["embedded"].items(), key=lambda kv: -kv[1]))
                evidence["pii_in_logs"].append(f"{_ref(ds, col['name'])}: {kinds}")
                records["pii_in_logs"] += ds["rows"]
            if cat in {"national_id", "passport", "iban"}:
                seen_identity.setdefault(cat, []).append(_ref(ds, col["name"]))

        if "health" in cats and not any(CONSENT_COLUMN.search(c["name"]) for c in ds["columns"]):
            evidence["sensitive_without_consent"].append(f"{ds['name']}: health columns {', '.join(c['name'] for c in pii_cols if c['category'] == 'health')}, no consent field")
            records["sensitive_without_consent"] += ds["rows"]

        if ds["kind"] in {"file", "log"} and pii_cols:
            evidence["pii_in_exports"].append(f"{ds['name']}: {', '.join(sorted(cats))} ({ds['rows']} rows)")
            records["pii_in_exports"] += ds["rows"]

        pii_names = {c["name"] for c in pii_cols}
        record_dates = {k: v for k, v in ds["dates"].items() if k not in pii_names}
        if pii_cols and record_dates:
            col, oldest = min(record_dates.items(), key=lambda kv: kv[1])
            try:
                age_days = (now - datetime.fromisoformat(oldest).replace(tzinfo=None)).days
            except ValueError:
                age_days = 0
            if age_days > retention_years * 365:
                evidence["retention_exceeded"].append(f"{ds['name']}: oldest record {oldest[:10]} in {col} ({age_days // 365} years old)")
                records["retention_exceeded"] += ds["rows"]

    for cat, places in seen_identity.items():
        if len(places) >= 3:
            evidence["identity_sprawl"].append(f"{cat.replace('_', ' ')} found in {len(places)} places: {', '.join(places)}")

    for src in sources:
        if src.get("unencrypted_file") and any(d["source"] == src["name"] and d["pii_columns"] for d in datasets):
            evidence["unencrypted_database"].append(f"{src['name']}: plain SQLite file readable without a key")

    findings = []
    for key, items in evidence.items():
        if items:
            c = CHECKS[key]
            findings.append({
                "check": key, "severity": c.severity, "title": c.title, "title_ar": c.title_ar,
                "why": c.why, "why_ar": c.why_ar, "fix": c.fix, "fix_ar": c.fix_ar,
                "evidence": items, "records": records[key],
                "controls": [f"{ctl.framework} {ctl.ref}" for ctl in CONTROLS if key in ctl.checks],
            })
    order = list(SEVERITY_WEIGHT)
    findings.sort(key=lambda f: (order.index(f["severity"]), -f["records"]))
    return findings


def assess(findings: list[dict]) -> dict:
    failed = {f["check"] for f in findings}
    controls, frameworks = [], {}
    for ctl in CONTROLS:
        if ctl.evidence:
            status = "pass"
        elif not ctl.checks:
            status = "manual"
        else:
            status = "fail" if failed & set(ctl.checks) else "pass"
        controls.append({"framework": ctl.framework, "ref": ctl.ref, "title": ctl.title, "title_ar": ctl.title_ar,
                         "status": status, "checks": ctl.checks})
        fw = frameworks.setdefault(ctl.framework, {"pass": 0, "fail": 0, "manual": 0})
        fw[status] += 1
    for fw in frameworks.values():
        automated = fw["pass"] + fw["fail"]
        fw["coverage"] = round(100 * fw["pass"] / automated) if automated else 0

    # Each finding removes a share of what is left, so the score separates bad from very bad.
    remaining = 1.0
    for f in findings:
        remaining *= 1 - SEVERITY_WEIGHT[f["severity"]] / 100
    score = round(100 * remaining)
    grade = next(g for limit, g in [(90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")] if score >= limit)
    return {"score": score, "grade": grade, "controls": controls, "frameworks": frameworks,
            "by_severity": {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_WEIGHT}}
