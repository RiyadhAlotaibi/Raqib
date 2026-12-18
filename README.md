<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:040705,55:0F3B2C,100:C8F58A&height=210&section=header&text=Raqib&fontSize=66&fontColor=C8F58A&fontAlignY=36&desc=Find%20personal%20data.%20Measure%20compliance.%20Fix%20what%20matters.&descSize=16&descAlignY=58" width="100%" alt="Raqib"/>
</p>

<p align="center">
  <a href="https://github.com/RiyadhAlotaibi/Raqib/actions/workflows/tests.yml"><img src="https://github.com/RiyadhAlotaibi/Raqib/actions/workflows/tests.yml/badge.svg" alt="Tests"/></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-C8F58A?style=flat-square&labelColor=0C120E&logo=python&logoColor=C8F58A" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/Saudi%20PDPL-mapped-C8F58A?style=flat-square&labelColor=0C120E" alt="PDPL"/>
  <img src="https://img.shields.io/badge/NCA%20ECC-mapped-C8F58A?style=flat-square&labelColor=0C120E" alt="NCA ECC"/>
  <img src="https://img.shields.io/badge/PCI%20DSS-mapped-C8F58A?style=flat-square&labelColor=0C120E" alt="PCI DSS"/>
  <img src="https://img.shields.io/badge/license-MIT-C8F58A?style=flat-square&labelColor=0C120E" alt="MIT license"/>
</p>

**Raqib** (Arabic for *observer*) scans your databases, exports and logs, finds where personal data lives, and measures how exposed it is against the **Saudi Personal Data Protection Law (PDPL)**, the **NCA Essential Cybersecurity Controls** and **PCI DSS**. Every finding comes with evidence, the controls it affects, and a concrete fix, in English and Arabic.

It is built for the question every Saudi company now has to answer: *where are our customers' national IDs, IBANs, cards and health records, and who can read them?*

<p align="center">
  <img src="docs/overview.jpg" width="94%" alt="Raqib dashboard overview"/>
</p>

## Why Raqib

- **Built for Saudi data.** National ID and Iqama numbers are validated with their checksum, IBANs with mod-97, cards with Luhn, and mobile numbers in every local format. Column names are understood in Arabic and English (`رقم_الهوية`, `الجوال`, `iqama_number`).
- **Content beats names.** A column called `ref_code` full of valid national IDs is still found. Random digits are not reported, because detectors validate what they match.
- **Finds leaks in free text.** IDs, phones, cards and IBANs hidden inside support tickets, notes and log lines are found and counted.
- **Compliance, not just discovery.** Ten automated checks turn the inventory into findings mapped to PDPL, NCA ECC and PCI DSS controls, with a privacy score and per-framework coverage.
- **Safe test data.** `raqib mask` writes a pseudonymised copy of a database for development: fake values keep their format and checksums, and the same input always maps to the same fake value, so joins still work.
- **Your data stays with you.** Raqib runs on your machine, samples rows instead of copying tables, never prints a full value (everything is redacted), and hides passwords in connection strings.

## What it checks

| Severity | Check | Mapped to |
|:---|:---|:---|
| Critical | Passwords stored in plain text | PDPL Security, NCA ECC 2-2, 2-8, PCI DSS Req. 8 |
| Critical | Full payment card numbers stored | PDPL Security, NCA ECC 2-8, PCI DSS Req. 3 |
| High | National ID and Iqama numbers in clear text | PDPL Security, NCA ECC 2-7 |
| High | Bank account numbers (IBAN) in clear text | PDPL Security, NCA ECC 2-7 |
| High | Health data with no recorded consent | PDPL Sensitive data, NCA ECC 2-7 |
| High | Personal data leaking into logs and free text | PDPL Minimisation, NCA ECC 2-12 |
| High | Personal data in exported files | PDPL Minimisation, NCA ECC 2-7 |
| Medium | Personal data kept past the retention period | PDPL Retention, NCA ECC 2-7 |
| Medium | Identifiers copied across many places | PDPL Minimisation |
| Medium | Database file not encrypted at rest | PDPL Security, NCA ECC 2-8 |

Controls that cannot be verified from data alone (breach notification, transfers outside the Kingdom, data subject rights, backups) are listed as **manual**, so the report shows exactly what still needs evidence.

### Personal data it recognises

National ID / Iqama, passport, full name, date of birth, mobile number, email, address, IBAN, payment card, salary, health data, passwords and IP addresses.

<p align="center">
  <img src="docs/datamap.jpg" width="94%" alt="Data map: which dataset holds which kind of personal data"/>
</p>

## Quick start

```bash
git clone https://github.com/RiyadhAlotaibi/Raqib.git
cd Raqib
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e .

raqib demo                         # builds a fictional company with planted problems and scans it
raqib serve                        # dashboard on http://127.0.0.1:8000
```

The demo company is entirely fake: every name, ID, IBAN and card is randomly generated.

### Scanning your own data

```bash
raqib scan ./customers.db ./exports ./logs
raqib scan "postgresql+psycopg://readonly@db.internal/crm"   # pip install -e ".[postgres]"
raqib scan "mysql+pymysql://readonly@db.internal/shop"       # pip install -e ".[mysql]"
```

Any database SQLAlchemy supports works. Use a **read-only** account: Raqib only runs `SELECT` statements.

| Option | Purpose |
|:---|:---|
| `--sample 500` | Rows sampled per table |
| `--retention-years 5` | Retention period used by the retention check |
| `--html report.html` | Standalone report you can email or archive (works offline) |
| `--json result.json` | Full machine-readable result (`-` for stdout) |
| `--fail-on high` | Exit with code 2 when a finding at that severity exists |

### In CI

```yaml
- run: pip install git+https://github.com/RiyadhAlotaibi/Raqib.git
- run: raqib scan ./fixtures ./exports --fail-on high --html raqib-report.html
```

A pull request that adds a CSV of real customer data, or a fixture with real card numbers, fails the build.

### Masked copies for development

```bash
raqib mask production.db dev.db --secret "$MASK_KEY"
```

| Data | Becomes |
|:---|:---|
| National ID / Iqama | Another valid-looking ID with the same first digit |
| IBAN, card, mobile, email | Fake values in the same format that pass the same checks |
| Names | `Person 48213` |
| Date of birth | Year only |
| Salary | Rounded to the nearest 5,000 |
| Health data, addresses, passwords | Removed |
| Free text | Personal data inside the sentence is replaced, the rest is kept |

## Bilingual dashboard

Every screen, finding and fix is available in Arabic with a full right-to-left layout. Switch with one click, or open a report with `?lang=ar`.

<p align="center">
  <img src="docs/arabic.jpg" width="94%" alt="Raqib dashboard in Arabic"/>
</p>

<p align="center">
  <img src="docs/controls.jpg" width="94%" alt="Controls by framework"/>
</p>

## REST API

| Method | Endpoint | Description |
|:---|:---|:---|
| `POST` | `/api/scan` | `{"targets": [...], "sample": 500, "retention_years": 5}` |
| `POST` | `/api/demo` | Build the demo company and scan it |
| `GET` | `/api/last` | The latest result |
| `GET` | `/report.html` | Download the latest result as a standalone report |

Scans are accepted only from the local machine. To serve a team, put Raqib behind your own authentication and set `RAQIB_ALLOW_REMOTE=1`.

## How it works

```text
targets --> sources.py      read tables and files, sample rows, find the oldest record dates
        --> detectors.py    classify each column by content (validated) and by name (Arabic and English)
        --> compliance.py   10 checks -> findings -> PDPL / NCA ECC / PCI DSS controls -> score
        --> report.py       JSON, terminal summary, standalone HTML
            mask.py         deterministic, format-preserving pseudonymisation for SQLite
```

The score starts at 100 and each finding removes a share of what is left (critical 20%, high 10%, medium 5%), so it separates bad from very bad instead of bottoming out at zero.

## Important

Raqib's mapping to PDPL, NCA ECC and PCI DSS is engineering guidance to help you prioritise work. It is not legal advice and does not replace an assessment by a qualified compliance professional. Control names for PDPL are descriptive labels, not article numbers. NCA control references follow ECC-1:2018 numbering.

## Roadmap

- PostgreSQL and MySQL posture checks (roles, grants, TLS, row-level security)
- MongoDB and S3 sources
- Scheduled scans with trend history
- Masking for PostgreSQL and MySQL

## Author

**Riyadh Alotaibi**, IT expert, AI specialist and database engineer based in Riyadh, Saudi Arabia.

[![GitHub](https://img.shields.io/badge/GitHub-RiyadhAlotaibi-C8F58A?style=flat-square&labelColor=0C120E&logo=github&logoColor=C8F58A)](https://github.com/RiyadhAlotaibi)

If you use Raqib in your work or build on it, please keep the copyright notice and credit the original author.

## License

Copyright (c) 2026 Riyadh Alotaibi. Released under the [MIT License](LICENSE).
