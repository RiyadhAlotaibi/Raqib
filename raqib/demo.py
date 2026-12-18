# Raqib - personal data discovery and compliance scanner
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Build a demo environment for a fictional company. Every value is randomly generated and fake."""

from __future__ import annotations

import csv
import hashlib
import json
import random
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

from raqib.detectors import iban_checksum, luhn_ok

FIRST = ["Abdullah", "Mohammed", "Fahad", "Khalid", "Saud", "Faisal", "Turki", "Nasser", "Omar", "Yousef",
         "Noura", "Sara", "Reem", "Hessa", "Lama", "Maha", "Jawaher", "Abeer", "Dana", "Lulwa"]
FIRST_AR = ["عبدالله", "محمد", "فهد", "خالد", "سعود", "فيصل", "تركي", "ناصر", "عمر", "يوسف",
            "نورة", "سارة", "ريم", "حصة", "لمى", "مها", "جواهر", "عبير", "دانة", "لولوة"]
FAMILY = ["Al-Harbi", "Al-Qahtani", "Al-Ghamdi", "Al-Zahrani", "Al-Mutairi", "Al-Shammari", "Al-Dosari",
          "Al-Anazi", "Al-Shehri", "Al-Malki"]
CITIES = ["Riyadh", "Jeddah", "Dammam", "Makkah", "Madinah", "Khobar", "Abha", "Tabuk", "Buraidah", "Hail"]
DISTRICTS = ["Al Olaya", "Al Malqa", "Al Rawdah", "Al Nakheel", "Al Hamra", "Al Safa", "Al Shati", "Al Yasmin"]
DIAGNOSES = ["Type 2 diabetes", "Hypertension", "Asthma", "Seasonal allergy", "Migraine", "Vitamin D deficiency",
             "Lower back pain", "Anemia"]
BLOOD = ["A+", "A-", "B+", "B-", "O+", "O-", "AB+", "AB-"]


def luhn_complete(prefix: str, length: int, rng: random.Random) -> str:
    body = prefix + "".join(str(rng.randint(0, 9)) for _ in range(length - len(prefix) - 1))
    return next(body + str(d) for d in range(10) if luhn_ok(body + str(d)))


def fake_national_id(rng: random.Random, resident: bool = False) -> str:
    return luhn_complete("2" if resident else "1", 10, rng)


def fake_iban(rng: random.Random) -> str:
    bban = rng.choice(["10", "15", "20", "45", "55", "60", "65", "80"]) + "".join(str(rng.randint(0, 9)) for _ in range(18))
    check = 98 - iban_checksum("SA00" + bban)
    return f"SA{check:02d}{bban}"


def fake_phone(rng: random.Random) -> str:
    return "05" + str(rng.choice([0, 3, 4, 5, 6, 9])) + "".join(str(rng.randint(0, 9)) for _ in range(7))


def build_demo(out_dir: str | Path, seed: int = 2026) -> dict[str, Path]:
    """Create demo/company.db and demo/shared_drive/ with deliberate privacy problems."""
    rng = random.Random(seed)
    out = Path(out_dir)
    drive = out / "shared_drive"
    (drive / "exports").mkdir(parents=True, exist_ok=True)
    (drive / "logs").mkdir(parents=True, exist_ok=True)
    db_path = out / "company.db"
    if db_path.exists():
        db_path.unlink()
    now = datetime(2026, 12, 1)

    def when(max_years: float) -> str:
        return (now - timedelta(days=rng.randint(1, int(max_years * 365)))).strftime("%Y-%m-%d %H:%M:%S")

    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.executescript("""
        CREATE TABLE customers (id INTEGER PRIMARY KEY, full_name TEXT, name_ar TEXT, national_id TEXT, mobile TEXT,
                                email TEXT, date_of_birth TEXT, national_address TEXT, created_at TEXT);
        CREATE TABLE payments (id INTEGER PRIMARY KEY, customer_id INTEGER, card_number TEXT, iban TEXT,
                               amount_sar REAL, paid_at TEXT);
        CREATE TABLE patients (id INTEGER PRIMARY KEY, patient_name TEXT, id_number TEXT, blood_type TEXT,
                               diagnosis TEXT, visit_date TEXT);
        CREATE TABLE employees (id INTEGER PRIMARY KEY, employee_name TEXT, iqama_number TEXT, salary INTEGER,
                                bank_iban TEXT, password TEXT, joined_on TEXT);
        CREATE TABLE app_users (id INTEGER PRIMARY KEY, username TEXT, email TEXT, password_hash TEXT, last_login_ip TEXT);
        CREATE TABLE support_tickets (id INTEGER PRIMARY KEY, subject TEXT, message TEXT, created_at TEXT);
        CREATE TABLE products (id INTEGER PRIMARY KEY, product_name TEXT, price_sar REAL, stock INTEGER);
    """)

    customers = []
    for i in range(1, 1241):
        k = rng.randrange(len(FIRST))
        fam = rng.choice(FAMILY)
        nid = fake_national_id(rng, resident=rng.random() < 0.3)
        phone = fake_phone(rng)
        email = f"{FIRST[k].lower()}.{fam.lower().replace('al-', '')}{rng.randint(1, 99)}@example.com"
        dob = f"{rng.randint(1960, 2004)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"
        addr = f"{rng.randint(1000, 9999)} {rng.choice(DISTRICTS)}, {rng.choice(CITIES)} {rng.randint(11000, 34999)}"
        customers.append((i, f"{FIRST[k]} {fam}", f"{FIRST_AR[k]} {fam}", nid, phone, email, dob, addr, when(9)))
    cur.executemany("INSERT INTO customers VALUES (?,?,?,?,?,?,?,?,?)", customers)

    cur.executemany("INSERT INTO payments VALUES (?,?,?,?,?,?)", [
        (i, rng.randint(1, 1240), luhn_complete(rng.choice(["4", "51", "53", "55"]), 16, rng), fake_iban(rng),
         round(rng.uniform(49, 8900), 2), when(4)) for i in range(1, 3801)])

    cur.executemany("INSERT INTO patients VALUES (?,?,?,?,?,?)", [
        (i, f"{rng.choice(FIRST)} {rng.choice(FAMILY)}", fake_national_id(rng), rng.choice(BLOOD),
         rng.choice(DIAGNOSES), when(7)) for i in range(1, 641)])

    cur.executemany("INSERT INTO employees VALUES (?,?,?,?,?,?,?)", [
        (i, f"{rng.choice(FIRST)} {rng.choice(FAMILY)}", fake_national_id(rng, resident=True),
         rng.randrange(6000, 42000, 500), fake_iban(rng), rng.choice(["Welcome@123", "Riyadh2024", "P@ssw0rd!", "qwerty789"]),
         when(6)) for i in range(1, 87)])

    salt = "demo"
    cur.executemany("INSERT INTO app_users VALUES (?,?,?,?,?)", [
        (i, f"user{i:04d}", f"user{i:04d}@example.com", hashlib.sha256(f"{salt}{i}".encode()).hexdigest(),
         f"{rng.choice([37, 51, 94, 188])}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}")
        for i in range(1, 2101)])

    tickets = []
    templates = [
        "Customer asked to update the mobile number to {phone}. National ID {nid}.",
        "العميل يطلب تحديث رقم الجوال إلى {phone} ورقم الهوية {nid}",
        "Refund requested to IBAN {iban}, please process within 3 days.",
        "Card {card} was charged twice, customer email {email}.",
        "Delivery delayed, customer will call back tomorrow.",
        "Login issue fixed after clearing the cache.",
    ]
    for i in range(1, 421):
        c = rng.choice(customers)
        msg = rng.choice(templates).format(phone=fake_phone(rng), nid=c[3], iban=fake_iban(rng),
                                           card=luhn_complete("4", 16, rng), email=c[5])
        tickets.append((i, rng.choice(["Account update", "Refund", "Billing", "Delivery", "Login"]), msg, when(3)))
    cur.executemany("INSERT INTO support_tickets VALUES (?,?,?,?)", tickets)

    cur.executemany("INSERT INTO products VALUES (?,?,?,?)", [
        (i, f"Product {i}", round(rng.uniform(10, 900), 2), rng.randint(0, 500)) for i in range(1, 61)])
    con.commit()
    con.close()

    with open(drive / "exports" / "customers_2023_full.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["name", "national_id", "mobile", "email", "city"])
        for c in customers[:400]:
            w.writerow([c[1], c[3], c[4], c[5], c[7].split(", ")[-1].rsplit(" ", 1)[0]])

    with open(drive / "exports" / "monthly_sales.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["month", "orders", "revenue_sar"])
        for m in range(1, 13):
            w.writerow([f"2026-{m:02d}", rng.randint(800, 2400), rng.randint(90000, 400000)])

    with open(drive / "logs" / "api.log", "w", encoding="utf-8") as fh:
        for _ in range(900):
            c = rng.choice(customers)
            ip = f"{rng.choice([37, 51, 94])}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            line = rng.choice([
                f"POST /api/login user={c[5]} ip={ip} status=200",
                f"GET /api/profile?nid={c[3]} ip={ip} status=200",
                f"POST /api/otp phone={c[4]} status=202",
                f"GET /health status=200",
            ])
            fh.write(f"{when(1)} INFO {line}\n")

    with open(drive / "config.json", "w", encoding="utf-8") as fh:
        json.dump({"service": "billing", "region": "me-central", "retries": 3, "timeout_s": 30}, fh, indent=2)

    return {"database": db_path, "files": drive}
