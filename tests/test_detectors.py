# Raqib - personal data discovery and compliance scanner
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

import random

from raqib.demo import fake_iban, fake_national_id, luhn_complete
from raqib.detectors import (classify_column, find_embedded, is_hashed, name_category, redact, valid_card,
                             valid_iban, valid_national_id, valid_phone)

rng = random.Random(1)


def test_national_id_checksum():
    nid = fake_national_id(rng)
    assert valid_national_id(nid) and nid[0] == "1"
    assert valid_national_id(fake_national_id(rng, resident=True))
    broken = nid[:-1] + str((int(nid[-1]) + 1) % 10)
    assert not valid_national_id(broken)
    assert not valid_national_id("3" + nid[1:])  # must start with 1 or 2


def test_iban_and_card_checksums():
    iban = fake_iban(rng)
    assert valid_iban(iban) and valid_iban(" ".join(iban[i:i + 4] for i in range(0, 24, 4)))
    assert not valid_iban(iban[:-1] + ("0" if iban[-1] != "0" else "1"))
    assert valid_card("4111 1111 1111 1111") and not valid_card("4111 1111 1111 1112")
    assert valid_card(luhn_complete("52", 16, rng))


def test_phone_formats():
    for number in ["0551234567", "+966551234567", "966551234567", "055 123 4567"]:
        assert valid_phone(number), number
    assert not valid_phone("0151234567")


def test_column_names_in_arabic_and_english():
    assert name_category("رقم_الهوية") == "national_id"
    assert name_category("الجوال") == "phone"
    assert name_category("customer_email") == "email"
    assert name_category("diagnosis") == "health"
    assert name_category("product_name") is None


def test_content_wins_over_misleading_name():
    ids = [fake_national_id(rng) for _ in range(50)]
    verdict = classify_column("ref_code", ids)
    assert verdict.category == "national_id" and verdict.method == "content" and verdict.confidence > 0.9
    assert all("•" in e for e in verdict.examples)


def test_random_numbers_are_not_ids():
    noise = [str(rng.randrange(1_000_000_000, 2_999_999_999)) for _ in range(200)]
    verdict = classify_column("order_ref", noise)
    assert verdict.category is None  # only ~10% pass Luhn by chance, below the 50% bar


def test_free_text_detection():
    nid = fake_national_id(rng)
    found = find_embedded(f"العميل يطلب تحديث الجوال 0551234567 ورقم الهوية {nid} وبطاقة 4111111111111111")
    assert found["phone"] == ["0551234567"] and found["national_id"] == [nid] and "card" in found
    verdict = classify_column("notes", [f"call me on 0551234567 about order {i}" for i in range(20)])
    assert verdict.method == "free-text" and verdict.embedded["phone"] == 20


def test_password_hash_detection():
    assert is_hashed("$2b$12$" + "a" * 53) and is_hashed("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert not is_hashed("Welcome@123")
    assert classify_column("password", ["Welcome@123", "qwerty"]).hashed_ratio == 0


def test_redaction_never_shows_the_whole_value():
    assert redact("1012345678", "national_id") == "10" + "•" * 6 + "78"
    assert redact("SA0380000000608010167519", "iban") == "SA" + "•" * 18 + "7519"
    assert redact("sara@example.com", "email").startswith("s•••@")
    assert "Welcome" not in redact("Welcome@123", "password")
