# Raqib - personal data discovery and compliance scanner
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

import sqlite3

import pytest

from raqib.cli import main
from raqib.demo import build_demo
from raqib.mask import mask_sqlite
from raqib.report import render_html
from raqib.scanner import scan
from raqib.sources import safe_target_name


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    return build_demo(tmp_path_factory.mktemp("demo"))


@pytest.fixture(scope="module")
def result(demo):
    return scan([str(demo["database"]), str(demo["files"])])


def test_inventory_finds_every_planted_category(result):
    expected = {"national_id", "phone", "email", "iban", "card", "name", "birth_date", "address",
                "health", "salary", "password", "ip"}
    assert expected <= set(result["inventory"])
    clean = {d["name"] for d in result["datasets"] if not d["pii_columns"]}
    assert clean == {"products", "config.json", "exports/monthly_sales.csv"}


def test_every_planted_problem_is_reported(result):
    checks = {f["check"] for f in result["findings"]}
    assert checks == {"plaintext_passwords", "card_numbers", "clear_identity", "clear_financial",
                      "sensitive_without_consent", "pii_in_logs", "pii_in_exports", "retention_exceeded",
                      "identity_sprawl", "unencrypted_database"}
    passwords = next(f for f in result["findings"] if f["check"] == "plaintext_passwords")
    assert any("employees.password" in e for e in passwords["evidence"])
    assert not any("app_users" in e for e in passwords["evidence"])  # hashed passwords are fine


def test_findings_are_sorted_and_mapped(result):
    sev = [f["severity"] for f in result["findings"]]
    assert sev == sorted(sev, key=["critical", "high", "medium", "low"].index)
    cards = next(f for f in result["findings"] if f["check"] == "card_numbers")
    assert "PCI DSS Req. 3" in cards["controls"]
    assert result["assessment"]["grade"] == "F" and 0 < result["assessment"]["score"] < 40


def test_raw_values_never_appear_in_the_result(demo, result):
    con = sqlite3.connect(demo["database"])
    ids = [r[0] for r in con.execute("SELECT national_id FROM customers LIMIT 50")]
    ibans = [r[0] for r in con.execute("SELECT iban FROM payments LIMIT 50")]
    con.close()
    html = render_html(result)
    assert not any(v in html for v in ids + ibans)


def test_clean_database_scores_full(tmp_path):
    db = tmp_path / "clean.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE products (id INTEGER, product_name TEXT, price REAL)")
    con.executemany("INSERT INTO products VALUES (?,?,?)", [(i, f"Item {i}", i * 2.5) for i in range(50)])
    con.commit()
    con.close()
    r = scan([str(db)])
    assert r["findings"] == [] and r["assessment"]["score"] == 100


def test_masked_copy_keeps_format_but_changes_values(demo, tmp_path):
    out = tmp_path / "masked.db"
    report = mask_sqlite(demo["database"], out, secret="k")
    assert report["columns"] >= 15
    a, b = sqlite3.connect(demo["database"]), sqlite3.connect(out)
    orig = a.execute("SELECT id, national_id, email, full_name FROM customers ORDER BY id LIMIT 30").fetchall()
    new = b.execute("SELECT id, national_id, email, full_name FROM customers ORDER BY id LIMIT 30").fetchall()
    msg_o = a.execute("SELECT message FROM support_tickets").fetchall()
    msg_n = b.execute("SELECT message FROM support_tickets").fetchall()
    a.close()
    b.close()
    from raqib.detectors import valid_national_id
    for o, n in zip(orig, new):
        assert o[0] == n[0] and o[1] != n[1] and valid_national_id(n[1]) and n[2].endswith("@example.com") and o[3] != n[3]
    assert all(nid not in m[0] for m, (_, nid, _, _) in zip(msg_n, orig))
    assert msg_o != msg_n
    again = tmp_path / "again.db"
    mask_sqlite(demo["database"], again, secret="k")
    c = sqlite3.connect(again)
    assert c.execute("SELECT national_id FROM customers ORDER BY id LIMIT 30").fetchall() == [(n[1],) for n in new]
    c.close()


def test_mask_refuses_to_overwrite_source(demo):
    with pytest.raises(ValueError):
        mask_sqlite(demo["database"], demo["database"])


def test_passwords_hidden_in_target_names():
    assert "secret" not in safe_target_name("postgresql://admin:secret@db.internal:5432/crm")


def test_bad_target_is_reported_not_raised(tmp_path):
    r = scan([str(tmp_path / "missing.db"), "postgresql+psycopg://u:p@127.0.0.1:1/x"])
    assert all(s["error"] for s in r["sources"])


def test_cli_fail_on_gate(demo, tmp_path, capsys):
    html = tmp_path / "report.html"
    code = main(["scan", str(demo["database"]), "--html", str(html), "--fail-on", "critical"])
    assert code == 2 and html.exists() and "raqib-data" in html.read_text(encoding="utf-8")
    assert "Passwords stored in plain text" in capsys.readouterr().out
