# Raqib - personal data discovery and compliance scanner
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

from fastapi.testclient import TestClient

import raqib.api as api


def test_dashboard_demo_and_report(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "DEMO_DIR", tmp_path / "demo")
    client = TestClient(api.create_app())
    page = client.get("/")
    assert page.status_code == 200 and "Riyadh Alotaibi" in page.text
    assert client.get("/api/last").status_code == 404
    r = client.post("/api/demo").json()
    assert r["summary"]["pii_columns"] > 20
    assert client.get("/api/last").json()["id"] == r["id"]
    report = client.get("/report.html")
    assert report.status_code == 200 and "attachment" in report.headers["content-disposition"]


def test_scan_validation_and_remote_guard(tmp_path):
    client = TestClient(api.create_app())
    assert client.post("/api/scan", json={"targets": []}).status_code == 422
    remote = TestClient(api.create_app(), client=("203.0.113.9", 5000))
    assert remote.post("/api/scan", json={"targets": [str(tmp_path)]}).status_code == 403
