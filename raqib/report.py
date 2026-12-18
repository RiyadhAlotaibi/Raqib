# Raqib - personal data discovery and compliance scanner
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Standalone HTML report: the dashboard with the scan result embedded, viewable offline."""

from __future__ import annotations

import json
from pathlib import Path

STATIC = Path(__file__).parent / "static"
MARKER = "<!--RAQIB_DATA-->"


def render_html(result: dict) -> str:
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    payload = json.dumps(result, ensure_ascii=False).replace("</", "<\\/")
    return page.replace(MARKER, f'<script id="raqib-data" type="application/json">{payload}</script>', 1)


def write_html(result: dict, path: str | Path) -> Path:
    out = Path(path)
    out.write_text(render_html(result), encoding="utf-8")
    return out
