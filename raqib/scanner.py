# Raqib - personal data discovery and compliance scanner
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Scan targets, classify every column, and assess compliance."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

from raqib import __version__
from raqib.compliance import CHECKS, assess, run_checks
from raqib.detectors import CATEGORIES, classify_column
from raqib.sources import Source, open_target

SENSITIVITY_RANK = {"critical": 3, "sensitive": 2, "personal": 1}


def _dataset_report(ds) -> dict:
    columns = []
    for name, values in ds.columns.items():
        verdict = classify_column(name, values)
        columns.append({"name": name, **verdict.to_dict()})
    pii = [c for c in columns if c["category"] or c["embedded"]]
    cats = {c["category"] for c in pii if c["category"]} | {k for c in pii for k in c["embedded"]}
    level = max((SENSITIVITY_RANK[CATEGORIES[k].sensitivity] for k in cats), default=0)
    return {
        "source": ds.source, "name": ds.name, "kind": ds.kind, "rows": ds.rows, "dates": ds.dates,
        "columns": columns, "pii_columns": len(pii), "categories": sorted(cats),
        "sensitivity": {3: "critical", 2: "sensitive", 1: "personal", 0: "none"}[level],
    }


def scan(targets: list[str], sample: int = 500, retention_years: int = 5) -> dict:
    started = time.perf_counter()
    sources: list[Source] = [open_target(t, sample) for t in targets]
    datasets = [_dataset_report(ds) for src in sources for ds in src.datasets]

    inventory: dict[str, dict] = {}
    for ds in datasets:
        for col in ds["columns"]:
            keys = [col["category"]] if col["category"] else list(col["embedded"])
            for key in keys:
                entry = inventory.setdefault(key, {"columns": 0, "datasets": set(), "records": 0})
                entry["columns"] += 1
                if ds["name"] not in entry["datasets"]:
                    entry["datasets"].add(ds["name"])
                    entry["records"] += ds["rows"]
    inventory_out = {
        k: {"label": CATEGORIES[k].label, "label_ar": CATEGORIES[k].label_ar, "group": CATEGORIES[k].group,
            "sensitivity": CATEGORIES[k].sensitivity, "columns": v["columns"],
            "datasets": sorted(v["datasets"]), "records": v["records"]}
        for k, v in sorted(inventory.items(), key=lambda kv: -kv[1]["records"])
    }

    source_out = [{"name": s.name, "kind": s.kind, "engine": s.engine, "datasets": len(s.datasets),
                   "error": s.error, "unencrypted_file": s.unencrypted_file} for s in sources]
    findings = run_checks(datasets, source_out, retention_years)
    assessment = assess(findings)
    pii_datasets = [d for d in datasets if d["pii_columns"]]
    return {
        "tool": "Raqib", "version": __version__, "id": uuid.uuid4().hex[:12],
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_ms": round((time.perf_counter() - started) * 1000),
        "settings": {"sample": sample, "retention_years": retention_years},
        "sources": source_out,
        "summary": {
            "sources": len(sources), "datasets": len(datasets), "columns": sum(len(d["columns"]) for d in datasets),
            "pii_datasets": len(pii_datasets), "pii_columns": sum(d["pii_columns"] for d in datasets),
            "records_with_pii": sum(d["rows"] for d in pii_datasets), "categories": len(inventory_out),
        },
        "inventory": inventory_out,
        "datasets": datasets,
        "findings": findings,
        "assessment": assessment,
        "checks_run": len(CHECKS),
    }
