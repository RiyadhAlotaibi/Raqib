# Raqib - personal data discovery and compliance scanner
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Read datasets (tables and files) from a scan target, sampling rows instead of copying everything."""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Iterator

from sqlalchemy import MetaData, Table, create_engine, func, inspect, select
from sqlalchemy.engine import make_url

DB_SUFFIXES = {".db", ".sqlite", ".sqlite3"}
FILE_SUFFIXES = {".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".txt", ".log"}
DATE_NAME = re.compile(r"(^|_)(created|updated|date|time|timestamp|registered|joined|visit|paid|at)($|_)|_at$|_on$|date", re.I)
MAX_FILE_BYTES = 50 * 1024 * 1024


@dataclass
class Dataset:
    source: str
    name: str
    kind: str  # table, file, log
    rows: int
    columns: dict[str, list] = field(default_factory=dict)
    dates: dict[str, str] = field(default_factory=dict)  # column -> oldest value (ISO)


@dataclass
class Source:
    name: str
    kind: str  # database, files
    engine: str
    datasets: list[Dataset] = field(default_factory=list)
    error: str | None = None
    unencrypted_file: bool = False


def safe_target_name(target: str) -> str:
    """A target name that never contains a password."""
    if "://" in target:
        try:
            return make_url(target).render_as_string(hide_password=True)
        except Exception:
            return re.sub(r"//([^:/@]+):[^@]+@", r"//\1:***@", target)
    return target


def _to_iso(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    text = str(value).strip().replace("Z", "+00:00")
    for candidate in (text, text[:19], text[:10]):
        try:
            return datetime.fromisoformat(candidate).isoformat()
        except ValueError:
            continue
    return None


def read_database(url: str, sample: int, display: str | None = None) -> Source:
    engine = create_engine(url)
    src = Source(display or safe_target_name(url), "database", engine.dialect.name)
    if engine.dialect.name == "sqlite":
        db_path = make_url(url).database
        if db_path and Path(db_path).exists():
            with open(db_path, "rb") as fh:
                src.unencrypted_file = fh.read(16).startswith(b"SQLite format 3")
    try:
        insp = inspect(engine)
        meta = MetaData()
        with engine.connect() as conn:
            for table_name in insp.get_table_names():
                table = Table(table_name, meta, autoload_with=engine)
                rows = conn.execute(select(func.count()).select_from(table)).scalar() or 0
                result = conn.execute(select(table).limit(sample))
                keys = list(result.keys())
                columns: dict[str, list] = {k: [] for k in keys}
                for row in result:
                    for k, v in zip(keys, row):
                        columns[k].append(v)
                ds = Dataset(src.name, table_name, "table", rows, columns)
                for col in table.columns:
                    type_name = type(col.type).__name__.lower()
                    if "date" in type_name or "time" in type_name or DATE_NAME.search(col.name):
                        oldest = _to_iso(conn.execute(select(func.min(col))).scalar())
                        if oldest:
                            ds.dates[col.name] = oldest
                src.datasets.append(ds)
    finally:
        engine.dispose()
    return src


def _read_file(path: Path, root: Path, sample: int) -> Dataset | None:
    rel = path.relative_to(root).as_posix() if path != root else path.name
    suffix = path.suffix.lower()
    if path.stat().st_size > MAX_FILE_BYTES:
        return None
    with open(path, encoding="utf-8", errors="replace", newline="") as fh:
        if suffix in {".csv", ".tsv"}:
            reader = csv.DictReader(fh, delimiter="\t" if suffix == ".tsv" else ",")
            columns: dict[str, list] = {k: [] for k in (reader.fieldnames or [])}
            rows = 0
            for row in reader:
                rows += 1
                if rows <= sample:
                    for k in columns:
                        columns[k].append(row.get(k))
            ds = Dataset(str(root), rel, "file", rows, columns)
        elif suffix in {".json", ".jsonl", ".ndjson"}:
            text = fh.read()
            try:
                data = json.loads(text) if suffix == ".json" else [json.loads(l) for l in text.splitlines() if l.strip()]
            except json.JSONDecodeError:
                data = text.splitlines()
            if isinstance(data, dict):
                data = next((v for v in data.values() if isinstance(v, list)), [data])
            records = [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []
            if records:
                columns = {}
                for r in records[:sample]:
                    for k, v in r.items():
                        if not isinstance(v, (dict, list)):
                            columns.setdefault(str(k), []).append(v)
                ds = Dataset(str(root), rel, "file", len(records), columns)
            else:
                lines = [l for l in text.splitlines() if l.strip()]
                ds = Dataset(str(root), rel, "log", len(lines), {"content": lines[:sample]})
        else:
            lines = [l.rstrip("\n") for l in fh if l.strip()]
            ds = Dataset(str(root), rel, "log", len(lines), {"content": lines[:sample]})
    for col, values in ds.columns.items():
        if DATE_NAME.search(col):
            isos = [i for i in (_to_iso(v) for v in values) if i]
            if isos:
                ds.dates[col] = min(isos)
    return ds


def read_files(target: str, sample: int) -> Source:
    root = Path(target)
    src = Source(str(root), "files", "filesystem")
    paths: Iterator[Path] = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    for path in paths:
        if path.suffix.lower() in FILE_SUFFIXES and not any(part.startswith(".") for part in path.parts[-3:]):
            ds = _read_file(path, root if root.is_dir() else root.parent, sample)
            if ds:
                src.datasets.append(ds)
    return src


def open_target(target: str, sample: int = 500) -> Source:
    """A database URL, a SQLite file, a data file, or a folder of exports and logs."""
    path = Path(target)
    try:
        if "://" in target:
            return read_database(target, sample)
        if path.is_file() and path.suffix.lower() in DB_SUFFIXES:
            return read_database(f"sqlite:///{path.resolve().as_posix()}", sample, display=str(path))
        if path.exists():
            return read_files(target, sample)
        return Source(safe_target_name(target), "unknown", "", error="Target not found")
    except Exception as exc:  # report the failure instead of crashing the whole scan
        return Source(safe_target_name(target), "database" if "://" in target else "files", "",
                      error=f"{type(exc).__name__}: {str(exc).splitlines()[0][:200]}")
