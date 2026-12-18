# Raqib - personal data discovery and compliance scanner
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Web API and dashboard. Scanning is only accepted from this machine unless explicitly allowed."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

from raqib import __version__
from raqib.demo import build_demo
from raqib.report import STATIC, render_html
from raqib.scanner import scan

LOCAL_CLIENTS = {"127.0.0.1", "::1", "localhost", "testclient"}
DEMO_DIR = Path(os.environ.get("RAQIB_HOME", Path.home() / ".raqib")) / "demo"


class ScanRequest(BaseModel):
    targets: list[str] = Field(min_length=1, max_length=20)
    sample: int = Field(500, ge=10, le=10_000)
    retention_years: int = Field(5, ge=1, le=50)


def create_app() -> FastAPI:
    app = FastAPI(
        title="Raqib", version=__version__,
        description="Personal data discovery and PDPL / NCA ECC / PCI DSS compliance scanner.",
        contact={"name": "Riyadh Alotaibi", "url": "https://github.com/RiyadhAlotaibi"},
        license_info={"name": "MIT"},
    )
    app.state.last = None

    def guard(request: Request) -> None:
        host = request.client.host if request.client else ""
        if host not in LOCAL_CLIENTS and os.environ.get("RAQIB_ALLOW_REMOTE") != "1":
            raise HTTPException(403, "Scans are only accepted from this machine. Set RAQIB_ALLOW_REMOTE=1 to change that.")

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.post("/api/scan")
    def run_scan(req: ScanRequest, request: Request):
        guard(request)
        app.state.last = scan(req.targets, req.sample, req.retention_years)
        return app.state.last

    @app.post("/api/demo")
    def run_demo(request: Request):
        guard(request)
        paths = build_demo(DEMO_DIR)
        app.state.last = scan([str(paths["database"]), str(paths["files"])])
        return app.state.last

    @app.get("/api/last")
    def last():
        if not app.state.last:
            raise HTTPException(404, "No scan yet")
        return app.state.last

    @app.get("/report.html")
    def report():
        if not app.state.last:
            raise HTTPException(404, "No scan yet")
        return HTMLResponse(render_html(app.state.last),
                            headers={"Content-Disposition": 'attachment; filename="raqib-report.html"'})

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})

    return app


app = create_app()
