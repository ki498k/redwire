import ipaddress
import re
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from . import scanner

app = FastAPI()
ExportLanguage = Literal["en", "id"]

INDEX_HTML = Path(__file__).resolve().parent / "static" / "index.html"

# hasil scan terakhir disimpan di memori, hilang kalau proses restart
last_scan: dict | None = None

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


class ScanRequest(BaseModel):
    target: str
    preset: str | None = None
    ports: str | None = None
    timeout: float = Field(1.5, gt=0, le=30)
    concurrency: int = Field(100, ge=1, le=1000)

    @field_validator("target")
    @classmethod
    def valid_target(cls, v: str) -> str:
        v = v.strip()
        try:
            ipaddress.ip_address(v)
            return v
        except ValueError:
            pass
        if HOSTNAME_RE.match(v):
            return v
        raise ValueError("target harus IP atau hostname yang valid")

    @field_validator("preset")
    @classmethod
    def valid_preset(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip().lower()
        if v not in scanner.PRESETS:
            raise ValueError(f"preset harus salah satu dari: {', '.join(scanner.PRESETS)}")
        return v

    @field_validator("ports")
    @classmethod
    def valid_ports(cls, v: str | None) -> str | None:
        if v is None:
            return None
        scanner.parse_ports(v)  # lempar ValueError kalau formatnya salah
        return v


def _resolve_ports(req: ScanRequest) -> list[int]:
    if req.ports:
        return scanner.parse_ports(req.ports)
    return scanner.parse_ports(req.preset or "top")


EXPORT_LABELS = {
    "en": {
        "title": "RedWire Scan Report",
        "scanned_at": "Scanned At",
        "duration": "Duration",
        "total_ports": "Ports Scanned",
        "open_ports": "Open Ports",
        "tls_issues": "TLS Issues",
        "status": "Open",
        "service": "Service",
        "tls_info": "TLS Info",
        "no_open_ports": "No open ports found.",
        "issuer": "issuer",
        "issues": "issues",
        "handshake_failed": "TLS handshake failed",
        "expired": "expired",
        "self_signed": "self-signed",
    },
    "id": {
        "title": "Laporan Scan RedWire",
        "scanned_at": "Waktu Scan",
        "duration": "Durasi",
        "total_ports": "Port yang Dipindai",
        "open_ports": "Port Terbuka",
        "tls_issues": "Isu TLS",
        "status": "Terbuka",
        "service": "Layanan",
        "tls_info": "Info TLS",
        "no_open_ports": "Tidak ada port terbuka.",
        "issuer": "penerbit",
        "issues": "isu",
        "handshake_failed": "Handshake TLS gagal",
        "expired": "kedaluwarsa",
        "self_signed": "self-signed",
    },
}


def _tls_markdown(tls: dict | None, lang: ExportLanguage) -> str:
    if not tls:
        return "-"
    labels = EXPORT_LABELS[lang]
    if tls.get("error"):
        return tls["error"].replace(
            "handshake TLS gagal", labels["handshake_failed"], 1
        )
    parts = [f"{tls.get('version')} / {tls.get('cipher')}"]
    if tls.get("issuer"):
        parts.append(f"{labels['issuer']}: {tls['issuer']}")
    if tls.get("not_after"):
        parts.append(f"notAfter: {tls['not_after']}")
    if tls.get("issues"):
        issues = [
            labels.get(issue, issue.replace("_", " "))
            for issue in tls["issues"]
        ]
        parts.append(f"{labels['issues']}: " + ", ".join(issues))
    return "; ".join(parts)


def _markdown_report(report: dict, lang: ExportLanguage) -> str:
    labels = EXPORT_LABELS[lang]
    lines = [
        f"# {labels['title']}",
        "",
        f"- Target: `{report.get('target')}` (`{report.get('ip')}`)",
        f"- {labels['scanned_at']}: {report.get('scanned_at')}",
        f"- {labels['duration']}: {report.get('duration_ms')} ms",
        f"- {labels['total_ports']}: {report.get('total_ports')}",
        f"- {labels['open_ports']}: {report.get('open_ports')}",
        f"- {labels['tls_issues']}: {report.get('tls_issues')}",
        "",
    ]
    ports = report.get("ports") or []
    if not ports:
        lines.append(labels["no_open_ports"])
        return "\n".join(lines) + "\n"
    lines.extend([
        f"| Port | Status | {labels['service']} | Banner | {labels['tls_info']} |",
        "| --- | --- | --- | --- | --- |",
    ])
    for port in ports:
        banner = " ".join((port.get("banner") or "-").split()).replace("|", "\\|")
        lines.append(
            f"| {port.get('port')} | {labels['status']} | {port.get('service')} "
            f"| {banner} | {_tls_markdown(port.get('tls'), lang)} |"
        )
    return "\n".join(lines) + "\n"


@app.get("/", include_in_schema=False)
async def index():
    return FileResponse(INDEX_HTML, media_type="text/html")


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/api/scan")
async def run_scan(req: ScanRequest):
    global last_scan
    try:
        report = await scanner.scan(req.target, _resolve_ports(req), req.timeout, req.concurrency)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    last_scan = report
    return report


@app.get("/api/export/json")
async def export_json(lang: ExportLanguage = "en"):
    if last_scan is None:
        raise HTTPException(status_code=404, detail="belum ada hasil scan")
    return JSONResponse(
        content={**last_scan, "lang": lang},
        headers={"Content-Disposition": 'attachment; filename="redwire-scan.json"'},
    )


@app.get("/api/export/markdown")
async def export_markdown(lang: ExportLanguage = "en"):
    if last_scan is None:
        raise HTTPException(status_code=404, detail="belum ada hasil scan")
    return PlainTextResponse(
        _markdown_report(last_scan, lang),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="redwire-scan.md"'},
    )
