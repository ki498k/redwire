import ipaddress
import re
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from . import scanner

app = FastAPI()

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
async def export_json():
    if last_scan is None:
        raise HTTPException(status_code=404, detail="belum ada hasil scan")
    return JSONResponse(
        content=last_scan,
        headers={"Content-Disposition": 'attachment; filename="redwire-scan.json"'},
    )


@app.get("/api/export/markdown")
async def export_markdown():
    if last_scan is None:
        raise HTTPException(status_code=404, detail="belum ada hasil scan")
    return PlainTextResponse(
        "\n".join(scanner.to_markdown(last_scan)) + "\n",
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="redwire-scan.md"'},
    )
