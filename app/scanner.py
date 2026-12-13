# Modul scanner: async port scanning, banner grabbing, dan TLS inspection.
import asyncio
import os
import socket
import ssl
import tempfile
import time
from collections.abc import Iterator
from contextlib import suppress
from datetime import datetime, timezone

PRESETS = {
    "top": [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995,
            3306, 3389, 5432, 6379, 8080, 8443],
    "web": [80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000],
    "db": [1433, 1521, 3306, 5432, 5984, 6379, 9042, 9200, 11211, 27017],
    "admin": [22, 23, 135, 139, 445, 3389, 5900, 5985, 5986, 10000],
}

# cadangan nama service, soalnya getservbyport di Windows sering kosong
SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "ms-wbt-server",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-alt",
    8443: "https-alt", 27017: "mongodb",
}

HTTP_PORTS = {80, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000}
TLS_PORTS = {443, 465, 636, 853, 993, 995, 2376, 5061, 5986, 6443, 8443,
             8883, 9443}


def parse_ports(spec: str) -> list[int]:
    spec = (spec or "").strip().lower()
    if spec in PRESETS:
        return list(PRESETS[spec])
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                lo, hi = (int(x) for x in part.split("-", 1))
                if lo > hi:
                    raise ValueError
                rng = range(lo, hi + 1)
            else:
                rng = [int(part)]
        except ValueError:
            raise ValueError(f"port tidak valid: '{part}'") from None
        for port in rng:
            if not 1 <= port <= 65535:
                raise ValueError(f"port {port} di luar rentang 1-65535")
            ports.add(port)
    if not ports:
        raise ValueError("daftar port kosong")
    return sorted(ports)


def _service_name(port: int) -> str:
    if port in SERVICES:
        return SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


async def _grab_banner(reader, writer, host: str, port: int, timeout: float):
    try:
        if port in HTTP_PORTS:
            writer.write(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            await writer.drain()
        data = await asyncio.wait_for(reader.read(512), timeout)
    except (OSError, TimeoutError):
        return None
    text = data.decode("utf-8", "replace").replace("\x00", "").strip()
    return text[:400] or None


def _parse_cert_date(value):
    if not value:
        return None
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _decode_cert(der: bytes) -> dict:
    decoder = getattr(ssl._ssl, "_test_decode_cert", None)
    if not der or decoder is None:
        return {}
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der))
        # shortcut: X.509 cuma bisa dibaca lewat _test_decode_cert + file temp;
        # pindah ke library cryptography kalau butuh field cert lain
        return decoder(path)
    except (OSError, ValueError, ssl.SSLError):
        return {}
    finally:
        with suppress(OSError):
            os.unlink(path)


def _rdn(seq) -> str:
    return ", ".join(f"{k}={v}" for rdn in seq or () for k, v in rdn)


async def _inspect_tls(ip: str, host: str, port: int, timeout: float) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # cert rusak tetap diambil, masalahnya dicatat di issues
    sni = None if host == ip else host
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=sni), timeout
        )
    except (OSError, TimeoutError, ssl.SSLError) as exc:
        return {"error": f"handshake TLS gagal ({type(exc).__name__})"}
    try:
        obj = writer.get_extra_info("ssl_object")
        cipher = obj.cipher()
        info = {
            "version": obj.version(),
            "cipher": cipher[0] if cipher else None,
            "issuer": None,
            "not_after": None,
            "expired": None,
            "self_signed": None,
            "issues": [],
        }
        cert = _decode_cert(obj.getpeercert(binary_form=True))
        if cert:
            info["issuer"] = _rdn(cert.get("issuer"))
            info["self_signed"] = cert.get("issuer") == cert.get("subject")
            not_after = _parse_cert_date(cert.get("notAfter"))
            if not_after:
                info["not_after"] = not_after.isoformat()
                info["expired"] = not_after < datetime.now(timezone.utc)
                if info["expired"]:
                    info["issues"].append("expired")
            if info["self_signed"]:
                info["issues"].append("self_signed")
        return info
    finally:
        writer.close()
        with suppress(OSError):
            await writer.wait_closed()


async def _check_port(ip: str, host: str, port: int, timeout: float, sem):
    async with sem:
        if port in TLS_PORTS:
            try:
                # koneksi polos dulu cuma buat memastikan port memang hidup
                _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
            except (OSError, TimeoutError):
                return None
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()
            banner, tls = None, await _inspect_tls(ip, host, port, timeout)
        else:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
            except (OSError, TimeoutError):
                return None
            try:
                banner = await _grab_banner(reader, writer, host, port, timeout)
            finally:
                writer.close()
                with suppress(OSError):
                    await writer.wait_closed()
            tls = None
    return {"port": port, "service": _service_name(port), "banner": banner, "tls": tls}


async def scan(host: str, ports: list[int], timeout: float = 1.5,
               concurrency: int = 100) -> dict:
    started = time.perf_counter()
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(
            host, None, type=socket.SOCK_STREAM
        )
    except OSError as exc:
        raise ValueError(f"host tidak bisa di-resolve: {host}") from exc
    v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
    # shortcut: cuma IP pertama yang discan; putar semua kandidat kalau target punya banyak record
    ip = v4[0] if v4 else infos[0][4][0]
    sem = asyncio.Semaphore(concurrency)
    results = await asyncio.gather(*(_check_port(ip, host, p, timeout, sem) for p in ports))
    open_ports = sorted((r for r in results if r), key=lambda r: r["port"])
    return {
        "target": host,
        "ip": ip,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_ms": round((time.perf_counter() - started) * 1000),
        "total_ports": len(ports),
        "open_ports": len(open_ports),
        "tls_issues": sum(1 for p in open_ports if p["tls"] and p["tls"].get("issues")),
        "ports": open_ports,
    }


def _tls_summary(tls: dict | None) -> str:
    if not tls:
        return "-"
    if tls.get("error"):
        return tls["error"]
    parts = [f"{tls.get('version')} / {tls.get('cipher')}"]
    if tls.get("issuer"):
        parts.append(f"issuer: {tls['issuer']}")
    if tls.get("not_after"):
        parts.append(f"notAfter: {tls['not_after']}")
    if tls.get("issues"):
        parts.append("issues: " + ", ".join(tls["issues"]))
    return "; ".join(parts)


def to_markdown(report: dict) -> Iterator[str]:
    """Yield laporan scan sebagai baris-baris markdown."""
    yield "# Laporan scan RedWire"
    yield ""
    yield f"- Target: `{report.get('target')}` ({report.get('ip')})"
    yield f"- Waktu: {report.get('scanned_at')}"
    yield f"- Durasi: {report.get('duration_ms')} ms"
    yield f"- Port dicek: {report.get('total_ports')}"
    yield f"- Port terbuka: {report.get('open_ports')}"
    yield f"- TLS issues: {report.get('tls_issues')}"
    yield ""
    ports = report.get("ports") or []
    if not ports:
        yield "Tidak ada port terbuka."
        return
    yield "| Port | Service | Banner | TLS |"
    yield "| --- | --- | --- | --- |"
    for p in ports:
        banner = " ".join((p.get("banner") or "-").split()).replace("|", "\\|")
        yield f"| {p.get('port')} | {p.get('service')} | {banner} | {_tls_summary(p.get('tls'))} |"
