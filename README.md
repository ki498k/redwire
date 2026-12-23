# RedWire

RedWire is a local web interface for scanning TCP ports and reviewing basic service and TLS details. The FastAPI backend serves a single static page; there is no frontend build step.

## Key Features

- **Python-based async scanning:** Uses `asyncio` with Python's `socket` and `ssl` modules. It does not require an external scanner binary and runs on Windows and Linux, including Parrot OS.
- **Bounded connections:** An `asyncio.Semaphore` limits concurrent connections. Set the per-connection timeout and concurrency in the scan form; defaults are 1.5 seconds and 100 connections.
- **Port selection:** Choose the `top`, `web`, `db`, or `admin` preset, or enter a custom list or range such as `22,80,443` or `1-1024`.
- **Best-effort service details:** Open ports receive a service label and a limited banner read. HTTP ports get a `HEAD /` request before the initial response is read.
- **TLS inspection:** For configured TLS ports, RedWire reports the negotiated TLS version and cipher suite, certificate issuer, and expiry (`notAfter`). Self-signed and expired certificates are flagged; handshake failures are returned as per-port errors.
- **Local dark interface:** A minimal, high-contrast web UI shows scan metrics, open ports, service labels, banners, and TLS details. Contextual tooltips explain scan inputs.
- **JSON and Markdown reports:** Export the most recent scan from the results panel with one click.

## Screenshots

![RedWire top-port scan results for example.com](docs/preview.png)

*Top-port scan with four open ports, an HTTP banner, TLS details, and export controls.*

![RedWire expired certificate result for expired.badssl.com](docs/tls-issues.png)

*Expired TLS certificate flagged in the results table and TLS issue counter.*

![RedWire scan form with the custom ports tooltip open](docs/tooltip-ui.png)

*Contextual help shown for the custom ports field.*

## Quick Start

Requires Python 3.10 or newer.

### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
uvicorn app.main:app --reload
```

If PowerShell blocks virtual environment activation, use the venv's Python directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

### Linux / Parrot OS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/) after Uvicorn starts.

## Export / Reporting

After a scan completes, use **Export JSON** or **Export MD** in the results panel. The downloads are named `redwire-scan.json` and `redwire-scan.md`. Reports include the target, resolved IP, scan time, duration, port counts, open-port details, and any TLS issues.

See the `example.com` scan as an [English Markdown report](docs/export-sample-en.md) or [Indonesian Markdown report](docs/export-sample-id.md).

The latest result is held in server memory. Restarting the server clears it, and exports remain unavailable until another scan completes.

## Runtime Notes

- A port is marked open when its TCP connection succeeds. Service labels, banners, and TLS details are best-effort; silent services may return no banner.
- A hostname scan checks one resolved address, choosing the first IPv4 address when available. It does not scan every address returned by DNS.
- The page is served locally, but its Tailwind CSS and fonts load from external CDNs. Browser internet access is needed for the intended styling.

## Project Structure

```text
.
├── app/
│   ├── main.py
│   ├── scanner.py
│   └── static/
│       └── index.html
├── docs/
│   ├── export-sample-en.md
│   ├── export-sample-id.md
│   ├── preview.png
│   ├── tls-issues.png
│   └── tooltip-ui.png
├── README.md
└── requirements.txt
```

## Legal / Scope

Use RedWire only in a local lab or against targets for which you have written authorization.
