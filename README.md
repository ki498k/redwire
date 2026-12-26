# RedWire

Async network and service fingerprinter with a local web UI. FastAPI backend, one static HTML page for the frontend, no build step.

## Features

- Async TCP port scan with a cap on concurrent connections
- Presets (`top`, `web`, `db`, `admin`) or custom ports and ranges (`22,80,8000-8100`)
- Banner grabbing on open ports; HTTP ports get a `HEAD /` request first
- TLS inspection on common TLS ports: protocol version, cipher, issuer, expiry date, self-signed flag
- Export the last scan as JSON or Markdown
- Scan form and results table served at `http://127.0.0.1:8000/`

## Requirements

- Python 3.10 or newer
- Dependencies in `requirements.txt` (FastAPI, uvicorn, pydantic)

## Run on Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload
```

If PowerShell refuses to run `Activate.ps1`, skip activation and start the server with the venv interpreter directly:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

## Run on Linux / Parrot OS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000/` once uvicorn reports it is running.

## Usage

Enter a target IP or hostname, pick a preset or type custom ports, then hit Start Scan. Per-port timeout defaults to 1.5 seconds and concurrency to 100. Open ports show up in the table with service name, grabbed banner, and TLS details for TLS ports. The export buttons download the last scan as `redwire-scan.json` or `redwire-scan.md`.

Behaviors worth knowing before you rely on the output:

- A hostname is resolved and only the first IPv4 address is scanned.
- The last scan lives in server memory. Restarting uvicorn clears it, and both export endpoints return 404 until you scan again.
- The page loads Tailwind from its CDN, so the browser needs internet access for styling to show up.
- A port counts as open when the TCP connect succeeds. Banner text and TLS details are best-effort: a silent service returns `null` banner, and a failed TLS handshake shows up in the TLS cell as an error string.

## Legal

Use RedWire only on machines you own or have written permission to test, such as a local lab or an authorized engagement. Port scanning networks without permission is illegal in many jurisdictions.
