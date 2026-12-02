# Hind Imperium

**Stateless Threat Intelligence & Static Malware Analysis Platform**

Hind Imperium is an instant, zero-persistence malware triage workspace built with FastAPI and Next.js 14. Uploaded samples are analyzed strictly statically in temporary isolation and deleted immediately once the stream completes. No database, cache server, accounts, or saved telemetry.

## Architecture

```text
Browser (Next.js 14 on Vercel)
   │
   ├─► POST /api/v1/analyze/file       ──┐
   ├─► POST /api/v1/analyze/hash       ──┤
   ├─► POST /api/v1/analyze/ip         ──┼─► FastAPI Single-Worker Stream (Render)
   ├─► POST /api/v1/analyze/domain     ──┤      │
   ├─► POST /api/v1/analyze/url        ──┤      ├── Static Engine (hashes, filetype, pefile, entropy, YARA, IOCs)
   ├─► POST /api/v1/analyze/indicator  ──┤      ├── Classifier (hash, URL, domain, IP + defanged refanging + SSRF guard)
   └─► GET  /health                    ──┘      ├── Threat Intel (VirusTotal v3, MalwareBazaar, URLhaus)
                                                ├── 24h In-Memory TTL Cache + 4/min & 500/day VT Quota Limiter
                                                └── NDJSON StreamingResponse (real-time stage & partial events)
```

## Supported Inputs & Capabilities

- **Dedicated Sections (`/api/v1/analyze/{file,hash,ip,domain,url}` + unified `/indicator`)**: Users can click directly between **File**, **Hash** (MD5/SHA1/SHA256), **IP** (IPv4/IPv6), **Domain** (punycode supported), and **URL** (`http://`/`https://`), with type-strict backend validation plus defanged IOC cleaning (`hxxp[:]//evil[.]com`). Private, loopback, link-local, carrier-grade NAT, and `.local`/internal addresses return a clean notice without external queries.
- **File Triage (`/api/v1/analyze/file`)**: Up to 32 MB static inspection (hashes, magic byte mismatch check, PE headers/anomalies/suspicious imports, Shannon entropy per section, regex IOC extraction, local YARA matching).

## Privacy, Safety & Fair-Use Guarantees

- **Zero storage**: Files are streamed to an isolated OS temp file, never executed, and deleted unconditionally in a `finally` block when analysis finishes or aborts.
- **No cloud payload uploads**: Only cryptographic digests (MD5/SHA1/SHA256) are sent for uploaded files.
- **Zero target connections**: The server never resolves DNS, opens sockets, or fetches user-supplied URLs, domains, or IPs. The UI renders all submitted indicators strictly as non-clickable monospace text with defanged copy helpers.
- **Deterministic scoring**: Transparent 0–100 score weighted per mode (file static + intel, hash mode with VirusTotal/MalwareBazaar/sandbox consensus, and indicator mode with VirusTotal + URLhaus + community reputation).
- **API Fair Use**: Responses are cached in-memory up to 24 hours (max 500 entries) to stay comfortably within free-tier quotas.

## Local Setup

### Prerequisites
- Python 3.11+ (pinned `3.11.11` in `render.yaml`)
- Node.js 20+ & npm

### Backend — Linux / macOS

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp ../.env.example .env
uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1
```

### Backend — Windows (PowerShell)

```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item ..\.env.example .env
uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1
```

*Note on `yara-python` on Windows Python 3.14:* `yara-python` ships prebuilt wheels up to Python 3.13 (`requirements.txt` restricts `yara-python` to `python_version < '3.14'`). When `yara-python` is not installed, `backend/app/services/analysis/yara.py` automatically runs its pure-Python YARA rule parser fallback.

### Frontend

```bash
cd frontend
cp .env.example .env.local
npm install
npm run dev
```

## Environment Variables

### Backend (`backend/.env` or Render Environment)

| Variable | Description | Default |
|----------|-------------|---------|
| `VT_API_KEY` | Optional VirusTotal Public API v3 key | *(empty)* |
| `ABUSECH_AUTH_KEY` | Optional abuse.ch Auth-Key shared by MalwareBazaar & URLhaus (`MALWAREBAZAAR_AUTH_KEY` fallback supported) | *(empty)* |
| `MAX_UPLOAD_SIZE_MB` | Maximum multipart upload size in MB | `32` |
| `CORS_ORIGINS` | Allowed frontend origins (comma-separated or JSON array, no `*`) | `["http://localhost:3000"]` |
| `DEBUG` | Enable debug mode | `false` |

### Frontend (`frontend/.env.local` or Vercel Environment)

| Variable | Description | Default |
|----------|-------------|---------|
| `NEXT_PUBLIC_API_URL` | Direct URL to FastAPI backend (browser uploads directly, never proxied) | `http://localhost:8000` |

## Limits

- **File upload cap**: 32 MB (`HTTP 413` above cap; `HTTP 400` on 0-byte files).
- **Per-IP rate limits**: 5 file scans and 20 indicator lookups per 10 minutes (`HTTP 429` with `Retry-After`).
- **VirusTotal free-tier quota**: 4 requests/minute and 500 requests/day process-wide; hitting quota emits a non-blocking notice while keeping all other results.
- **In-memory TTL cache**: Up to 500 external lookup responses cached for 24 hours per worker instance.

## Deployment

### Backend on Render

1. Create a Web Service from this repo using `render.yaml` (`rootDir: backend`, `PYTHON_VERSION: 3.11.11`, start command `uvicorn main:app --host 0.0.0.0 --port $PORT --workers 1`).
2. Configure `VT_API_KEY`, `ABUSECH_AUTH_KEY` (reused for both MalwareBazaar & URLhaus), and `CORS_ORIGINS` (your Vercel domain) in Render Environment.

### Frontend on Vercel

1. Import the repository in Vercel and set **Root Directory** to `frontend`.
2. Set `NEXT_PUBLIC_API_URL` to your deployed Render backend URL (no trailing slash).
3. Deploy — Next.js communicates directly from the browser to the Render API over HTTPS/CORS.

## Checks

```bash
# Backend
cd backend
pytest -v
ruff check app tests main.py
mypy app main.py

# Frontend
cd frontend
npm run lint
npm run test
npm run build
```
