# Hind Imperium

**Malware Analysis & Threat Intelligence Platform**

A self-hosted, open-source malware analysis platform inspired by VirusTotal and ANY.RUN.
Upload suspicious files for automated static analysis, threat intelligence enrichment,
and AI-powered reporting — all running locally.

## Architecture

```mermaid
flowchart TD
    subgraph Frontend
        UI["Next.js 14 App"]
    end

    subgraph Backend
        API["FastAPI"]
        Worker["Celery Worker"]
    end

    subgraph Analysis_Engine["Analysis Engine"]
        Hash["Hashing"]
        FT["File Type"]
        PE["PE Parser"]
        Ent["Entropy"]
        YARA["YARA Rules"]
        Str["Strings"]
        IOC["IOC Extraction"]
        Score["Threat Scoring"]
    end

    subgraph External
        VT["VirusTotal API"]
        MB["MalwareBazaar API"]
    end

    subgraph AI
        Ollama["Ollama / Mistral 7B"]
    end

    subgraph Infrastructure
        PG["PostgreSQL"]
        Redis["Redis"]
    end

    UI -->|REST API| API
    API -->|Enqueue| Redis
    Redis -->|Dequeue| Worker
    Worker --> Hash & FT & PE & Ent & YARA & Str & IOC
    IOC --> Score
    Worker -->|Lookup SHA256| VT & MB
    Worker -->|Generate Report| Ollama
    Worker -->|Store Results| PG
    API -->|Query| PG
    VT & MB -.->|Cached in| Redis
```

## Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python 3.11, FastAPI, Celery |
| Database | PostgreSQL 16, SQLAlchemy 2, Alembic |
| Cache / Broker | Redis 7 |
| Analysis | yara-python, pefile, python-magic |
| AI | Ollama (Mistral 7B) |
| Frontend | Next.js 14, TypeScript, Tailwind, shadcn/ui |
| Infrastructure | Docker Compose |

## Quick Start

```bash
# 1. Clone and configure
cp .env.example .env

# 2. Start all services
make up
# or: docker compose up --build -d

# 3. Verify
curl http://localhost:8000/health
# → {"status":"ok","service":"Hind Imperium"}

# 4. View logs
make logs
```

## Development

```bash
# Run tests
make test

# Lint
make lint

# Stop everything
make down
```

## Project Structure

```
hind-imperium/
├── backend/
│   ├── app/
│   │   ├── api/            # FastAPI routers
│   │   ├── core/           # Config, logging, security
│   │   ├── models/         # SQLAlchemy models
│   │   ├── schemas/        # Pydantic schemas
│   │   ├── services/       # Analysis, intel, AI
│   │   ├── workers/        # Celery tasks
│   │   └── db/             # Database session & migrations
│   ├── tests/
│   ├── yara_rules/
│   ├── Dockerfile
│   └── pyproject.toml
├── frontend/               # Next.js (Phase 2+)
├── docker-compose.yml
├── Makefile
└── .env.example
```

## License

MIT
