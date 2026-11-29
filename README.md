# SENTINEL AI

**SIH25173 — Conversational SIEM Assistant for Investigation and Automated Threat Reporting using NLP**

SENTINEL AI is a full-stack Security Operations Center (SOC) investigation platform that translates natural-language analyst questions into typed, policy-validated SIEM queries, retrieves live or simulated security telemetry, runs deterministic threat correlation and MITRE ATT&CK mapping inside a LangGraph multi-agent workflow, generates evidence-grounded Groq Cloud LLM executive briefings, and exports tamper-evident PDF, JSON, and CSV incident reports.

---

## Key Features & Capabilities

### 1. Live & Synthetic SIEM Modes
- **Live Elastic Cloud / Elasticsearch 8.x (`SIEM_PROVIDER=elasticsearch`, `SENTINEL_DATA_MODE=live`):**
  - Read-only Elasticsearch 8.x Query DSL compilation (`match_all`, `term`, `terms`, `range`, `match`, `wildcard`, `exists`, `_id`/`event.id` resolution, and aggregations) against allowlisted index patterns (`logs-*`, `winlogbeat-*`, `.ds-logs-*`, `wazuh-alerts-*`).
  - Elastic Common Schema (ECS) normalization supporting Windows Elastic Agent streams (`logs-windows.powershell-*`, `logs-system.security-*`, `winlog`, `process`, `iam`, `file`, `authentication`, `destination`, `network`), `log.level` severity inference, and honest shard-failure warnings.
- **Wazuh Manager (`SIEM_PROVIDER=wazuh`):** JWT-authenticated Wazuh REST API adapter with canonical alert normalization.
- **Deterministic Synthetic Mode (`SIEM_PROVIDER=synthetic`):** In-memory 94-event benchmark suite across 10 attack & benign scenarios for reproducible offline development and CI testing, clearly marked with `SYNTHETIC DATA` UI badges and PDF watermarks.

### 2. Multi-Agent LangGraph Investigation Pipeline
1. **Intent Planner (`plan_intent_node`):** Converts multi-turn natural-language inquiries (single-category hunts, multi-category `OR` queries, IP/account follow-ups, time expressions, and specific event ID drilldowns) into strict **Sentinel Query Specifications (SQS)**.
2. **Safety Validator (`validate_query_node`):** Enforces Pydantic `extra="forbid"` schemas, approved ECS field allowlists, operator type compatibility, bounded page sizes, and max query windows before execution.
3. **SIEM Executor (`execute_query_node`):** Runs read-only searches via the configured SIEM provider.
4. **Deterministic Analyzer (`analyze_evidence_node`):** Applies correlation rules (`CORR_001`–`CORR_004`), maps verified behavior to MITRE ATT&CK techniques, and calculates an explainable bounded risk score (`0–100`).
5. **Groq Executive Synthesizer (`synthesize_response_node`):** Produces grounded executive summaries strictly from retrieved evidence IDs, falling back deterministically if no LLM key is configured.

### 3. Modern React SOC Dashboard (`frontend/`)
- **Overview Dashboard:** Live vs. synthetic mode badge (`LIVE SIEM MODE` / `SYNTHETIC DATA MODE`), provider & database health indicators, event severity KPIs, environment threat index, ECS category breakdown, recent telemetry stream, and quick SOC hunt launchers.
- **Redesigned AI Investigation Assistant:**
  - Executive Groq Assessment card, assessed risk posture meter (`0–100`) with score drivers, correlation pattern cards, and styled HTML MITRE ATT&CK tables.
  - Collapsible **SQS Plan** inspector, compact **Cited Evidence** drawer (with click-to-open event modal navigation), and context-aware follow-up suggestions with direct PDF report export.
- **Security Event Explorer:** Full-text search, severity pills, category filter, and Forensic Event Details modal with canonical ECS JSON inspection.
- **Investigation Workspace:** Synced risk rating, correlated findings cards, and collapsible supporting evidence inventories.
- **Threat Analysis:** Live telemetry category distribution bars, MITRE ATT&CK Enterprise matrix, and deterministic `CORR_001`–`CORR_004` rule breakdown.
- **Threat Reports & Audit Trail:** Immutable ReportLab PDF, JSON, and formula-injection-safe CSV reports with SHA-256 checksums and authenticated downloads, plus a filterable, JSON-exportable session audit log.

---

## System Architecture

```text
SOC Analyst (React 19 + TypeScript + Vite + Tailwind CSS)
      │
      ▼  JWT Bearer Auth / HTTPS REST
FastAPI API Gateway (/api/v1)
      │
      ├──► Auth & RBAC (JWT, bcrypt)
      ├──► Health & Provider Registry (/health/ready, /health/db, /providers/status)
      │
      └──► LangGraph Multi-Agent Workflow
             ├── Intent Planner & Context Resolver ──► SQS (Pydantic strict)
             ├── Mandatory QueryValidator (Allowlist, Types, Bounds)
             ├── Read-Only QueryCompiler ──► Provider Adapter:
             │     ├── Elasticsearch 8.x / Elastic Cloud (Live ECS / Windows Logs)
             │     ├── Wazuh REST Adapter
             │     └── Synthetic Provider (94 deterministic CI scenarios)
             ├── Correlation Engine (CORR_001–004) + MITRE Mapper + Risk Engine
             └── Groq Cloud LLM Synthesizer (evidence-grounded narrative)
      │
      ▼
Persistence & Reporting
      ├── SQLAlchemy 2.x Async ORM (PostgreSQL / Supabase Pooler or SQLite)
      ├── Alembic Migrations
      └── ReportLab PDF, JSON & CSV Exports (SHA-256 integrity + CSV formula guard)
```

---

## Tech Stack

| Layer | Technologies |
|---|---|
| **Backend** | Python 3.12+, FastAPI, Pydantic v2, Pydantic Settings |
| **Agent Orchestration & LLM** | LangGraph, `langchain-core`, `langchain-groq`, Groq Cloud LLM |
| **SIEM Integrations** | `elasticsearch[async]` 8.x (Elastic Cloud / Windows Elastic Agent), Wazuh REST API, Synthetic engine |
| **Database & Migrations** | PostgreSQL (Supabase Session Pooler) / SQLite (`aiosqlite`), SQLAlchemy 2.x, Alembic |
| **Frontend** | React 19, TypeScript, Vite 8, Tailwind CSS v4, `lucide-react` |
| **Reporting & Security** | ReportLab PDF, SHA-256 hashing, JWT (`python-jose`), `bcrypt`, CSV formula escaping |
| **Quality & Testing** | `pytest`, `pytest-asyncio`, `ruff`, `mypy`, `oxlint`, `tsc` |

---

## Quickstart (Local Development)

### Prerequisites
- Python **3.12+**
- Node.js **20+** & npm
- Optional: `uv` package manager

### 1. Backend Setup
```powershell
# Create and activate virtual environment
uv venv .venv
.venv\Scripts\activate

# Install backend + LangGraph/Groq + Elasticsearch dependencies
uv pip install -e ".[dev,llm,elastic]"
# Or via pip:
# pip install -r requirements.txt

# Copy environment template and configure values
copy .env.example .env

# Run database migrations
cd backend
alembic upgrade head
cd ..

# Run full test suite (offline synthetic + unit tests)
pytest backend/tests/ -q

# Start API server
uvicorn backend.app.main:app --reload --port 8000
```

### 2. Frontend Setup
```powershell
cd frontend
npm install

# Point VITE_API_BASE_URL in frontend/.env to http://127.0.0.1:8000 for local testing
npm run dev -- --port 5173
```

Open `http://localhost:5173`.

---

## Connecting Live Elastic Cloud (Windows / No Linux Required)

1. Create an **Elastic Cloud** deployment (`Elasticsearch 8.x`) and generate a read-scoped API key in **Kibana -> Stack Management -> API keys**.
2. Stream live host logs from Windows using the official **Elastic Agent** (`Integrations -> Windows -> Add agent`) or Winlogbeat into `logs-*`.
3. Set these variables in your backend `.env` (or cloud environment such as **Render**):
   ```env
   SIEM_PROVIDER=elasticsearch
   SENTINEL_DATA_MODE=live
   ELASTICSEARCH_URL=https://<your-elastic-endpoint>:443
   ELASTICSEARCH_API_KEY=<your-encoded-api-key>
   ELASTICSEARCH_INDEX_ALLOWLIST=logs-*,winlogbeat-*,.ds-logs-*,wazuh-alerts-*
   ```

> **Never commit `.env` files, `ELASTICSEARCH_API_KEY`, `GROQ_API_KEY`, `DATABASE_URL`, or JWT secrets to Git.** Keep all secrets exclusively in backend environment variables (`.env` locally or Render Environment in production).

---

## Deployment & Containerization

- **Cloud Blueprint:** `render.yaml` (FastAPI + LangGraph on Render + PostgreSQL/Supabase) and Vercel SPA frontend (`frontend/`).
- **Environment Variable Reference:** See [DEPLOYMENT_ENV_TEMPLATE.md](DEPLOYMENT_ENV_TEMPLATE.md) for the complete Render Backend & Vercel Frontend variable specification.
- **Docker Compose:** Local multi-container stack (`postgres`, `elasticsearch`, `backend`, `frontend`) defined in `docker-compose.yml`:
  ```powershell
  docker compose up --build
  ```

---

## Verification & Quality Status

Verified across backend and frontend after all live Elastic Cloud & UI updates:
- **Backend Tests (`pytest backend/tests/ -q`):** `138 passed` (unit & multi-turn integration suites, ES DSL compiler, ECS Winlog/list normalization, and intent planner tests)
- **Backend Lint (`ruff check backend/app`):** `0` errors
- **Backend Type Check (`mypy backend/app`):** `0` issues across `59` source files
- **Frontend Lint (`npm run lint` / `oxlint`):** `0` warnings and `0` errors across `16` files
- **Frontend Build (`npm run build`):** Clean `tsc -b && vite build` production bundle

---

## Security & Provenance Guarantees

- **Strict Read-Only SIEM Execution:** Write, delete, script, and unapproved-field queries are rejected by `QueryValidator` and `ElasticsearchDslCompiler`.
- **Zero Hallucination Findings:** Correlations (`CORR_001`–`CORR_004`), MITRE mappings, and risk scores (`0–100`) are computed deterministically from verified telemetry records; Groq LLM narratives are strictly bounded to retrieved evidence IDs.
- **Explicit Data-Mode Transparency:** UI navbar badges, report provenance banners, and PDF watermarks always distinguish between **`LIVE TELEMETRY`** and **`SYNTHETIC DATA MODE`**.
