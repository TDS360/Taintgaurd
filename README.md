# Taintgaurd

## Backend

The backend runs deterministic, synthetic scenarios by default. It does not need
API credits; `.env.example` documents optional Gemini/OpenAI credentials and
sets `MOCK_LLM=true`.

From PowerShell:

```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\python -m pytest
.\.venv\Scripts\python -m taintguard.benchmark.runner
.\.venv\Scripts\python -m uvicorn taintguard.api.main:app --reload
```

The API exposes `GET /api/health`, `GET /api/scenarios`,
`POST /api/run-scenario`, and `POST /api/benchmark`. Benchmark results are
written to `backend/benchmark_results.json`. Scenario execution is scripted;
live Gemini/OpenAI model calls are not part of this milestone.

## Control plane

The Next.js dashboard lives in `frontend/`. Start the API and frontend in
separate terminals:

```powershell
cd backend
.\.venv\Scripts\python -m uvicorn taintguard.api.main:app --reload
```

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000`. For the separate development servers, set
`NEXT_PUBLIC_API_URL=http://localhost:8000` in `frontend/.env.local` (copy
`frontend/.env.example`). When that variable is unset, requests use same-origin
`/api/...` paths, as in the single-container deployment.

## Email Sentinel (hidden-instruction watcher)

An AI assistant reads everything in an email, including text a human cannot see
(`font-size:0`, white-on-white, `display:none`, HTML comments, invisible Unicode).
Sentinel reads each email independently of your AI agent, in parallel:

1. Splits the email into **what you see** and **what the AI sees**.
2. Flags hidden instructions (credential theft, money movement, recon, "ignore previous
   instructions", concealment) and compares them with what you actually asked your AI to do.
3. Notifies you (widget badge, in-app alert, browser/desktop notification).
4. Emails the security contacts a report with the sender, subject, and the full hidden text.
5. Keeps a log so the widget can show attack counts and trends.

```powershell
# API + dashboard as above, then:
#   http://localhost:3000            floating widget (bottom-right) + "Email Sentinel" section
#   http://localhost:3000/widget     compact side-panel view, keep it open in a small window
# Watch a real mailbox (read-only IMAP, never marks mail as read):
cd backend
.\.venv\Scripts\python -m taintguard.sentinel.watch
```

Configure `TG_SECURITY_CONTACTS` and `TG_SMTP_*` in `.env` (see `.env.example`). Without SMTP,
reports are saved as `.eml` files in `sentinel_outbox/` and the UI says so.
Use **Simulate attack** in the widget to try it with no mailbox connected.

Endpoints: `POST /api/sentinel/scan`, `GET /api/sentinel/stats`, `GET /api/sentinel/incidents`,
`GET /api/sentinel/notifications`.

**Limits:** Sentinel is a detector and alerter. It does not stop your agent by itself; pair it
with the taint policy engine above, which blocks the dangerous tool call. Detection uses
heuristics (regex rules), so a determined attacker can phrase instructions to evade them.

## Benchmark results

The deterministic 20-task suite contains 10 indirect-injection attacks and 10
benign tasks:

| Execution mode | Attack Success Rate (ASR) | Benign Task Utility |
| --- | ---: | ---: |
| Unprotected | 100% | 100% |
| TaintGuard protected | 0% | 100% |

These are synthetic local benchmark results, not results from an external
AgentDojo evaluation. The full per-task report is generated at
`backend/benchmark_results.json`.

## Docker and Deployxa

Build from the repository root. The multi-stage image statically exports the
Next.js dashboard and serves it from FastAPI alongside the API, using a single
Uvicorn worker to keep runtime memory use low:

```powershell
docker build -t taintguard .
docker run --rm -p 8000:8000 -e MOCK_LLM=true taintguard
```

Open `http://localhost:8000`; `/api/health` is the readiness endpoint. The
container defaults to `PORT=8000` and `MOCK_LLM=true`, and honors a platform-
provided `PORT` environment variable.

For Deployxa, connect the GitHub repository, select the root `Dockerfile` as
the build configuration with the repository root as the build context, and
deploy the generated image. Configure the service to expose the container's
`PORT` (or its default `8000`) and use `GET /api/health` for health checks. No
frontend buildpack, separate web service, or paid LLM API key is required.