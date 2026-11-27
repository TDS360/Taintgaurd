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

Open `http://localhost:3000`. The frontend calls the API at
`http://localhost:8000` by default; override it with `NEXT_PUBLIC_API_URL` in
`frontend/.env.local` if needed.