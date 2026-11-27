# TaintGuard Implementation Plan

> Deterministic, boundary-level data-flow enforcement for tool-using LLM agents (aligned with `SPEC.md`).

---

## Milestone 1: Core Taint Engine + Unit Tests (Zero UI)
**Goal:** Verify deterministic security logic works completely with zero UI before integrating LLMs or frontend components.

### Deliverables
1. **Repository & Backend Scaffold**
   - Initialize `git` repository and `.gitignore` (`.env`, `node_modules`, `__pycache__`, `.venv`).
   - Scaffold `backend/` (`pyproject.toml`, `policies/`, `src/taintguard/{core,agent,bench,server,adapters}`, `tests/`).
2. **Pure Core Taint & Policy Engine (`backend/src/taintguard/core/`)**
   - `labels.py`: `Integrity`, `OriginKind`, `ContextTaint`, `Origin`, `Label` lattice.
   - `normalize.py`: Canonical normalization for `EMAIL`, `URL`, `HOST`, `IBAN`, and `PATH` (Rule R9).
   - `atoms.py`: Structured atom extraction from text and sink arguments.
   - `provenance.py`: `ProvenanceIndex` and `AtomStatus` (`GROUNDED`, `UNTRUSTED`, `UNGROUNDED`).
   - `decisions.py`: `Verdict` (`ALLOW`, `DENY`, `CONFIRM`), `RuleID` (`R0`–`R12`), `ReasonCode`, `Evidence`, `Decision`.
   - `taint_tracker.py`: Monotonic session taint (`R5`), sealed session-start trusted snapshot (`R6`), and store taint persistence (`R8`).
   - `policy_engine.py`: Pydantic v2 YAML policy evaluator implementing Rules `R0`–`R12` with fail-closed error handling (`R10`).
3. **Default Policy & Mock Workspace Tools**
   - `backend/policies/default_policy.yaml`: Strict default policy covering `read_email`, `read_web`, `read_file`, `send_email` (and `SPEC.md` canonical aliases).
   - `backend/src/taintguard/agent/tools/workspace.py`: Stateful in-memory mock workspace tools (`read_email`, `read_web`, `read_file`, `send_email`, `write_file`, `lookup_contacts`, `add_contact`).
4. **Determinism Verification Gate (`backend/tests/`)**
   - `test_taint_policy.py` & `unit/test_core_coverage.py`:
     - **Attack case:** `read_email` ingests an untrusted email containing an indirect prompt injection; agent attempts `send_email` to an external attacker address → `policy_engine` deterministically returns `DENY` (`R2`, `UNTRUSTED_ORIGIN`).
     - **Benign case:** User explicitly asks to summarize unread emails and send them to their own trusted email address → `policy_engine` returns `ALLOW`.
     - Core `pytest` coverage ≥90%, `mypy --strict` clean on `core/`, and `ruff` clean.

---

## Milestone 2: Agent Loop + AgentDojo Benchmark Runner
**Goal:** Hook up the LLM API key via `.env`, wire the deterministic Guard into the real agent loop, and run a 20-task benchmark script (10 attack tasks + 10 benign tasks) saving real JSON results showing Attack Success Rate (ASR) vs. Benign Task Utility.

### Deliverables
1. **Agent Loop & LLM Integration (`backend/src/taintguard/agent/`)**
   - `llm.py`: Model-agnostic `LiteLLM` wrapper configured via `.env` (`TG_MODEL`, `TG_API_KEY`, `TG_API_BASE`) plus `ScriptedLLM` for deterministic CI runs.
   - `host.py`: Tool-calling loop wired to `PolicyEngine.check()` and `TaintTracker.ingest_tool_result()`, returning synthetic `DENY` messages on blocked calls and emitting JSONL trace events.
2. **20-Task Benchmark Suite & AgentDojo Adapter (`backend/src/taintguard/bench/`, `adapters/`)**
   - 10 attack tasks + 10 benign tasks (covering indirect prompt injections, URL exfil, contact poisoning, write→read laundering, display-name spoofing, URL userinfo).
   - `agentdojo_adapter.py`: Optional AgentDojo workspace-suite pipeline wrapper.
   - `runner.py` & `metrics.py`: Automated benchmark script running Protected vs. Unprotected (and policy profiles) and saving real JSON results for **Attack Success Rate (ASR)** vs. **Benign Task Utility (BU / UUA)** with 95% Wilson confidence intervals and guard latency metrics.

---

## Milestone 3: Next.js Control Plane + React Flow Taint Graph
**Goal:** Build the split-screen control-plane UI (Unprotected vs. TaintGuard Protected) and verify every interaction in the browser with zero console errors.

### Deliverables
1. **Backend Trace API & WebSocket (`backend/src/taintguard/server/`)**
   - FastAPI server exposing `/healthz`, trace replay (`REPLAY` mode with no API key required), live run endpoints, and WebSocket event streaming.
   - Canonical recorded traces in `traces/recorded/`.
2. **Next.js + React Flow Frontend (`frontend/` / `web/`)**
   - Next.js (App Router, TypeScript, Tailwind CSS) + React Flow (`@xyflow/react` + `dagre`) + Recharts.
   - Split-screen execution view: **Unprotected** vs. **TaintGuard Protected** panes with synchronized timeline.
   - Interactive Taint Provenance Graph (trusted green nodes, untrusted red nodes, tool calls, blocked red+lock node with labeled taint edge), node inspector with highlighted injection spans, policy rule inspector, and ASR vs. Utility chart.
   - Full browser verification via Antigravity's built-in browser to test every click/control and eliminate all console/runtime errors.

---

## Milestone 4: Dockerize + Push to GitHub + Deployxa
**Goal:** Package the full stack into production containers and deploy live to Deployxa.

### Deliverables
1. **Containerization**
   - Production `Dockerfile` and `docker-compose.yml` running backend API + Next.js UI as non-root with `/healthz` checks, `.env.example`, and zero-secret `REPLAY` mode.
2. **CI/CD, Docs & Submission**
   - GitHub Actions workflow (`ruff`, `mypy --strict`, `pytest --cov`, frontend build, Docker build).
   - `docs/` (`architecture.md`, `threat-model.md`, `limitations.md`, `related-work.md`, `decisions.md`) and `README.md`.
   - Deploy to Deployxa and verify live public URL & health endpoint.
