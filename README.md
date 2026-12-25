# AI-SRE Incident Investigator

An automated, fault-tolerant on-call incident investigation backend built with **FastAPI**, **PostgreSQL**, a **checkpointed background worker**, a **deterministic rule-based critic**, and an optional **Gemini (`gemini-3.5-flash-lite`)** analyzer with automatic fallback.

It accepts Alertmanager-style webhooks, deduplicates repeated alerts, investigates mock telemetry without leaking expected labels, validates every report with strict guardrails (no silent auto-repairs), and tracks baseline vs. LLM evaluation diffs via JSON snapshots.

---

## Architecture

**Pipeline flow:**

1. **Webhook Intake (`app/main.py`)** — Receives Alertmanager JSON payloads at `POST /v1/incidents`, deduplicates repeats via `fingerprint`, persists the incident, and queues a pending job in PostgreSQL.
2. **Durable Queue & State (`db/schema.sql`)** — Stores all state across three tables:
   - `incidents` — raw alert payload, metadata, and final JSON report
   - `jobs` — work queue (`pending`, `running`, `completed`, `failed`) with attempt counts and `last_error`
   - `checkpoints` — step-by-step audit trail (`UNIQUE (incident_id, step_name)`) so crashes or failures remain inspectable
3. **Background Worker (`app/worker.py`)** — Claims jobs safely with `SELECT ... FOR UPDATE SKIP LOCKED` and records 5 checkpoints in order:
   1. `triage`
   2. `telemetry_fetched`
   3. `analysis_completed` *(includes `requested_mode`, `used_mode`, `model`, `fallback_reason`)*
   4. `critic_reviewed` *(includes `verdict`, `checks_passed`, `checks_total`, `auto_repaired`)*
   5. `report_generated`
4. **Mock Telemetry (`app/telemetry.py`)** — Simulates 4 investigation scenarios with deployments, error-rate metrics, and logs:
   - `failures_after_rollout` (`source_status="ok"`)
   - `failures_before_rollout` (`source_status="ok"`)
   - `missing_telemetry` (`source_status="empty"`)
   - `access_denied` (`source_status="access_denied"`, HTTP `403`)
5. **Analyzer (`app/llm_analyzer.py` + `app/critic.py`)** — Controlled by `ANALYZER_MODE`:
   - `deterministic` *(default)*: runs pure Python timestamp and status-code analysis (`analyze_incident`)
   - `llm`: sends sanitized context to Gemini via the `google-genai` Interactions API (`client.interactions.create()`), validates strict JSON with Pydantic (`IncidentAnalysisPayload`), and falls back automatically to deterministic mode on missing keys, missing SDK, or API errors
6. **Critic Guardrail (`app/critic.py`)** — Audits every generated report (deterministic or LLM) before saving `status="reviewed"` or `status="needs_review"`.

### Repository Layout

```text
ai-sre/
├── app/
│   ├── main.py             # FastAPI API (health, webhook ingest, incident fetch)
│   ├── worker.py           # SKIP LOCKED background worker + 5 checkpoints
│   ├── telemetry.py        # 4 mock telemetry scenarios (no expected labels)
│   ├── critic.py           # Deterministic analyzer + rule-based critic (4 checks)
│   └── llm_analyzer.py     # Optional Gemini analyzer, allowlist sanitizer, fallback
├── db/
│   ├── schema.sql          # PostgreSQL tables: incidents, jobs, checkpoints
│   └── init_db.py          # Schema initializer
├── evals/
│   ├── run_eval.py         # End-to-end eval runner with --save / --compare snapshots
│   └── snapshots/
│       ├── baseline.json   # Deterministic 4/4 baseline (commit 44ef583)
│       └── gemini.json     # Live gemini-3.5-flash-lite 4/4 run (commit 44ef583)
├── fixtures/
│   └── sample_alert.json   # Sample Alertmanager webhook payload
├── tests/
│   ├── test_api.py         # 3 API tests
│   ├── test_pipeline.py    # 4 E2E Postgres scenario tests + 4 negative critic tests
│   └── test_llm_analyzer.py# 6 offline sanitizer, fallback, and LLM-guardrail tests
├── .gitignore
├── requirements.txt
└── SPEC.md
```

### Current API Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Service health check |
| `POST` | `/v1/incidents` | Ingest Alertmanager payload (idempotent by `fingerprint`), enqueue job |
| `GET` | `/v1/incidents/{incident_id}` | Fetch incident record and generated `report` (returns `404` if missing) |

---

## Guardrails & Label Hygiene

The system separates **generating** an investigation from **verifying** it:

- **Zero label leakage:** `app/telemetry.py` and `app/critic.py` never expose or read scenario names or expected verdicts. In LLM mode, `build_sanitized_context()` copies only an explicit allowlist of alert fields (`service`, `alertname`, `severity`, `status`, `summary`, optional `startsAt`, optional `env`) plus telemetry payloads—stripping arbitrary labels like `scenario` or test metadata. Expected outcomes live exclusively inside `evals/run_eval.py`.
- **Strict JSON output:** LLM responses are constrained via `response_format` (`mime_type: "application/json"` with `IncidentAnalysisPayload.model_json_schema()`) and validated for non-empty `root_cause`, `evidence`, and `next_steps` before use. Backend-owned metadata (`incident_id`, `service`, `source_status`, `generated_at`) is never generated by the model.
- **No silent auto-repairs:** `run_critic()` returns `auto_repaired: False` on every run. Failed reports are never silently patched—they are marked `verdict: "fail"` and `status: "needs_review"` while preserving the original flawed fields for audit.
- **Transparent fallback:** If `ANALYZER_MODE=llm` encounters `missing_api_key`, `missing_dependency`, or an `llm_error`, `analyze_with_fallback()` falls back to deterministic mode and records the exact `fallback_reason` inside `report["analysis_meta"]` and the `analysis_completed` checkpoint.

### The 4 Rule-Based Critic Checks

| Check Key | What It Enforces |
|---|---|
| `required_fields_present` | All 12 required report fields are present, plus non-empty `evidence` and `next_steps` lists |
| `source_status_handling` | `access_denied` / HTTP `403` yields `blocked_access_denied` + `undetermined` + `403`; `empty` yields `insufficient_telemetry` + `undetermined`; healthy telemetry does not falsely trigger either |
| `timeline_consistency` | Compares earliest error spike (`>= 5.0%`) against latest `deployed_at`: spike at/after deploy requires `likely_rollout_regression`; spike before deploy requires `pre_existing_before_rollout`; non-`ok` telemetry forbids rollout claims |
| `evidence_grounding` | Healthy runs cite observed deploy version, timestamps, and log message; `access_denied` cites `403` and `access_denied` with no fabricated versions or logs; `empty` cites `empty` with no fabricated versions or logs |

---

## Local Setup (Windows PowerShell)

### Prerequisites
- Python **3.13+** *(verified on Python `3.13.7