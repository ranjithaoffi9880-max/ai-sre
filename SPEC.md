# Milestone M0 Spec — Reliable Alert Intake (No AI Yet)

## Goal
Build the backend foundation for `ai-sre` before adding any AI model.
When an e-commerce `payments` alert arrives, the app must save it safely
without duplicates, process it in the background, and return a predictable
JSON report.

## Tech Stack
- **FastAPI** — receives HTTP requests (`POST` and `GET`)
- **PostgreSQL** — stores incidents, jobs, and step checkpoints
- **pytest** — tests that every rule below actually works

## What M0 Builds (In Scope)
1. **Alert Intake (`POST /v1/incidents`)**
   - Accepts an Alertmanager-style JSON alert (example: `payments` service failing).
   - Validates required fields (`service`, `alert_name`, `severity`, `fingerprint`).
   - Saves the incident AND one queued job together in a single database transaction.
   - Replies immediately with `202 Accepted` and the `incident_id` (does not wait for background work).

2. **No Duplicate Incidents (Idempotency)**
   - Uses a unique `fingerprint` (example: `payments:PaymentErrorRateHigh`).
   - If the same alert arrives 4 times while open, PostgreSQL keeps **1** incident row
     and updates `alert_count` and `last_seen`.
   - Uses a unique event ID so an identical network retry is not counted twice.

3. **Background Job Queue + Lease**
   - A separate worker script pulls one `queued` job from PostgreSQL.
   - While working on it, the worker sets a temporary lock (`lease_expires_at`)
     so two workers never process the same incident at the same time.

4. **Checkpoints + Retry Limit**
   - After each step (`parsed_payload`, `deduplicated`, `report_built`), the worker
     saves a checkpoint row in PostgreSQL.
   - If the worker crashes mid-job, another run picks it back up after the lease
     expires and retries up to **3 times** max.

5. **Predictable Report (`GET /v1/incidents/{incident_id}`)**
   - Returns a fixed JSON summary built only from stored database facts.
   - Same input always gives the exact same output (deterministic).

## Sample Input and Output

**Input (`POST /v1/incidents`):**
```json
{
  "event_id": "evt-001",
  "fingerprint": "payments:PaymentErrorRateHigh",
  "service": "payments",
  "alert_name": "PaymentErrorRateHigh",
  "severity": "critical",
  "summary": "Checkout payment error rate spiked above threshold."
}
```

**Output (`GET /v1/incidents/101`):**
```json
{
  "incident_id": 101,
  "service": "payments",
  "severity": "critical",
  "alert_count": 4,
  "status": "completed",
  "checkpoints": ["parsed_payload", "deduplicated", "report_built"],
  "summary": "Checkout payment error rate spiked above threshold. Alert fired 4 times."
}
```

## Out of Scope (Later Milestones)
- AI / LLM root-cause analysis
- Runbook search or RAG
- Live production monitoring connections
- Automatic code fixes or production deployments

## Done When (Acceptance Checks)
- [ ] Sending the same `payments` alert 4 times creates **1** incident row (`alert_count = 4`).
- [ ] Sending the exact same `event_id` twice does not increase `alert_count`.
- [ ] `POST /v1/incidents` replies `202` before the worker runs.
- [ ] Worker claims a job with a lease and writes all 3 checkpoints.
- [ ] A stopped/crashed job is reclaimed after its lease expires and stops after 3 failed tries.
- [ ] `GET /v1/incidents/{id}` returns the exact same JSON format every time.
- [ ] `pytest` passes all checks above.