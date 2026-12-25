import sys
import time

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app.critic import run_critic
from app.llm_analyzer import analyze_with_fallback
from app.main import load_database_url
from app.telemetry import fetch_telemetry

POLL_INTERVAL_SECONDS = 2


def claim_next_job(db_url: str) -> dict | None:
    with psycopg.connect(db_url, row_factory=dict_row) as conn:
        return conn.execute(
            """
            UPDATE jobs
            SET status = 'running',
                attempts = attempts + 1,
                updated_at = now()
            WHERE id = (
                SELECT id
                FROM jobs
                WHERE status = 'pending'
                ORDER BY created_at ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            RETURNING id, incident_id, attempts
            """
        ).fetchone()


def save_checkpoint(
    conn: psycopg.Connection,
    incident_id,
    step_name: str,
    state: dict,
) -> None:
    conn.execute(
        """
        INSERT INTO checkpoints (incident_id, step_name, state)
        VALUES (%s, %s, %s)
        ON CONFLICT (incident_id, step_name)
        DO UPDATE SET state = EXCLUDED.state
        """,
        (incident_id, step_name, Jsonb(state)),
    )


def mark_job_failed(db_url: str, job_id, error_message: str) -> None:
    with psycopg.connect(db_url) as conn:
        conn.execute(
            """
            UPDATE jobs
            SET status = 'failed',
                last_error = %s,
                updated_at = now()
            WHERE id = %s
            """,
            (error_message[:1000], job_id),
        )


def process_job(db_url: str, job: dict) -> None:
    job_id = job["id"]
    incident_id = job["incident_id"]

    with psycopg.connect(db_url, row_factory=dict_row) as conn:
        incident = conn.execute(
            """
            SELECT id, fingerprint, service, alertname,
                   severity, status, summary, raw_payload
            FROM incidents
            WHERE id = %s
            """,
            (incident_id,),
        ).fetchone()

        if incident is None:
            raise RuntimeError(f"Incident {incident_id} not found")

        save_checkpoint(
            conn,
            incident_id,
            "triage",
            {
                "service": incident["service"],
                "alertname": incident["alertname"],
                "severity": incident["severity"],
                "summary": incident["summary"],
            },
        )

        telemetry = fetch_telemetry(incident)
        save_checkpoint(
            conn,
            incident_id,
            "telemetry_fetched",
            {
                "source_status": telemetry["source_status"],
                "http_status": telemetry["http_status"],
                "deployments": len(telemetry["deployments"]),
                "logs": len(telemetry["logs"]),
            },
        )

        report, analysis_meta = analyze_with_fallback(incident, telemetry)
        save_checkpoint(
            conn,
            incident_id,
            "analysis_completed",
            {
                "assessment": report["assessment"],
                "confidence": report["confidence"],
                "requested_mode": analysis_meta["requested_mode"],
                "used_mode": analysis_meta["used_mode"],
                "model": analysis_meta["model"],
                "fallback_reason": analysis_meta["fallback_reason"],
            },
        )

        critic = run_critic(report, telemetry)
        report["critic"] = critic
        report["status"] = (
            "reviewed" if critic["verdict"] == "pass" else "needs_review"
        )
        save_checkpoint(
            conn,
            incident_id,
            "critic_reviewed",
            {
                "verdict": critic["verdict"],
                "checks_passed": critic["checks_passed"],
                "checks_total": critic["checks_total"],
                "auto_repaired": critic["auto_repaired"],
            },
        )

        save_checkpoint(
            conn,
            incident_id,
            "report_generated",
            {
                "status": report["status"],
                "assessment": report["assessment"],
                "used_mode": analysis_meta["used_mode"],
                "generated_at": report["generated_at"],
            },
        )

        conn.execute(
            """
            UPDATE incidents
            SET report = %s,
                updated_at = now()
            WHERE id = %s
            """,
            (Jsonb(report), incident_id),
        )
        conn.execute(
            """
            UPDATE jobs
            SET status = 'completed',
                last_error = NULL,
                updated_at = now()
            WHERE id = %s
            """,
            (job_id,),
        )


def run_once() -> bool:
    db_url = load_database_url()
    job = claim_next_job(db_url)
    if job is None:
        print("No pending jobs.")
        return False

    try:
        process_job(db_url, job)
    except Exception as exc:
        mark_job_failed(db_url, job["id"], str(exc))
        print(f"Job {job['id']} failed: {exc}")
        raise

    print(f"Completed job {job['id']} for incident {job['incident_id']}")
    return True


def main() -> None:
    if "--once" in sys.argv:
        run_once()
        return

    print("Worker started. Polling for pending jobs (Ctrl+C to stop)...")
    while True:
        did_work = run_once()
        if not did_work:
            time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    main()