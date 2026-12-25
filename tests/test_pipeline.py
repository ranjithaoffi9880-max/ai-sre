from copy import deepcopy
import json
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
import psycopg
from psycopg.rows import dict_row
import pytest

from app.critic import analyze_incident, run_critic
from app.main import app, load_database_url
from app.telemetry import fetch_telemetry
from app.worker import process_job

client = TestClient(app)
FIXTURE_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "sample_alert.json"

EXPECTED_CHECKPOINTS = [
    "analysis_completed",
    "critic_reviewed",
    "report_generated",
    "telemetry_fetched",
    "triage",
]


def _make_incident_dict(scenario: str) -> dict:
    return {
        "id": f"critic-test-{scenario}",
        "service": "payments",
        "alertname": "HighPaymentFailureRate",
        "severity": "critical",
        "summary": "Payment failure rate exceeded 5% for 5m",
        "raw_payload": {"alerts": [{"labels": {"scenario": scenario}}]},
    }


def _check_map(critic_result: dict) -> dict[str, bool]:
    return {check["name"]: check["passed"] for check in critic_result["checks"]}


@pytest.mark.parametrize(
    ("scenario", "expected_source_status", "expected_assessment"),
    [
        ("failures_after_rollout", "ok", "likely_rollout_regression"),
        ("failures_before_rollout", "ok", "pre_existing_before_rollout"),
        ("missing_telemetry", "empty", "insufficient_telemetry"),
        ("access_denied", "access_denied", "blocked_access_denied"),
    ],
)
def test_pipeline_end_to_end_all_scenarios(
    scenario: str,
    expected_source_status: str,
    expected_assessment: str,
) -> None:
    payload = deepcopy(json.loads(FIXTURE_PATH.read_text(encoding="utf-8")))
    fingerprint = f"pytest-pipe-{uuid4().hex[:12]}"
    payload["alerts"][0]["fingerprint"] = fingerprint
    payload["alerts"][0]["labels"]["scenario"] = scenario
    db_url = load_database_url()

    try:
        res = client.post("/v1/incidents", json=payload)
        assert res.status_code == 201
        body = res.json()
        incident_id = body["incident"]["id"]
        job_id = body["job_id"]

        with psycopg.connect(db_url, row_factory=dict_row) as conn:
            job = conn.execute(
                """
                UPDATE jobs
                SET status = 'running',
                    attempts = attempts + 1,
                    updated_at = now()
                WHERE id = %s AND status = 'pending'
                RETURNING id, incident_id, attempts
                """,
                (job_id,),
            ).fetchone()
        assert job is not None

        process_job(db_url, job)

        fetched = client.get(f"/v1/incidents/{incident_id}")
        assert fetched.status_code == 200
        report = fetched.json()["report"]
        assert report is not None
        assert report["status"] == "reviewed"
        assert report["source_status"] == expected_source_status
        assert report["assessment"] == expected_assessment

        critic = report["critic"]
        assert critic["verdict"] == "pass"
        assert critic["checks_passed"] == 4
        assert critic["checks_total"] == 4
        assert critic["auto_repaired"] is False

        with psycopg.connect(db_url) as conn:
            job_row = conn.execute(
                "SELECT status, attempts, last_error FROM jobs WHERE id = %s",
                (job_id,),
            ).fetchone()
            checkpoint_rows = conn.execute(
                """
                SELECT step_name
                FROM checkpoints
                WHERE incident_id = %s
                ORDER BY step_name
                """,
                (incident_id,),
            ).fetchall()

        assert job_row == ("completed", 1, None)
        assert [row[0] for row in checkpoint_rows] == EXPECTED_CHECKPOINTS
    finally:
        with psycopg.connect(db_url) as conn:
            conn.execute("DELETE FROM incidents WHERE fingerprint = %s", (fingerprint,))


def test_critic_rejects_wrong_rollout_blame() -> None:
    incident = _make_incident_dict("failures_before_rollout")
    telemetry = fetch_telemetry(incident)
    report = analyze_incident(incident, telemetry)

    # Deliberately blame the rollout even though errors started 10m earlier
    report["assessment"] = "likely_rollout_regression"
    critic = run_critic(report, telemetry)
    checks = _check_map(critic)

    assert critic["verdict"] == "fail"
    assert critic["auto_repaired"] is False
    assert checks["timeline_consistency"] is False
    # Report must remain untouched (no silent repair)
    assert report["assessment"] == "likely_rollout_regression"


def test_critic_rejects_fabricated_evidence_on_empty_telemetry() -> None:
    incident = _make_incident_dict("missing_telemetry")
    telemetry = fetch_telemetry(incident)
    report = analyze_incident(incident, telemetry)

    report["evidence"] = [
        "Deployment v2.14.3 caused the outage",
        "Error log (2026-12-25T06:15:00Z): HTTP 500",
    ]
    critic = run_critic(report, telemetry)
    checks = _check_map(critic)

    assert critic["verdict"] == "fail"
    assert critic["auto_repaired"] is False
    assert checks["evidence_grounding"] is False


def test_critic_rejects_ignored_access_denied() -> None:
    incident = _make_incident_dict("access_denied")
    telemetry = fetch_telemetry(incident)
    report = analyze_incident(incident, telemetry)

    report["assessment"] = "likely_rollout_regression"
    report["root_cause"] = "Bad deployment v2.14.3"
    critic = run_critic(report, telemetry)
    checks = _check_map(critic)

    assert critic["verdict"] == "fail"
    assert critic["auto_repaired"] is False
    assert checks["source_status_handling"] is False
    assert checks["timeline_consistency"] is False


def test_critic_rejects_missing_required_field() -> None:
    incident = _make_incident_dict("failures_after_rollout")
    telemetry = fetch_telemetry(incident)
    report = analyze_incident(incident, telemetry)

    report.pop("next_steps")
    critic = run_critic(report, telemetry)
    checks = _check_map(critic)

    assert critic["verdict"] == "fail"
    assert critic["auto_repaired"] is False
    assert checks["required_fields_present"] is False