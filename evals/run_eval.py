from copy import deepcopy
import json
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient
import psycopg
from psycopg.rows import dict_row

from app.main import app, load_database_url
from app.telemetry import list_scenarios
from app.worker import process_job

FIXTURE_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "sample_alert.json"

# Expected outcomes live ONLY here in the evaluator (never in app/telemetry.py or app/critic.py)
EXPECTED_BY_SCENARIO: dict[str, dict[str, str]] = {
    "failures_after_rollout": {
        "source_status": "ok",
        "assessment": "likely_rollout_regression",
    },
    "failures_before_rollout": {
        "source_status": "ok",
        "assessment": "pre_existing_before_rollout",
    },
    "missing_telemetry": {
        "source_status": "empty",
        "assessment": "insufficient_telemetry",
    },
    "access_denied": {
        "source_status": "access_denied",
        "assessment": "blocked_access_denied",
    },
}

EXPECTED_CHECKPOINTS = [
    "analysis_completed",
    "critic_reviewed",
    "report_generated",
    "telemetry_fetched",
    "triage",
]

CRITIC_CHECK_COLUMNS = [
    ("required_fields_present", "Fields"),
    ("source_status_handling", "Source"),
    ("timeline_consistency", "Timeline"),
    ("evidence_grounding", "Grounding"),
]


def _cleanup_eval_incidents(db_url: str, fingerprints: list[str]) -> int:
    deleted = 0
    with psycopg.connect(db_url) as conn:
        for fingerprint in fingerprints:
            cur = conn.execute(
                "DELETE FROM incidents WHERE fingerprint = %s",
                (fingerprint,),
            )
            deleted += cur.rowcount
    return deleted


def _evaluate_scenario(
    client: TestClient,
    db_url: str,
    base_payload: dict[str, Any],
    scenario: str,
    attempted_fingerprints: list[str],
) -> tuple[dict[str, Any], bool]:
    result: dict[str, Any] = {
        "scenario": scenario,
        "passed": False,
        "assessment": "n/a",
        "verdict": "n/a",
        "checks_passed": 0,
        "checks_total": len(CRITIC_CHECK_COLUMNS),
        "auto_repaired": None,
        "check_results": {},
        "checkpoints_count": 0,
        "reasons": [],
    }

    expected = EXPECTED_BY_SCENARIO.get(scenario)
    if expected is None:
        result["reasons"].append("Missing expected outcome entry in EXPECTED_BY_SCENARIO")
        return result, False

    payload = deepcopy(base_payload)
    fingerprint = f"eval-{uuid4().hex[:12]}"
    payload["alerts"][0]["fingerprint"] = fingerprint
    payload["alerts"][0]["labels"]["scenario"] = scenario
    attempted_fingerprints.append(fingerprint)

    post_res = client.post("/v1/incidents", json=payload)
    if post_res.status_code != 201:
        result["reasons"].append(f"POST /v1/incidents returned HTTP {post_res.status_code}")
        return result, False

    body = post_res.json()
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

    if job is None:
        result["reasons"].append(f"Job {job_id} was not found in pending state")
        return result, True

    process_job(db_url, job)

    get_res = client.get(f"/v1/incidents/{incident_id}")
    if get_res.status_code != 200:
        result["reasons"].append(f"GET /v1/incidents/{incident_id} returned HTTP {get_res.status_code}")
        return result, True

    report = get_res.json().get("report")
    if not isinstance(report, dict):
        result["reasons"].append("Incident report is missing or null after worker execution")
        return result, True

    critic = report.get("critic") or {}
    checks = critic.get("checks") or []
    check_map = {c["name"]: bool(c.get("passed")) for c in checks if "name" in c}

    result["assessment"] = str(report.get("assessment") or "n/a")
    result["verdict"] = str(critic.get("verdict") or "n/a")
    result["checks_passed"] = int(critic.get("checks_passed") or 0)
    result["checks_total"] = int(critic.get("checks_total") or len(CRITIC_CHECK_COLUMNS))
    result["auto_repaired"] = critic.get("auto_repaired")
    result["check_results"] = check_map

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

    checkpoint_names = [row[0] for row in checkpoint_rows]
    result["checkpoints_count"] = len(checkpoint_names)

    reasons: list[str] = []
    if job_row != ("completed", 1, None):
        reasons.append(f"Unexpected job state: {job_row}")
    if checkpoint_names != EXPECTED_CHECKPOINTS:
        reasons.append(f"Checkpoints mismatch: got {checkpoint_names}")
    if report.get("status") != "reviewed":
        reasons.append(f"Report status={report.get('status')!r}, expected 'reviewed'")
    if report.get("source_status") != expected["source_status"]:
        reasons.append(
            f"source_status={report.get('source_status')!r}, "
            f"expected {expected['source_status']!r}"
        )
    if report.get("assessment") != expected["assessment"]:
        reasons.append(
            f"assessment={report.get('assessment')!r}, "
            f"expected {expected['assessment']!r}"
        )
    if critic.get("verdict") != "pass":
        reasons.append(f"Critic verdict={critic.get('verdict')!r}, expected 'pass'")
    if result["checks_passed"] != len(CRITIC_CHECK_COLUMNS) or result["checks_total"] != len(CRITIC_CHECK_COLUMNS):
        reasons.append(
            f"Critic score={result['checks_passed']}/{result['checks_total']}, expected 4/4"
        )
    if critic.get("auto_repaired") is not False:
        reasons.append(f"auto_repaired={critic.get('auto_repaired')!r}, expected False")

    for check in checks:
        if not check.get("passed"):
            reasons.append(f"Check '{check.get('name')}' failed: {check.get('detail')}")

    result["reasons"] = reasons
    result["passed"] = len(reasons) == 0
    return result, True


def _print_report(results: list[dict[str, Any]], removed: int, created: int) -> None:
    print("\n=== AI-SRE Pipeline Evaluation ===\n")

    header_1 = (
        f"{'Scenario':<24} | {'Result':<6} | {'Assessment':<28} | "
        f"{'Critic':<8} | {'Repaired':<8}"
    )
    divider_1 = "-" * len(header_1)
    print(header_1)
    print(divider_1)
    for r in results:
        status = "PASS" if r["passed"] else "FAIL"
        critic_col = f"{r['verdict']} {r['checks_passed']}/{r['checks_total']}"
        repaired_col = str(r["auto_repaired"])
        print(
            f"{r['scenario']:<24} | {status:<6} | {r['assessment']:<28} | "
            f"{critic_col:<8} | {repaired_col:<8}"
        )

    print("\nPer-Check Critic Breakdown:\n")
    header_2 = (
        f"{'Scenario':<24} | {'Fields':<6} | {'Source':<6} | "
        f"{'Timeline':<8} | {'Grounding':<9} | {'Chkpts':<6}"
    )
    divider_2 = "-" * len(header_2)
    print(header_2)
    print(divider_2)
    for r in results:
        cols = []
        for check_key, _ in CRITIC_CHECK_COLUMNS:
            val = r["check_results"].get(check_key)
            cols.append("N/A" if val is None else ("PASS" if val else "FAIL"))
        chkpts_col = f"{r['checkpoints_count']}/{len(EXPECTED_CHECKPOINTS)}"
        print(
            f"{r['scenario']:<24} | {cols[0]:<6} | {cols[1]:<6} | "
            f"{cols[2]:<8} | {cols[3]:<9} | {chkpts_col:<6}"
        )

    failures = [r for r in results if not r["passed"]]
    if failures:
        print("\nFailure Details:")
        for r in failures:
            print(f"  - {r['scenario']}:")
            for reason in r["reasons"]:
                print(f"      * {reason}")

    passed_count = sum(1 for r in results if r["passed"])
    no_auto_repair = all(r["auto_repaired"] is False for r in results)
    print(
        f"\nSummary: {passed_count}/{len(results)} scenarios passed | "
        f"auto_repaired always False: {no_auto_repair}"
    )
    print(
        f"Cleanup: removed {removed}/{created} eval incident(s) "
        "(real database rows untouched)."
    )


def main() -> int:
    db_url = load_database_url()
    base_payload = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    scenarios = list_scenarios()
    client = TestClient(app)

    attempted_fingerprints: list[str] = []
    created_count = 0
    results: list[dict[str, Any]] = []
    removed_count = 0

    try:
        for scenario in scenarios:
            try:
                res, was_created = _evaluate_scenario(
                    client,
                    db_url,
                    base_payload,
                    scenario,
                    attempted_fingerprints,
                )
                if was_created:
                    created_count += 1
            except Exception as exc:
                res = {
                    "scenario": scenario,
                    "passed": False,
                    "assessment": "error",
                    "verdict": "err",
                    "checks_passed": 0,
                    "checks_total": len(CRITIC_CHECK_COLUMNS),
                    "auto_repaired": None,
                    "check_results": {},
                    "checkpoints_count": 0,
                    "reasons": [f"Unhandled exception: {exc}"],
                }
            results.append(res)
    finally:
        removed_count = _cleanup_eval_incidents(db_url, attempted_fingerprints)

    _print_report(results, removed_count, created_count)
    return 0 if all(r["passed"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())