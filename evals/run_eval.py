import argparse
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient
import psycopg
from psycopg.rows import dict_row

from app.llm_analyzer import DEFAULT_ANALYZER_MODE, DEFAULT_GEMINI_MODEL, get_setting
from app.main import app, load_database_url
from app.telemetry import list_scenarios
from app.worker import process_job

FIXTURE_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "sample_alert.json"
SNAPSHOT_SCHEMA_VERSION = 1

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


def _truncate(value: Any, width: int) -> str:
    text = "-" if value is None or value == "" else str(value)
    if len(text) <= width:
        return text
    return text[: max(width - 3, 1)] + "..."


def _short_mode(mode: Any) -> str:
    if mode == "deterministic":
        return "det"
    if mode in (None, ""):
        return "-"
    return str(mode)


def _fmt_check(value: Any) -> str:
    if value is None:
        return "N/A"
    return "PASS" if value else "FAIL"


def _get_git_commit() -> str | None:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=3,
            check=True,
        )
        return proc.stdout.strip() or None
    except Exception:
        return None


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


def _empty_result(
    scenario: str,
    requested_mode: str,
    *,
    assessment: str = "n/a",
    verdict: str = "n/a",
    source_status: str = "n/a",
    reasons: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "scenario": scenario,
        "passed": False,
        "assessment": assessment,
        "source_status": source_status,
        "verdict": verdict,
        "checks_passed": 0,
        "checks_total": len(CRITIC_CHECK_COLUMNS),
        "auto_repaired": None,
        "requested_mode": requested_mode,
        "used_mode": "n/a",
        "model": None,
        "fallback_reason": None,
        "check_results": {},
        "checkpoints_count": 0,
        "reasons": list(reasons) if reasons else [],
    }


def _evaluate_scenario(
    client: TestClient,
    db_url: str,
    base_payload: dict[str, Any],
    scenario: str,
    attempted_fingerprints: list[str],
    requested_mode: str,
) -> tuple[dict[str, Any], bool]:
    result = _empty_result(scenario, requested_mode)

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
        result["reasons"].append(
            f"GET /v1/incidents/{incident_id} returned HTTP {get_res.status_code}"
        )
        return result, True

    report = get_res.json().get("report")
    if not isinstance(report, dict):
        result["reasons"].append("Incident report is missing or null after worker execution")
        return result, True

    critic = report.get("critic") or {}
    checks = critic.get("checks") or []
    check_map = {c["name"]: bool(c.get("passed")) for c in checks if "name" in c}
    analysis_meta = (
        report.get("analysis_meta")
        if isinstance(report.get("analysis_meta"), dict)
        else {}
    )

    result["assessment"] = str(report.get("assessment") or "n/a")
    result["source_status"] = str(report.get("source_status") or "n/a")
    result["verdict"] = str(critic.get("verdict") or "n/a")
    result["checks_passed"] = int(critic.get("checks_passed") or 0)
    result["checks_total"] = int(critic.get("checks_total") or len(CRITIC_CHECK_COLUMNS))
    result["auto_repaired"] = critic.get("auto_repaired")
    result["requested_mode"] = str(analysis_meta.get("requested_mode") or requested_mode)
    result["used_mode"] = str(analysis_meta.get("used_mode") or "n/a")
    result["model"] = analysis_meta.get("model")
    result["fallback_reason"] = analysis_meta.get("fallback_reason")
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
    if (
        result["checks_passed"] != len(CRITIC_CHECK_COLUMNS)
        or result["checks_total"] != len(CRITIC_CHECK_COLUMNS)
    ):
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


def _build_snapshot(
    results: list[dict[str, Any]],
    requested_mode: str,
    configured_model: str | None,
) -> dict[str, Any]:
    used_modes: dict[str, int] = {}
    for r in results:
        mode = str(r.get("used_mode") or "n/a")
        used_modes[mode] = used_modes.get(mode, 0) + 1

    passed_count = sum(1 for r in results if r.get("passed"))
    fallback_count = sum(1 for r in results if r.get("fallback_reason"))
    auto_repaired_always_false = bool(results) and all(
        r.get("auto_repaired") is False for r in results
    )

    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "git_commit": _get_git_commit(),
        "requested_mode": requested_mode,
        "configured_model": configured_model,
        "summary": {
            "total": len(results),
            "passed": passed_count,
            "failed": len(results) - passed_count,
            "auto_repaired_always_false": auto_repaired_always_false,
            "used_modes": used_modes,
            "fallback_count": fallback_count,
        },
        "results": results,
    }


def _save_snapshot(path: Path, snapshot: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")


def _load_snapshot(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"Baseline snapshot not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in baseline snapshot {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError(
            f"Invalid snapshot format in {path}: expected object with 'results' list"
        )
    return data


def _print_report(results: list[dict[str, Any]], removed: int, created: int) -> None:
    print("\n=== AI-SRE Pipeline Evaluation ===\n")

    header_1 = (
        f"{'Scenario':<24} | {'Result':<6} | {'Assessment':<28} | "
        f"{'Critic':<8} | {'Repaired':<8}"
    )
    print(header_1)
    print("-" * len(header_1))
    for r in results:
        status = "PASS" if r["passed"] else "FAIL"
        critic_col = f"{r['verdict']} {r['checks_passed']}/{r['checks_total']}"
        repaired_col = str(r["auto_repaired"])
        print(
            f"{r['scenario']:<24} | {status:<6} | {_truncate(r['assessment'], 28):<28} | "
            f"{critic_col:<8} | {repaired_col:<8}"
        )

    print("\nAnalyzer Execution:\n")
    header_mode = (
        f"{'Scenario':<24} | {'Used Mode':<13} | {'Model':<22} | {'Fallback Reason':<28}"
    )
    print(header_mode)
    print("-" * len(header_mode))
    for r in results:
        print(
            f"{r['scenario']:<24} | {_truncate(r.get('used_mode'), 13):<13} | "
            f"{_truncate(r.get('model'), 22):<22} | "
            f"{_truncate(r.get('fallback_reason'), 28):<28}"
        )

    print("\nPer-Check Critic Breakdown:\n")
    header_2 = (
        f"{'Scenario':<24} | {'Fields':<6} | {'Source':<6} | "
        f"{'Timeline':<8} | {'Grounding':<9} | {'Chkpts':<6}"
    )
    print(header_2)
    print("-" * len(header_2))
    for r in results:
        cols = [
            _fmt_check(r["check_results"].get(check_key))
            for check_key, _ in CRITIC_CHECK_COLUMNS
        ]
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

    full_fallbacks = [r for r in results if r.get("fallback_reason")]
    if full_fallbacks:
        print("\nFallback Details:")
        for r in full_fallbacks:
            print(f"  - {r['scenario']}: {r['fallback_reason']}")

    passed_count = sum(1 for r in results if r["passed"])
    no_auto_repair = bool(results) and all(r["auto_repaired"] is False for r in results)
    fallback_count = len(full_fallbacks)
    print(
        f"\nSummary: {passed_count}/{len(results)} scenarios passed | "
        f"auto_repaired always False: {no_auto_repair} | "
        f"fallbacks: {fallback_count}"
    )
    print(
        f"Cleanup: removed {removed}/{created} eval incident(s) "
        "(real database rows untouched)."
    )


def _print_comparison(
    baseline: dict[str, Any],
    current: dict[str, Any],
    baseline_path: Path,
) -> None:
    base_by_name = {
        r["scenario"]: r for r in baseline["results"] if isinstance(r, dict) and "scenario" in r
    }
    curr_by_name = {
        r["scenario"]: r for r in current["results"] if isinstance(r, dict) and "scenario" in r
    }

    ordered_names = list(curr_by_name.keys()) + [
        name for name in base_by_name.keys() if name not in curr_by_name
    ]

    print(f"\n=== Baseline Comparison ({baseline_path}) ===\n")
    print(
        f"Baseline: mode={baseline.get('requested_mode', 'n/a')}, "
        f"model={baseline.get('configured_model') or '-'}, "
        f"commit={baseline.get('git_commit') or '-'}, "
        f"at={baseline.get('generated_at') or '-'}"
    )
    print(
        f"Current:  mode={current.get('requested_mode', 'n/a')}, "
        f"model={current.get('configured_model') or '-'}, "
        f"commit={current.get('git_commit') or '-'}, "
        f"at={current.get('generated_at') or '-'}\n"
    )

    header = (
        f"{'Scenario':<24} | {'Result':<10} | {'Critic':<7} | "
        f"{'Used Mode':<9} | {'Assess':<6} | {'Delta':<10}"
    )
    print(header)
    print("-" * len(header))

    counts = {
        "REGRESSION": 0,
        "IMPROVED": 0,
        "DIFF": 0,
        "MATCH": 0,
        "NEW": 0,
        "REMOVED": 0,
    }
    details: list[tuple[str, list[str]]] = []

    for name in ordered_names:
        b = base_by_name.get(name)
        c = curr_by_name.get(name)

        if b is None and c is not None:
            curr_status = "PASS" if c.get("passed") else "FAIL"
            curr_score = f"{c.get('checks_passed', 0)}/{c.get('checks_total', 0)}"
            counts["NEW"] += 1
            print(
                f"{name:<24} | {'-':>4}->{curr_status:<4} | {curr_score:<7} | "
                f"{_short_mode(c.get('used_mode')):<9} | {'NEW':<6} | {'NEW':<10}"
            )
            continue

        if c is None and b is not None:
            base_status = "PASS" if b.get("passed") else "FAIL"
            base_score = f"{b.get('checks_passed', 0)}/{b.get('checks_total', 0)}"
            counts["REMOVED"] += 1
            print(
                f"{name:<24} | {base_status:>4}->{'-':<4} | {base_score:<7} | "
                f"{_short_mode(b.get('used_mode')):<9} | {'GONE':<6} | {'REMOVED':<10}"
            )
            continue

        assert b is not None and c is not None
        b_passed = bool(b.get("passed"))
        c_passed = bool(c.get("passed"))
        b_status = "PASS" if b_passed else "FAIL"
        c_status = "PASS" if c_passed else "FAIL"

        b_score = f"{b.get('checks_passed', 0)}/{b.get('checks_total', 0)}"
        c_score = f"{c.get('checks_passed', 0)}/{c.get('checks_total', 0)}"
        score_col = c_score if b_score == c_score else f"{b_score}->{c_score}"

        b_mode = _short_mode(b.get("used_mode", "n/a"))
        c_mode = _short_mode(c.get("used_mode", "n/a"))
        mode_col = f"{b_mode}->{c_mode}"

        same_assessment = b.get("assessment") == c.get("assessment")
        assess_col = "SAME" if same_assessment else "DIFF"

        notes: list[str] = []
        if not same_assessment:
            notes.append(f"assessment: {b.get('assessment')} -> {c.get('assessment')}")
        if b.get("verdict") != c.get("verdict"):
            notes.append(f"verdict: {b.get('verdict')} -> {c.get('verdict')}")
        if b.get("auto_repaired") != c.get("auto_repaired"):
            notes.append(f"auto_repaired: {b.get('auto_repaired')} -> {c.get('auto_repaired')}")

        b_checks = b.get("check_results") or {}
        c_checks = c.get("check_results") or {}
        for check_key in sorted(set(b_checks) | set(c_checks)):
            if b_checks.get(check_key) != c_checks.get(check_key):
                notes.append(
                    f"check {check_key}: {_fmt_check(b_checks.get(check_key))} "
                    f"-> {_fmt_check(c_checks.get(check_key))}"
                )

        if b.get("used_mode") != c.get("used_mode"):
            notes.append(f"used_mode: {b.get('used_mode', 'n/a')} -> {c.get('used_mode', 'n/a')}")
        if b.get("model") != c.get("model"):
            notes.append(f"model: {b.get('model') or '-'} -> {c.get('model') or '-'}")
        if b.get("fallback_reason") != c.get("fallback_reason"):
            notes.append(
                f"fallback_reason: {b.get('fallback_reason') or '-'} "
                f"-> {c.get('fallback_reason') or '-'}"
            )

        has_outcome_diff = (
            not same_assessment
            or b_score != c_score
            or b.get("verdict") != c.get("verdict")
            or b.get("auto_repaired") != c.get("auto_repaired")
            or any(b_checks.get(k) != c_checks.get(k) for k in set(b_checks) | set(c_checks))
        )

        if b_passed and not c_passed:
            delta = "REGRESSION"
        elif not b_passed and c_passed:
            delta = "IMPROVED"
        elif has_outcome_diff:
            delta = "DIFF"
        else:
            delta = "MATCH"

        counts[delta] += 1
        print(
            f"{name:<24} | {b_status:>4}->{c_status:<4} | {score_col:<7} | "
            f"{mode_col:<9} | {assess_col:<6} | {delta:<10}"
        )
        if notes:
            details.append((name, notes))

    if details:
        print("\nComparison Details:")
        for name, notes in details:
            print(f"  - {name}:")
            for note in notes:
                print(f"      * {note}")

    print(
        f"\nDiff Summary: {counts['REGRESSION']} regression(s), "
        f"{counts['IMPROVED']} improvement(s), {counts['DIFF']} outcome diff(s), "
        f"{counts['MATCH']} match(es) | {counts['NEW']} new, {counts['REMOVED']} removed"
    )


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run AI-SRE mock scenarios and optionally save or compare JSON snapshots."
    )
    parser.add_argument(
        "--save",
        type=Path,
        default=None,
        help="Write evaluation results to a JSON snapshot file (e.g., evals/snapshots/baseline.json).",
    )
    parser.add_argument(
        "--compare",
        type=Path,
        default=None,
        help="Compare current run against a previously saved JSON snapshot file.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    baseline: dict[str, Any] | None = None
    if args.compare is not None:
        try:
            baseline = _load_snapshot(args.compare)
        except ValueError as exc:
            print(f"Error: {exc}")
            return 1

    requested_mode = (
        get_setting("ANALYZER_MODE", DEFAULT_ANALYZER_MODE).lower()
        or DEFAULT_ANALYZER_MODE
    )
    configured_model = (
        get_setting("GEMINI_MODEL", DEFAULT_GEMINI_MODEL) or DEFAULT_GEMINI_MODEL
        if requested_mode == "llm"
        else None
    )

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
                    requested_mode,
                )
                if was_created:
                    created_count += 1
            except Exception as exc:
                res = _empty_result(
                    scenario,
                    requested_mode,
                    assessment="error",
                    verdict="err",
                    source_status="error",
                    reasons=[f"Unhandled exception: {exc}"],
                )
            results.append(res)
    finally:
        removed_count = _cleanup_eval_incidents(db_url, attempted_fingerprints)

    snapshot = _build_snapshot(results, requested_mode, configured_model)
    _print_report(results, removed_count, created_count)

    if baseline is not None and args.compare is not None:
        _print_comparison(baseline, snapshot, args.compare)

    if args.save is not None:
        _save_snapshot(args.save, snapshot)
        print(f"\nSaved snapshot: {args.save}")

    return 0 if all(r["passed"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())