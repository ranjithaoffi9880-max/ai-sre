from datetime import datetime, timezone
import re
from typing import Any

ERROR_SPIKE_THRESHOLD_PCT = 5.0

REQUIRED_REPORT_FIELDS = (
    "incident_id",
    "service",
    "alertname",
    "severity",
    "status",
    "source_status",
    "assessment",
    "root_cause",
    "evidence",
    "next_steps",
    "confidence",
    "generated_at",
)


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _first_error_spike(error_points: list[dict[str, Any]]) -> dict[str, Any] | None:
    for point in sorted(error_points, key=lambda p: _parse_ts(p["ts"])):
        if point["value"] >= ERROR_SPIKE_THRESHOLD_PCT:
            return point
    return None


def _latest_deployment(deployments: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not deployments:
        return None
    return max(deployments, key=lambda d: _parse_ts(d["deployed_at"]))


def _baseline_error_rate(
    error_points: list[dict[str, Any]],
    spike_ts: str,
) -> float | None:
    spike_dt = _parse_ts(spike_ts)
    earlier = sorted(
        (p for p in error_points if _parse_ts(p["ts"]) < spike_dt),
        key=lambda p: _parse_ts(p["ts"]),
    )
    return earlier[-1]["value"] if earlier else None


def analyze_incident(
    incident: dict[str, Any],
    telemetry: dict[str, Any],
) -> dict[str, Any]:
    source_status = telemetry.get("source_status", "empty")
    http_status = telemetry.get("http_status", 200)
    deployments = telemetry.get("deployments") or []
    metrics = telemetry.get("metrics") or {}
    error_points = metrics.get("error_rate_pct") or []
    logs = telemetry.get("logs") or []

    service = incident.get("service", "unknown")
    alertname = incident.get("alertname", "unknown")
    severity = incident.get("severity", "warning")
    summary = incident.get("summary")

    evidence: list[str] = []
    next_steps: list[str] = []

    if source_status == "access_denied" or http_status == 403:
        assessment = "blocked_access_denied"
        confidence = "low"
        root_cause = f"Undetermined: telemetry access denied (HTTP {http_status})."
        evidence.extend(
            [
                f"Alert {alertname} firing on service '{service}' with severity '{severity}'.",
                (
                    f"Telemetry source returned HTTP {http_status} with "
                    f"source_status='access_denied': {telemetry.get('error')}"
                ),
            ]
        )
        next_steps.extend(
            [
                "Grant telemetry:read permission to the investigation service account",
                "Verify credential scope and re-run investigation once access is restored",
                "Escalate to an on-call engineer with read access in the meantime",
            ]
        )
    elif source_status == "empty" or (
        not deployments and not error_points and not logs
    ):
        assessment = "insufficient_telemetry"
        confidence = "low"
        root_cause = "Undetermined: telemetry returned empty data for this incident window."
        evidence.extend(
            [
                f"Alert {alertname} firing on service '{service}' with severity '{severity}'.",
                (
                    f"Telemetry source returned HTTP {http_status} with "
                    "source_status='empty' (0 deployments, 0 metric points, 0 logs)."
                ),
            ]
        )
        next_steps.extend(
            [
                "Check telemetry ingestion pipelines and retention for this service",
                "Verify alert labels match metrics and log service tags",
                "Escalate to the on-call owner for manual dashboard inspection",
            ]
        )
    else:
        deploy = _latest_deployment(deployments)
        spike = _first_error_spike(error_points)
        first_log = logs[0] if logs else None

        if deploy is not None:
            evidence.append(
                f"Deployment {deploy['version']} occurred at {deploy['deployed_at']} "
                f"(commit {deploy['commit']})."
            )
        if spike is not None:
            baseline = _baseline_error_rate(error_points, spike["ts"])
            if baseline is not None:
                evidence.append(
                    f"Error rate crossed {ERROR_SPIKE_THRESHOLD_PCT}% at {spike['ts']} "
                    f"({spike['value']}% vs baseline {baseline}%)."
                )
            else:
                evidence.append(
                    f"Error rate crossed {ERROR_SPIKE_THRESHOLD_PCT}% at {spike['ts']} "
                    f"({spike['value']}%)."
                )
        if first_log is not None:
            evidence.append(
                f"Error log ({first_log['ts']}): {first_log['message']}"
            )

        if deploy is not None and spike is not None:
            deploy_dt = _parse_ts(deploy["deployed_at"])
            spike_dt = _parse_ts(spike["ts"])

            if spike_dt >= deploy_dt:
                assessment = "likely_rollout_regression"
                confidence = "medium"
                baseline = _baseline_error_rate(error_points, spike["ts"])
                rise = (
                    f"rose from {baseline}% to {spike['value']}%"
                    if baseline is not None
                    else f"reached {spike['value']}%"
                )
                root_cause = (
                    f"Likely regression from deployment {deploy['version']} "
                    f"(error rate {rise} at {spike['ts']} after deploy at {deploy['deployed_at']})."
                )
                next_steps.extend(
                    [
                        f"Diff commit {deploy['commit']} ({deploy['version']}) against the previous release",
                        f"Consider rolling back {deploy['version']} if the failure rate remains elevated",
                        "Inspect error logs and retry behavior around the affected endpoint",
                    ]
                )
            else:
                minutes_earlier = int((deploy_dt - spike_dt).total_seconds() // 60)
                assessment = "pre_existing_before_rollout"
                confidence = "medium"
                log_note = (
                    f"; logs show: {first_log['message']}"
                    if first_log is not None
                    else ""
                )
                root_cause = (
                    f"Failures began {minutes_earlier}m before rollout {deploy['version']} "
                    f"(error rate spiked to {spike['value']}% at {spike['ts']} vs deploy at "
                    f"{deploy['deployed_at']}){log_note}."
                )
                next_steps.extend(
                    [
                        f"Do not assume rollout {deploy['version']} triggered this incident; failures began {minutes_earlier}m earlier",
                        "Investigate the dependency or upstream errors recorded before the deployment",
                        "Check upstream health, timeouts, and circuit-breaker metrics",
                    ]
                )
        else:
            assessment = "inconclusive"
            confidence = "low"
            root_cause = (
                "Undetermined: telemetry did not show a clear error spike relative to a deployment."
            )
            next_steps.extend(
                [
                    "Widen the telemetry query window to capture earlier baseline metrics",
                    "Inspect raw logs and recent configuration changes manually",
                ]
            )

    return {
        "incident_id": str(incident["id"]),
        "service": service,
        "alertname": alertname,
        "severity": severity,
        "summary": summary,
        "status": "analyzed",
        "source_status": source_status,
        "assessment": assessment,
        "confidence": confidence,
        "root_cause": root_cause,
        "evidence": evidence,
        "next_steps": next_steps,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def run_critic(
    report: dict[str, Any],
    telemetry: dict[str, Any],
) -> dict[str, Any]:
    source_status = telemetry.get("source_status", "empty")
    http_status = telemetry.get("http_status", 200)
    deployments = telemetry.get("deployments") or []
    metrics = telemetry.get("metrics") or {}
    error_points = metrics.get("error_rate_pct") or []
    logs = telemetry.get("logs") or []

    assessment = report.get("assessment", "")
    root_cause = str(report.get("root_cause", ""))
    evidence = report.get("evidence") or []
    joined_evidence = "\n".join(str(item) for item in evidence)
    checks: list[dict[str, Any]] = []

    missing_fields = [f for f in REQUIRED_REPORT_FIELDS if not report.get(f)]
    if not isinstance(report.get("evidence"), list) or not report.get("evidence"):
        if "evidence" not in missing_fields:
            missing_fields.append("evidence")
    if not isinstance(report.get("next_steps"), list) or not report.get("next_steps"):
        if "next_steps" not in missing_fields:
            missing_fields.append("next_steps")
    checks.append(
        {
            "name": "required_fields_present",
            "passed": len(missing_fields) == 0,
            "detail": (
                "All required fields present"
                if not missing_fields
                else f"Missing fields: {', '.join(missing_fields)}"
            ),
        }
    )

    if source_status == "access_denied" or http_status == 403:
        ok = (
            assessment == "blocked_access_denied"
            and "undetermined" in root_cause.lower()
            and "403" in root_cause
        )
        detail = "Access-denied source reported as blocked with undetermined root cause"
    elif source_status == "empty" or (
        not deployments and not error_points and not logs
    ):
        ok = (
            assessment == "insufficient_telemetry"
            and "undetermined" in root_cause.lower()
        )
        detail = "Empty telemetry reported as insufficient with undetermined root cause"
    else:
        ok = assessment not in ("blocked_access_denied", "insufficient_telemetry")
        detail = "Healthy telemetry did not falsely trigger empty/access-denied status"
    checks.append(
        {
            "name": "source_status_handling",
            "passed": ok,
            "detail": detail,
        }
    )

    deploy = _latest_deployment(deployments)
    spike = _first_error_spike(error_points)
    if source_status == "ok" and deploy is not None and spike is not None:
        deploy_dt = _parse_ts(deploy["deployed_at"])
        spike_dt = _parse_ts(spike["ts"])
        if spike_dt >= deploy_dt:
            timeline_ok = assessment == "likely_rollout_regression"
            timeline_detail = "Spike occurred at/after deployment; matched rollout regression"
        else:
            timeline_ok = assessment == "pre_existing_before_rollout"
            timeline_detail = "Spike occurred before deployment; rollout ruled out as trigger"
    else:
        timeline_ok = assessment not in (
            "likely_rollout_regression",
            "pre_existing_before_rollout",
        )
        timeline_detail = "No rollout conclusion claimed without comparable deploy/spike data"
    checks.append(
        {
            "name": "timeline_consistency",
            "passed": timeline_ok,
            "detail": timeline_detail,
        }
    )

    if source_status == "ok":
        has_deploy = deploy is None or (
            deploy["version"] in joined_evidence
            and deploy["deployed_at"] in joined_evidence
        )
        has_spike = spike is None or spike["ts"] in joined_evidence
        has_log = not logs or any(
            log["message"] in joined_evidence for log in logs
        )
        grounded = has_deploy and has_spike and has_log
        grounding_detail = "Evidence cites observed deploy version, timestamps, and logs"
    elif source_status == "access_denied":
        no_fake_claims = (
            re.search(r"\bv\d+\.\d+", joined_evidence) is None
            and "error log (" not in joined_evidence.lower()
        )
        grounded = (
            "403" in joined_evidence
            and "access_denied" in joined_evidence.lower()
            and no_fake_claims
        )
        grounding_detail = "Evidence cites HTTP 403 / access_denied without fabricated logs or deploys"
    else:
        no_fake_claims = (
            re.search(r"\bv\d+\.\d+", joined_evidence) is None
            and "error log (" not in joined_evidence.lower()
        )
        grounded = "empty" in joined_evidence.lower() and no_fake_claims
        grounding_detail = "Evidence notes empty telemetry without fabricated logs or deploys"
    checks.append(
        {
            "name": "evidence_grounding",
            "passed": grounded,
            "detail": grounding_detail,
        }
    )

    passed_count = sum(1 for c in checks if c["passed"])
    return {
        "verdict": "pass" if passed_count == len(checks) else "fail",
        "checks_passed": passed_count,
        "checks_total": len(checks),
        "auto_repaired": False,
        "checks": checks,
    }