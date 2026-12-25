from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from app.critic import analyze_incident

DEFAULT_ANALYZER_MODE = "deterministic"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
ENV_PATH = Path(__file__).resolve().parent.parent / ".env"

SYSTEM_INSTRUCTION = (
    "You are an on-call Site Reliability Engineer (SRE) investigating a production alert. "
    "Analyze ONLY the sanitized alert and telemetry JSON provided in the user message. "
    "Do not invent deployments, commit hashes, metrics, or log lines that are not present.\n\n"
    "Rules:\n"
    "1. Check telemetry source_status and http_status first:\n"
    "   - If source_status is 'access_denied' or http_status is 403: set assessment to "
    "'blocked_access_denied', confidence to 'low', include 'Undetermined' and '403' in "
    "root_cause, cite '403' and 'access_denied' in evidence, and do not mention any "
    "deployment versions or error log lines.\n"
    "   - If source_status is 'empty' or deployments, metrics, and logs are all empty: set "
    "assessment to 'insufficient_telemetry', confidence to 'low', include 'Undetermined' "
    "in root_cause, cite 'empty' in evidence, and do not mention any deployment versions "
    "or error log lines.\n"
    "2. If source_status is 'ok', compare the earliest error-rate spike timestamp (>= 5.0%) "
    "against the deployment timestamp:\n"
    "   - If the error spike started at or after the deployment timestamp, set assessment to "
    "'likely_rollout_regression' and confidence to 'medium'.\n"
    "   - If the error spike started strictly before the deployment timestamp, set assessment "
    "to 'pre_existing_before_rollout', confidence to 'medium', and explicitly state that "
    "failures began before the rollout.\n"
    "   - Otherwise set assessment to 'inconclusive' and confidence to 'low'.\n"
    "3. Ground every evidence item in the provided JSON: when present, include exact "
    "deployment version, deployed_at timestamp, error spike timestamp, and at least one "
    "verbatim log message.\n"
    "4. Provide 2 to 4 concrete, actionable next_steps grounded in the findings."
)


class IncidentAnalysisPayload(BaseModel):
    assessment: Literal[
        "likely_rollout_regression",
        "pre_existing_before_rollout",
        "insufficient_telemetry",
        "blocked_access_denied",
        "inconclusive",
    ]
    confidence: Literal["low", "medium", "high"]
    root_cause: str
    evidence: list[str]
    next_steps: list[str]


def _read_env_file(path: Path = ENV_PATH) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            values[key] = val
    return values


def get_setting(name: str, default: str = "") -> str:
    env_val = os.getenv(name)
    if env_val is not None:
        return env_val.strip()
    return _read_env_file().get(name, default).strip()


def build_sanitized_context(
    incident: dict[str, Any],
    telemetry: dict[str, Any],
) -> dict[str, Any]:
    """Allowlist only real alert and telemetry fields so test labels never leak."""
    raw_payload = incident.get("raw_payload") or {}
    alerts = raw_payload.get("alerts") or []
    first_alert = alerts[0] if alerts else {}
    raw_labels = first_alert.get("labels") or {}

    alert_info: dict[str, Any] = {
        "service": incident.get("service", "unknown"),
        "alertname": incident.get("alertname", "unknown"),
        "severity": incident.get("severity", "warning"),
        "status": incident.get("status", "firing"),
        "summary": incident.get("summary"),
    }
    if first_alert.get("startsAt"):
        alert_info["starts_at"] = first_alert["startsAt"]
    if raw_labels.get("env"):
        alert_info["env"] = raw_labels["env"]

    telemetry_info = {
        "service": telemetry.get("service", incident.get("service", "unknown")),
        "source_status": telemetry.get("source_status", "empty"),
        "http_status": telemetry.get("http_status", 200),
        "error": telemetry.get("error"),
        "deployments": telemetry.get("deployments") or [],
        "metrics": telemetry.get("metrics") or {},
        "logs": telemetry.get("logs") or [],
    }
    return {"alert": alert_info, "telemetry": telemetry_info}


def _validate_payload(payload: IncidentAnalysisPayload) -> IncidentAnalysisPayload:
    if not payload.root_cause.strip():
        raise ValueError("LLM returned empty root_cause")
    evidence = [item.strip() for item in payload.evidence if item.strip()]
    next_steps = [item.strip() for item in payload.next_steps if item.strip()]
    if not evidence:
        raise ValueError("LLM returned empty evidence list")
    if not next_steps:
        raise ValueError("LLM returned empty next_steps list")
    return IncidentAnalysisPayload(
        assessment=payload.assessment,
        confidence=payload.confidence,
        root_cause=payload.root_cause.strip(),
        evidence=evidence,
        next_steps=next_steps,
    )


def _call_gemini(
    context: dict[str, Any],
    api_key: str,
    model: str,
) -> IncidentAnalysisPayload:
    from google import genai

    with genai.Client(api_key=api_key) as client:
        interaction = client.interactions.create(
            model=model,
            system_instruction=SYSTEM_INSTRUCTION,
            input=json.dumps(context, indent=2),
            response_format={
                "type": "text",
                "mime_type": "application/json",
                "schema": IncidentAnalysisPayload.model_json_schema(),
            },
            generation_config={
                "thinking_level": "low",
                "max_output_tokens": 1024,
            },
        )

    raw_text = interaction.output_text or ""
    if not raw_text.strip():
        raise ValueError("LLM returned empty output_text")

    parsed = IncidentAnalysisPayload.model_validate_json(raw_text)
    return _validate_payload(parsed)


def _build_report_from_payload(
    incident: dict[str, Any],
    telemetry: dict[str, Any],
    payload: IncidentAnalysisPayload,
) -> dict[str, Any]:
    return {
        "incident_id": str(incident["id"]),
        "service": incident.get("service", "unknown"),
        "alertname": incident.get("alertname", "unknown"),
        "severity": incident.get("severity", "warning"),
        "summary": incident.get("summary"),
        "status": "analyzed",
        "source_status": telemetry.get("source_status", "empty"),
        "assessment": payload.assessment,
        "confidence": payload.confidence,
        "root_cause": payload.root_cause,
        "evidence": payload.evidence,
        "next_steps": payload.next_steps,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def analyze_with_fallback(
    incident: dict[str, Any],
    telemetry: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    requested_mode = (
        get_setting("ANALYZER_MODE", DEFAULT_ANALYZER_MODE).lower()
        or DEFAULT_ANALYZER_MODE
    )
    if requested_mode != "llm":
        report = analyze_incident(incident, telemetry)
        meta = {
            "requested_mode": requested_mode,
            "used_mode": "deterministic",
            "model": None,
            "fallback_reason": None,
        }
        report["analysis_meta"] = meta
        return report, meta

    api_key = get_setting("GEMINI_API_KEY")
    model = get_setting("GEMINI_MODEL", DEFAULT_GEMINI_MODEL) or DEFAULT_GEMINI_MODEL

    if not api_key:
        report = analyze_incident(incident, telemetry)
        meta = {
            "requested_mode": "llm",
            "used_mode": "deterministic",
            "model": None,
            "fallback_reason": "missing_api_key",
        }
        report["analysis_meta"] = meta
        return report, meta

    context = build_sanitized_context(incident, telemetry)
    try:
        payload = _call_gemini(context, api_key=api_key, model=model)
        report = _build_report_from_payload(incident, telemetry, payload)
        meta = {
            "requested_mode": "llm",
            "used_mode": "llm",
            "model": model,
            "fallback_reason": None,
        }
        report["analysis_meta"] = meta
        return report, meta
    except ModuleNotFoundError as exc:
        reason = f"missing_dependency: {exc.name}"
    except Exception as exc:
        reason = f"llm_error: {type(exc).__name__}: {str(exc)[:200]}"

    report = analyze_incident(incident, telemetry)
    meta = {
        "requested_mode": "llm",
        "used_mode": "deterministic",
        "model": model,
        "fallback_reason": reason,
    }
    report["analysis_meta"] = meta
    return report, meta