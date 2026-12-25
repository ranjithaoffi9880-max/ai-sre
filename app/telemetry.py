from copy import deepcopy
from typing import Any

DEFAULT_SCENARIO = "failures_after_rollout"

_SCENARIOS: dict[str, dict[str, Any]] = {
    "failures_after_rollout": {
        "source_status": "ok",
        "http_status": 200,
        "error": None,
        "deployments": [
            {
                "version": "v2.14.3",
                "deployed_at": "2026-12-25T06:10:00Z",
                "commit": "9a3f21c",
                "author": "payments-release",
            }
        ],
        "metrics": {
            "error_rate_pct": [
                {"ts": "2026-12-25T06:05:00Z", "value": 0.4},
                {"ts": "2026-12-25T06:10:00Z", "value": 0.5},
                {"ts": "2026-12-25T06:15:00Z", "value": 6.8},
                {"ts": "2026-12-25T06:20:00Z", "value": 7.9},
            ],
            "p95_latency_ms": [
                {"ts": "2026-12-25T06:05:00Z", "value": 180},
                {"ts": "2026-12-25T06:15:00Z", "value": 920},
            ],
        },
        "logs": [
            {
                "ts": "2026-12-25T06:15:12Z",
                "level": "ERROR",
                "message": "CardTokenizer v2.14.3 returned HTTP 500: missing field 'idempotency_key'",
            },
            {
                "ts": "2026-12-25T06:16:04Z",
                "level": "ERROR",
                "message": "Charge request failed for retry batch (500 from tokenizer)",
            },
        ],
    },
    "failures_before_rollout": {
        "source_status": "ok",
        "http_status": 200,
        "error": None,
        "deployments": [
            {
                "version": "v2.14.3",
                "deployed_at": "2026-12-25T06:15:00Z",
                "commit": "9a3f21c",
                "author": "payments-release",
            }
        ],
        "metrics": {
            "error_rate_pct": [
                {"ts": "2026-12-25T06:00:00Z", "value": 0.5},
                {"ts": "2026-12-25T06:05:00Z", "value": 6.2},
                {"ts": "2026-12-25T06:10:00Z", "value": 7.1},
                {"ts": "2026-12-25T06:15:00Z", "value": 7.3},
                {"ts": "2026-12-25T06:20:00Z", "value": 7.0},
            ],
            "p95_latency_ms": [
                {"ts": "2026-12-25T06:00:00Z", "value": 190},
                {"ts": "2026-12-25T06:05:00Z", "value": 1450},
            ],
        },
        "logs": [
            {
                "ts": "2026-12-25T06:05:09Z",
                "level": "ERROR",
                "message": "Upstream bank gateway timeout (HTTP 503) on /authorize",
            },
            {
                "ts": "2026-12-25T06:12:41Z",
                "level": "ERROR",
                "message": "Upstream bank gateway timeout (HTTP 503) on /authorize",
            },
        ],
    },
    "missing_telemetry": {
        "source_status": "empty",
        "http_status": 200,
        "error": None,
        "deployments": [],
        "metrics": {
            "error_rate_pct": [],
            "p95_latency_ms": [],
        },
        "logs": [],
    },
    "access_denied": {
        "source_status": "access_denied",
        "http_status": 403,
        "error": "403 Forbidden: service account lacks telemetry:read permission",
        "deployments": [],
        "metrics": {
            "error_rate_pct": [],
            "p95_latency_ms": [],
        },
        "logs": [],
    },
}


def list_scenarios() -> list[str]:
    return list(_SCENARIOS.keys())


def fetch_telemetry(incident: dict[str, Any]) -> dict[str, Any]:
    raw_payload = incident.get("raw_payload") or {}
    alerts = raw_payload.get("alerts") or []
    labels = alerts[0].get("labels", {}) if alerts else {}
    scenario = labels.get("scenario", DEFAULT_SCENARIO)

    if scenario not in _SCENARIOS:
        raise ValueError(
            f"Unknown telemetry scenario '{scenario}'. "
            f"Valid options: {', '.join(list_scenarios())}"
        )

    data = deepcopy(_SCENARIOS[scenario])
    data["service"] = incident.get("service", "unknown")
    return data