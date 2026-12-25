import json

from app import llm_analyzer
from app.critic import run_critic
from app.telemetry import fetch_telemetry


def _make_incident(scenario: str) -> dict:
    return {
        "id": f"llm-test-{scenario}",
        "service": "payments",
        "alertname": "HighPaymentFailureRate",
        "severity": "critical",
        "status": "firing",
        "summary": "Payment failure rate exceeded 5% for 5m",
        "raw_payload": {
            "alerts": [
                {
                    "startsAt": "2026-12-25T06:20:00Z",
                    "labels": {
                        "env": "prod",
                        "scenario": scenario,
                        "expected_verdict": "secret_answer_do_not_leak",
                    },
                }
            ]
        },
    }


def _isolate_env(monkeypatch) -> None:
    monkeypatch.setattr(llm_analyzer, "_read_env_file", lambda: {})
    monkeypatch.delenv("ANALYZER_MODE", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)


def test_sanitized_context_strips_test_labels() -> None:
    incident = _make_incident("failures_before_rollout")
    telemetry = fetch_telemetry(incident)

    context = llm_analyzer.build_sanitized_context(incident, telemetry)
    serialized = json.dumps(context)

    assert "scenario" not in serialized
    assert "failures_before_rollout" not in serialized
    assert "expected_verdict" not in serialized
    assert "secret_answer_do_not_leak" not in serialized
    assert context["alert"]["env"] == "prod"
    assert context["alert"]["starts_at"] == "2026-12-25T06:20:00Z"


def test_defaults_to_deterministic_mode(monkeypatch) -> None:
    _isolate_env(monkeypatch)
    incident = _make_incident("failures_after_rollout")
    telemetry = fetch_telemetry(incident)

    report, meta = llm_analyzer.analyze_with_fallback(incident, telemetry)

    assert meta["requested_mode"] == "deterministic"
    assert meta["used_mode"] == "deterministic"
    assert meta["fallback_reason"] is None
    assert run_critic(report, telemetry)["verdict"] == "pass"


def test_llm_mode_without_api_key_falls_back(monkeypatch) -> None:
    _isolate_env(monkeypatch)
    monkeypatch.setenv("ANALYZER_MODE", "llm")
    incident = _make_incident("missing_telemetry")
    telemetry = fetch_telemetry(incident)

    report, meta = llm_analyzer.analyze_with_fallback(incident, telemetry)

    assert meta["requested_mode"] == "llm"
    assert meta["used_mode"] == "deterministic"
    assert meta["fallback_reason"] == "missing_api_key"
    assert report["assessment"] == "insufficient_telemetry"
    assert run_critic(report, telemetry)["verdict"] == "pass"


def test_llm_mode_error_falls_back(monkeypatch) -> None:
    _isolate_env(monkeypatch)
    monkeypatch.setenv("ANALYZER_MODE", "llm")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key-for-test")

    def _boom(context, api_key, model):
        raise RuntimeError("simulated timeout")

    monkeypatch.setattr(llm_analyzer, "_call_gemini", _boom)
    incident = _make_incident("access_denied")
    telemetry = fetch_telemetry(incident)

    report, meta = llm_analyzer.analyze_with_fallback(incident, telemetry)

    assert meta["requested_mode"] == "llm"
    assert meta["used_mode"] == "deterministic"
    assert "RuntimeError" in meta["fallback_reason"]
    assert report["assessment"] == "blocked_access_denied"
    assert run_critic(report, telemetry)["verdict"] == "pass"


def test_llm_mode_valid_output_passes_critic(monkeypatch) -> None:
    _isolate_env(monkeypatch)
    monkeypatch.setenv("ANALYZER_MODE", "llm")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key-for-test")

    def _fake_llm(context, api_key, model):
        assert "scenario" not in json.dumps(context)
        return llm_analyzer.IncidentAnalysisPayload(
            assessment="likely_rollout_regression",
            confidence="medium",
            root_cause="Errors spiked after v2.14.3 deployed at 2026-12-25T06:10:00Z.",
            evidence=[
                "Deployment v2.14.3 at 2026-12-25T06:10:00Z",
                "Error rate spiked to 6.8% at 2026-12-25T06:15:00Z",
                "CardTokenizer v2.14.3 returned HTTP 500: missing field 'idempotency_key'",
            ],
            next_steps=["Diff v2.14.3", "Consider rollback"],
        )

    monkeypatch.setattr(llm_analyzer, "_call_gemini", _fake_llm)
    incident = _make_incident("failures_after_rollout")
    telemetry = fetch_telemetry(incident)

    report, meta = llm_analyzer.analyze_with_fallback(incident, telemetry)
    critic = run_critic(report, telemetry)

    assert meta["used_mode"] == "llm"
    assert meta["fallback_reason"] is None
    assert critic["verdict"] == "pass"
    assert critic["auto_repaired"] is False


def test_critic_still_rejects_bad_llm_output(monkeypatch) -> None:
    _isolate_env(monkeypatch)
    monkeypatch.setenv("ANALYZER_MODE", "llm")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key-for-test")

    def _bad_llm(context, api_key, model):
        return llm_analyzer.IncidentAnalysisPayload(
            assessment="likely_rollout_regression",
            confidence="medium",
            root_cause="Blaming deployment v2.14.3.",
            evidence=[
                "Deployment v2.14.3 at 2026-12-25T06:15:00Z",
                "Error rate spiked at 2026-12-25T06:05:00Z",
                "Upstream bank gateway timeout (HTTP 503) on /authorize",
            ],
            next_steps=["Roll back v2.14.3"],
        )

    monkeypatch.setattr(llm_analyzer, "_call_gemini", _bad_llm)
    incident = _make_incident("failures_before_rollout")
    telemetry = fetch_telemetry(incident)

    report, meta = llm_analyzer.analyze_with_fallback(incident, telemetry)
    critic = run_critic(report, telemetry)

    assert meta["used_mode"] == "llm"
    assert critic["verdict"] == "fail"
    assert critic["auto_repaired"] is False
    assert report["assessment"] == "likely_rollout_regression"