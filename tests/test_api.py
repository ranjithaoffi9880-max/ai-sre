from copy import deepcopy
import json
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
import psycopg

from app.main import app, load_database_url

client = TestClient(app)
FIXTURE_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "sample_alert.json"


def _delete_test_incident(fingerprint: str) -> None:
    with psycopg.connect(load_database_url()) as conn:
        conn.execute("DELETE FROM incidents WHERE fingerprint = %s", (fingerprint,))


def test_health() -> None:
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok"}


def test_ingest_idempotent_and_fetch() -> None:
    payload = deepcopy(json.loads(FIXTURE_PATH.read_text(encoding="utf-8")))
    fingerprint = f"pytest-{uuid4().hex[:12]}"
    payload["alerts"][0]["fingerprint"] = fingerprint

    try:
        first = client.post("/v1/incidents", json=payload)
        assert first.status_code == 201
        first_body = first.json()
        assert first_body["duplicate"] is False
        assert first_body["incident"]["fingerprint"] == fingerprint
        assert first_body["job_id"] is not None

        second = client.post("/v1/incidents", json=payload)
        assert second.status_code == 200
        second_body = second.json()
        assert second_body["duplicate"] is True
        assert second_body["incident"]["id"] == first_body["incident"]["id"]
        assert second_body["job_id"] == first_body["job_id"]

        fetched = client.get(f"/v1/incidents/{first_body['incident']['id']}")
        assert fetched.status_code == 200
        fetched_body = fetched.json()
        assert fetched_body["service"] == "payments"
        assert fetched_body["report"] is None
        assert fetched_body["raw_payload"]["groupKey"] == payload["groupKey"]
    finally:
        _delete_test_incident(fingerprint)


def test_get_missing_incident_returns_404() -> None:
    res = client.get(f"/v1/incidents/{uuid4()}")
    assert res.status_code == 404