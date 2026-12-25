from pathlib import Path
from uuid import UUID

from fastapi import FastAPI, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

app = FastAPI(title="AI-SRE Incident API")


def load_database_url() -> str:
    env_path = Path(__file__).resolve().parent.parent / ".env"
    for line in env_path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line.startswith("DATABASE_URL="):
            return line.split("=", 1)[1].strip()
    raise RuntimeError("DATABASE_URL not found in .env")


class AlertItem(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str = "firing"
    fingerprint: str
    labels: dict[str, str]
    annotations: dict[str, str] = {}
    startsAt: str | None = None


class AlertWebhook(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str = "firing"
    alerts: list[AlertItem]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/incidents")
def ingest_incident(payload: AlertWebhook, response: Response) -> dict:
    if not payload.alerts:
        raise HTTPException(status_code=400, detail="Payload contains no alerts")

    alert = payload.alerts[0]
    service = alert.labels.get("service", "unknown")
    alertname = alert.labels.get("alertname", "unknown")
    severity = alert.labels.get("severity", "warning")
    summary = alert.annotations.get("summary")

    with psycopg.connect(load_database_url(), row_factory=dict_row) as conn:
        incident = conn.execute(
            """
            INSERT INTO incidents (
                fingerprint, service, alertname, severity, status, summary, raw_payload
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (fingerprint) DO NOTHING
            RETURNING id, fingerprint, service, alertname, severity, status, summary
            """,
            (
                alert.fingerprint,
                service,
                alertname,
                severity,
                alert.status,
                summary,
                Jsonb(payload.model_dump()),
            ),
        ).fetchone()

        if incident is not None:
            job = conn.execute(
                """
                INSERT INTO jobs (incident_id, status)
                VALUES (%s, 'pending')
                RETURNING id
                """,
                (incident["id"],),
            ).fetchone()
            response.status_code = status.HTTP_201_CREATED
            return {
                "incident": incident,
                "job_id": job["id"],
                "duplicate": False,
            }

        existing = conn.execute(
            """
            SELECT id, fingerprint, service, alertname, severity, status, summary
            FROM incidents
            WHERE fingerprint = %s
            """,
            (alert.fingerprint,),
        ).fetchone()
        existing_job = conn.execute(
            """
            SELECT id
            FROM jobs
            WHERE incident_id = %s
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (existing["id"],),
        ).fetchone()
        response.status_code = status.HTTP_200_OK
        return {
            "incident": existing,
            "job_id": existing_job["id"] if existing_job else None,
            "duplicate": True,
        }


@app.get("/v1/incidents/{incident_id}")
def get_incident(incident_id: UUID) -> dict:
    with psycopg.connect(load_database_url(), row_factory=dict_row) as conn:
        row = conn.execute(
            """
            SELECT id, fingerprint, service, alertname, severity,
                   status, summary, raw_payload, report, created_at, updated_at
            FROM incidents
            WHERE id = %s
            """,
            (incident_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return row