from pathlib import Path
import psycopg


def load_database_url() -> str:
    env_path = Path(__file__).resolve().parent.parent / ".env"
    for line in env_path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line.startswith("DATABASE_URL="):
            return line.split("=", 1)[1].strip()
    raise RuntimeError("DATABASE_URL not found in .env")


def main() -> None:
    sql_path = Path(__file__).resolve().parent / "schema.sql"
    sql = sql_path.read_text(encoding="utf-8")
    with psycopg.connect(load_database_url()) as conn:
        conn.execute(sql)
        tables = conn.execute(
            "SELECT tablename FROM pg_tables "
            "WHERE schemaname = 'public' ORDER BY tablename"
        ).fetchall()
    print("Tables:", [t[0] for t in tables])


if __name__ == "__main__":
    main()