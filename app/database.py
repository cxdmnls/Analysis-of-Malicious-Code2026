from contextlib import contextmanager
import json
import sqlite3


class Database:
    def __init__(self, path):
        self.path = path

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS tasks (
                    id TEXT PRIMARY KEY, state TEXT NOT NULL, total INTEGER NOT NULL,
                    completed INTEGER NOT NULL DEFAULT 0, request TEXT NOT NULL,
                    rules TEXT, error TEXT, created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS results (
                    task TEXT NOT NULL, position INTEGER NOT NULL, result TEXT NOT NULL,
                    PRIMARY KEY (task, position)
                );
                CREATE INDEX IF NOT EXISTS results_sha256
                    ON results (lower(json_extract(result, '$.static.sha256')));
                CREATE TABLE IF NOT EXISTS evaluations (
                    task TEXT PRIMARY KEY, report TEXT NOT NULL,
                    created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
            """)
            db.execute("UPDATE tasks SET state='interrupted' WHERE state='running'")

    def submit(self, task, items, groups):
        with self.connect() as db:
            db.execute("INSERT INTO tasks(id,state,total,request) VALUES (?, 'queued', ?, ?)",
                       (task, len(items), json.dumps({"items": items, "groups": groups})))

    def claim(self):
        with self.connect() as db:
            return db.execute("""
                UPDATE tasks SET state='running' WHERE id=(
                    SELECT id FROM tasks WHERE state='queued' ORDER BY rowid LIMIT 1
                ) RETURNING id, request
            """).fetchone()

    def save_rules(self, task, report):
        with self.connect() as db:
            db.execute("UPDATE tasks SET rules=? WHERE id=?", (json.dumps(report), task))

    def record(self, task, position, result):
        with self.connect() as db:
            db.execute("INSERT INTO results VALUES (?, ?, ?)", (task, position, json.dumps(result)))
            db.execute("UPDATE tasks SET completed=? WHERE id=?", (position + 1, task))

    def finish(self, task, state, error=None, report=None):
        with self.connect() as db:
            if report is not None:
                db.execute("INSERT INTO evaluations(task, report) VALUES (?, ?)", (task, json.dumps(report)))
            db.execute("UPDATE tasks SET state=?, error=? WHERE id=?", (state, error, task))

    def tasks(self):
        with self.connect() as db:
            rows = db.execute("SELECT id,state,total,completed,created FROM tasks ORDER BY rowid DESC LIMIT 50")
            return [dict(row) for row in rows]

    def find_sha256(self, digest, limit):
        with self.connect() as db:
            rows = db.execute(
                '''
                SELECT t.id AS task_id, t.state, t.created,
                       json_extract(r.result, '$.sample_id') AS sample_id,
                       json_extract(r.result, '$.detected') AS detected,
                       json_extract(r.result, '$.partial') AS partial,
                       json_array_length(r.result, '$.static.hits') AS yara_hits,
                       COALESCE(json_array_length(r.result, '$.behavior.hits'), 0) AS sigma_hits
                FROM results AS r JOIN tasks AS t ON t.id = r.task
                WHERE lower(json_extract(r.result, '$.static.sha256')) = ?
                ORDER BY t.rowid DESC, r.position ASC
                LIMIT ?
                ''',
                (digest, limit),
            )
            return [dict(row) for row in rows]

    def get(self, task):
        with self.connect() as db:
            db.execute("BEGIN")
            row = db.execute("SELECT * FROM tasks WHERE id=?", (task,)).fetchone()
            if row is None:
                return None
            result = dict(row)
            result["groups"] = json.loads(result.pop("request"))["groups"]
            result["rules"] = json.loads(result["rules"]) if result["rules"] else None
            result["results"] = [json.loads(item[0]) for item in db.execute(
                "SELECT result FROM results WHERE task=? ORDER BY position", (task,))]
            report = db.execute("SELECT report FROM evaluations WHERE task=?", (task,)).fetchone()
            result["metrics"] = json.loads(report[0]) if report else None
            return result
