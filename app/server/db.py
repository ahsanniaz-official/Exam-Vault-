"""Database: SQLite, one file in a local folder (default data/examvault.db), created on first use.

Each request opens a short transaction:  with connect() as conn: ...
It commits when the block ends normally, rolls back on an exception, and always closes.
"""
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .config import settings

SCHEMA = Path(__file__).resolve().parent / "schema.sql"


# Timestamps are stored as fixed-width UTC ISO strings, so text order equals time order.
def _adapt_dt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


sqlite3.register_adapter(datetime, _adapt_dt)
sqlite3.register_adapter(uuid.UUID, str)
sqlite3.register_adapter(dict, json.dumps)
sqlite3.register_converter("TIMESTAMP", lambda b: datetime.fromisoformat(b.decode()))
sqlite3.register_converter("JSON", lambda b: json.loads(b.decode()))


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


def _dict_row(cursor, row):
    return {d[0]: v for d, v in zip(cursor.description, row)}


class Conn:
    """A transaction. Deferred by default: the write lock is taken at the first write, so a read-only
    request never blocks the audit writer. write=True takes the lock at once (for read-then-write)."""

    def __init__(self, path, write=False):
        self.db = sqlite3.connect(path, detect_types=sqlite3.PARSE_DECLTYPES, timeout=10,
                                  isolation_level=None)          # explicit BEGIN below
        self.db.row_factory = _dict_row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.begin = "BEGIN IMMEDIATE" if write else "BEGIN"
        self.db.execute(self.begin)

    def execute(self, sql, args=()):
        return self.db.execute(sql, args)

    def commit(self):
        """Commit now (e.g. before writing an audit record, which needs the write lock)."""
        self.db.execute("COMMIT")
        self.db.execute("BEGIN")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            self.db.execute("COMMIT" if exc_type is None else "ROLLBACK")
        finally:
            self.db.close()


def init_db(path=None):
    """Create the folder, the file and the tables if they do not exist yet."""
    path = Path(path or settings.db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute("PRAGMA journal_mode = WAL")
    db.executescript(SCHEMA.read_text(encoding="utf-8"))
    db.close()


def connect(write=False) -> Conn:
    return Conn(settings.db_path, write)
