from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import config


class Base(DeclarativeBase):
    pass


AUDIT_TRIGGERS = [
    """CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
       BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END""",
    """CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
       BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END""",
]


def make_engine(url=None):
    url = url or config.DATABASE_URL
    kwargs = {"connect_args": {"check_same_thread": False}}
    if url in ("sqlite://", "sqlite:///:memory:"):
        kwargs["poolclass"] = StaticPool
    engine = create_engine(url, **kwargs)

    @event.listens_for(engine, "connect")
    def _enable_foreign_keys(dbapi_conn, _record):
        dbapi_conn.execute("PRAGMA foreign_keys=ON")

    return engine


def init_db(engine):
    """Create tables and audit-log triggers. Safe to run more than once."""
    from app.models import models  # noqa: F401  (registers the tables)

    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        for sql in AUDIT_TRIGGERS:
            conn.execute(text(sql))


def make_session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False)
