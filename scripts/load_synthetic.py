"""Load the synthetic alerts into the local database. Safe to run more than once."""
import json

from app.adapters.base import AdapterError
from app.core.db import init_db, make_engine, make_session_factory
from app.services.ingest import ingest_alert
from scripts import generate_synthetic as gen


def main():
    if not (gen.OUT / "malformed.json").exists():
        gen.main()
    engine = make_engine()
    init_db(engine)
    with make_session_factory(engine)() as session:
        for name, (source, _payloads) in gen.FILES.items():
            payloads = json.loads((gen.OUT / name).read_text(encoding="utf-8"))
            new = sum(ingest_alert(session, source, p, actor="loader").created for p in payloads)
            print(f"{source:22} {new} new, {len(payloads) - new} already present")
        rejected = 0
        for case in json.loads((gen.OUT / "malformed.json").read_text(encoding="utf-8")):
            try:
                ingest_alert(session, case["source"], case["payload"], actor="loader")
                print("UNEXPECTED: a malformed alert was accepted:", case["error_contains"])
            except AdapterError:
                rejected += 1
        session.commit()
    print(f"{rejected} malformed alerts rejected (expected). Database: {engine.url}")


if __name__ == "__main__":
    main()
