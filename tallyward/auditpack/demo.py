# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Keelhold
"""Synthetic evidence source for the audit pack demo and tests: signed KEL bundles of agent
action receipts, a transparency log with tree heads before, during and after the period,
and one imported custody entry. Fictional data only."""
from __future__ import annotations

import datetime as dt
import json
import os

from ..kel import core as kel
from ..kel import tlog as tl

PRODUCER = "tallyward"
PERIOD = ("2026-10-01T00:00:00Z", "2026-12-31T23:59:59Z")
_ACTIONS = (("read_file", "allow", "success"), ("send_email", "escalate", "pending"), ("delete_record", "deny", "blocked"),
            ("query_db", "allow", "success"), ("create_ticket", "allow", "success"))


def make_source(root: str, *, bundles: int = 6, per_bundle: int = 5, keys_dir: str | None = None) -> dict:
    """Write src/{bundles,tlog,keys,custody} under `root` and keys under `keys_dir`. Returns paths."""
    keys_dir = keys_dir or os.path.join(root, "producer-keys")
    if not os.path.exists(os.path.join(keys_dir, kel.PUBLIC_FILE)):
        kel.keygen(keys_dir, PRODUCER, now=dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
    signers = kel.load_signers(keys_dir)
    src = os.path.join(root, "src")
    for d in ("bundles", "keys", "custody"):
        os.makedirs(os.path.join(src, d), exist_ok=True)
    with open(os.path.join(keys_dir, kel.PUBLIC_FILE), "rb") as fh:
        pub = fh.read()
    with open(os.path.join(src, "keys", "tallyward.json"), "wb") as fh:
        fh.write(pub)
    log = tl.TLog(os.path.join(src, "tlog"))
    start = kel.parse_ts(PERIOD[0])
    end = kel.parse_ts(PERIOD[1])
    step = (end - start) / max(bundles, 1)
    prev, n = None, 0
    times = [start - dt.timedelta(days=3)] + [start + step * i + dt.timedelta(hours=1) for i in range(bundles)]
    for b, t in enumerate(times):
        recs = []
        for k in range(per_bundle if b else 1):
            act, dec, out = _ACTIONS[n % len(_ACTIONS)]
            recs.append(kel.make_receipt(
                actor={"type": "agent", "id": f"agent-{n % 3}"}, on_behalf_of={"type": "human", "id": "user-7"},
                resource={"kind": "tool", "id": f"tool-{act}"}, action=act, decision=dec, outcome=out,
                correlation_id=f"corr-{n:06d}", rule_version="policy-1", record_id=f"rcpt-{n:06d}",
                ran_at=kel.ts_ms(t - dt.timedelta(minutes=k + 1)), args={"n": n}))
            n += 1
        st = kel.new_statement(product=PRODUCER, version="0.2.0", org="example-org", records=recs, previous=prev,
                               issued_at=t, validity_days=30)
        st["bundle_id"] = f"kel-{(b + 1):032x}"
        raw = kel.dumps(kel.sign_bundle(st, signers))
        prev = kel.statement_digest(st)
        with open(os.path.join(src, "bundles", f"{b:05d}.kel.json"), "wb") as fh:
            fh.write(raw)
        log.append([tl.bundle_entry(raw, added_at=kel.ts(t))], signers, PRODUCER, timestamp=kel.ts(t))
    log.append([], signers, PRODUCER, timestamp=kel.ts(end + dt.timedelta(hours=1)))
    with open(os.path.join(src, "custody", "flight-recorder-export.json"), "w", encoding="utf-8") as fh:
        json.dump({"format": "tallyward-custody", "format_version": 1, "entries": [
            {"at": PERIOD[1], "actor": "export-job", "action": "export", "detail": "synthetic export of the period",
             "source": "flight-recorder"}]}, fh)
    return {"src": src, "keys": keys_dir, "trust": os.path.join(keys_dir, kel.PUBLIC_FILE), "records": n}
