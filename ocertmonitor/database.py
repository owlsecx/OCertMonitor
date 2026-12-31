from __future__ import annotations

from . import core

import json
import os
import socket
from datetime import timedelta
from typing import Dict, Tuple

from .dates import now_iso, now_utc, parse_dt
from .core import atomic_write_json, ensure_parent, warn
from .core import APP_NAME, SCHEMA_VERSION, VERSION

def _default_db() -> Dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "seen":           {},      # cert_hash -> ISO timestamp
        "last_check":     {},      # domain    -> ISO timestamp
        "stats": {
            "total_scanned":    0,
            "total_alerts":     0,
            "critical_count":   0,
        },
        "meta": {
            "tool":    APP_NAME,
            "version": VERSION,
            "created": now_iso(),
            "host":    socket.gethostname(),
        },
    }


def load_db(path: str) -> Dict:
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return _default_db()
            # Migrate v1 → v2
            if data.get("schema_version") != SCHEMA_VERSION:
                db = _default_db()
                # Preserve old seen hashes
                old_seen = data.get("seen", data.get("seen_hashes", {}))
                if isinstance(old_seen, list):
                    db["seen"] = {h: now_iso() for h in old_seen}
                elif isinstance(old_seen, dict):
                    db["seen"] = old_seen
                db["last_check"] = data.get("last_check", {})
                return db
            data.setdefault("seen",       {})
            data.setdefault("last_check", {})
            data.setdefault("stats",      _default_db()["stats"])
            return data
        except Exception as e:
            backup = f"{path}.damaged"
            os.replace(path, backup)
            warn(f"Seen-certificate database is damaged ({e}) — kept as {backup}, "
                 "starting a new one")
    return _default_db()


def prune_db(data: Dict, retention_days: int) -> Tuple[Dict, int]:
    cutoff = now_utc() - timedelta(days=int(retention_days))
    seen   = data.get("seen", {})
    prune  = [h for h, ts in seen.items() if (parse_dt(ts) or now_utc()) < cutoff]
    for h in prune:
        seen.pop(h, None)
    data["seen"] = seen
    return data, len(prune)


def save_db(path: str, data: Dict):
    ensure_parent(path)
    atomic_write_json(path, data)
