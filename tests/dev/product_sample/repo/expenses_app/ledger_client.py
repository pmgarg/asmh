"""Client of the external ledger service (a declared dependency)."""
import json
import os
import urllib.request

HEALTH_PATH = "/health"


def base_url() -> str:
    return os.environ.get("LEDGER_URL", "http://ledger:9000")


def ping(timeout: float = 2.0) -> bool:
    try:
        with urllib.request.urlopen(base_url() + HEALTH_PATH, timeout=timeout) as r:
            return r.status == 200
    except Exception:
        return False


def post_entry(entry: dict, timeout: float = 2.0) -> bool:
    req = urllib.request.Request(base_url() + "/entries", data=json.dumps(entry).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status in (200, 201)
    except Exception:
        return False
