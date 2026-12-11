"""Per-user registry of approved OAuth client_ids (confused-deputy protection).

A token is only accepted if its client (``azp``/``client_id``) was explicitly approved by
that user. Approval is recorded out-of-band (the consent step of your authorization server
or the ``buildops-mcp consent`` CLI), never inferred from a request."""
from __future__ import annotations

import sqlite3
import threading
import time


class ConsentRegistry:
    def __init__(self, db_path: str) -> None:
        self._lock = threading.Lock()
        self._db = sqlite3.connect(db_path, check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS approved_clients (user_sub TEXT, client_id TEXT, "
            "approved_at REAL, PRIMARY KEY (user_sub, client_id))")
        self._db.commit()

    def approve(self, user_sub: str, client_id: str) -> None:
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO approved_clients VALUES (?,?,?)",
                             (user_sub, client_id, time.time()))
            self._db.commit()

    def revoke(self, user_sub: str, client_id: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM approved_clients WHERE user_sub=? AND client_id=?",
                             (user_sub, client_id))
            self._db.commit()

    def is_approved(self, user_sub: str, client_id: str) -> bool:
        with self._lock:
            row = self._db.execute("SELECT 1 FROM approved_clients WHERE user_sub=? AND client_id=?",
                                   (user_sub, client_id)).fetchone()
        return row is not None

    def list_for(self, user_sub: str) -> list[str]:
        with self._lock:
            return [r[0] for r in self._db.execute(
                "SELECT client_id FROM approved_clients WHERE user_sub=?", (user_sub,))]
