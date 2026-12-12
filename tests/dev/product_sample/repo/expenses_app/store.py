"""SQLite storage of expenses."""
import sqlite3
from pathlib import Path


class Store:
    def __init__(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS expense (id INTEGER PRIMARY KEY, amount REAL NOT NULL, payer TEXT NOT NULL,"
                        " status TEXT NOT NULL DEFAULT 'SUBMITTED')")
        self.db.commit()

    def create(self, amount: float, payer: str) -> dict:
        cur = self.db.execute("INSERT INTO expense (amount, payer) VALUES (?, ?)", (amount, payer))
        self.db.commit()
        return {"id": cur.lastrowid, "amount": amount, "payer": payer, "status": "SUBMITTED"}

    def list(self) -> list:
        rows = self.db.execute("SELECT id, amount, payer, status FROM expense ORDER BY id").fetchall()
        return [{"id": i, "amount": a, "payer": p, "status": s} for i, a, p, s in rows]
