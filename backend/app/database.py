"""SQLite-Schicht für PicoKasse (WAL-Modus, parametrisierte Queries)."""
from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterator
from zoneinfo import ZoneInfo

DATA_DIR = Path(os.environ.get("DATA_DIR", "/app/data"))
DB_PATH = DATA_DIR / "kasse.db"
TZ = ZoneInfo(os.environ.get("TZ", "Europe/Berlin"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    company TEXT NOT NULL DEFAULT '',
    street TEXT NOT NULL DEFAULT '',
    zip TEXT NOT NULL DEFAULT '',
    city TEXT NOT NULL DEFAULT '',
    phone TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    tax_id TEXT NOT NULL DEFAULT '',
    opening_balance REAL NOT NULL DEFAULT 0,
    receipt_prefix TEXT NOT NULL DEFAULT '',
    receipt_next_number INTEGER NOT NULL DEFAULT 1,
    is_kleinunternehmer INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS products (
    id TEXT PRIMARY KEY,
    sku TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    price REAL NOT NULL,
    qty REAL NOT NULL DEFAULT 1,
    tax_rate REAL NOT NULL DEFAULT 0,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS ledger_entries (
    id TEXT PRIMARY KEY,
    date TEXT NOT NULL,
    doc_no TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('Einnahme','Ausgabe','Wechselgeld / Anfangsbestand',
                                       'Einlage','Entnahme','Unbare Quittung','Storno')),
    text TEXT NOT NULL,
    amount REAL NOT NULL,
    is_cash INTEGER NOT NULL DEFAULT 1,
    is_daily_report_takings INTEGER NOT NULL DEFAULT 0,
    ref_type TEXT NOT NULL DEFAULT 'manual' CHECK (ref_type IN ('manual','receipt','report','storno')),
    ref_id TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','cancelled')),
    cancel_reason TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_date ON ledger_entries(date);

CREATE TABLE IF NOT EXISTS receipts (
    id TEXT PRIMARY KEY,
    number TEXT NOT NULL UNIQUE,
    date TEXT NOT NULL,
    desc TEXT NOT NULL DEFAULT '',
    items_json TEXT NOT NULL,
    gross REAL NOT NULL,
    net REAL NOT NULL DEFAULT 0,
    vat_json TEXT NOT NULL DEFAULT '{}',
    payment_type TEXT NOT NULL CHECK (payment_type IN ('bar','unbar')),
    note TEXT NOT NULL DEFAULT '',
    customer TEXT NOT NULL DEFAULT '',
    is_kleinunternehmer INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','cancelled')),
    cancel_reason TEXT,
    cancelled_at TEXT,
    ledger_entry_id TEXT REFERENCES ledger_entries(id),
    created_at TEXT NOT NULL,
    seller_json TEXT NOT NULL DEFAULT '{}',
    discount_percent REAL NOT NULL DEFAULT 0,
    discount_amount REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS daily_reports (
    date TEXT PRIMARY KEY,
    counts_json TEXT NOT NULL DEFAULT '{}',
    end_total REAL NOT NULL DEFAULT 0,
    start_balance REAL NOT NULL DEFAULT 0,
    expenses REAL NOT NULL DEFAULT 0,
    deposits REAL NOT NULL DEFAULT 0,
    withdrawals REAL NOT NULL DEFAULT 0,
    single_cash_receipts REAL NOT NULL DEFAULT 0,
    total_takings REAL NOT NULL DEFAULT 0,
    remaining_takings REAL NOT NULL DEFAULT 0,
    updated_at TEXT
);
"""

DEFAULT_PRODUCTS = [
    ("prod-1", "ART-001", "Kaffee / Heißgetränk", 3.50, 1, 7),
    ("prod-2", "ART-002", "Beratung / Service (30 Min.)", 35.00, 1, 19),
    ("prod-3", "ART-003", "Geschenkgutschein / Artikel", 25.00, 1, 19),
]

_init_lock = threading.Lock()


def now_iso() -> str:
    return datetime.now(TZ).isoformat(timespec="microseconds")


def today_iso() -> str:
    return datetime.now(TZ).date().isoformat()


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)  # autocommit, manuelle TX
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=15000;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


@contextmanager
def transaction() -> Iterator[sqlite3.Connection]:
    """Atomare Schreibtransaktion (BEGIN IMMEDIATE verhindert Race-Conditions beim Nummernkreis)."""
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


@contextmanager
def reader() -> Iterator[sqlite3.Connection]:
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


def seed_defaults(conn: sqlite3.Connection) -> None:
    """Default-Settings (Kleinunternehmer aktiv) und Beispielprodukte nur beim allerersten Start anlegen."""
    if conn.execute("SELECT 1 FROM settings WHERE id = 1").fetchone():
        return
    year = datetime.now(TZ).year
    conn.execute(
        "INSERT INTO settings (id, receipt_prefix, receipt_next_number, is_kleinunternehmer, updated_at) "
        "VALUES (1, ?, 1, 1, ?)",
        (f"Q-{year}-", now_iso()),
    )
    if conn.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
        for pid, sku, name, price, qty, tax in DEFAULT_PRODUCTS:
            conn.execute(
                "INSERT INTO products (id, sku, name, price, qty, tax_rate, created_at) VALUES (?,?,?,?,?,?,?)",
                (pid, sku, name, price, qty, tax, now_iso()),
            )


def init_db() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with _init_lock:
        conn = connect()
        try:
            conn.executescript(SCHEMA)
            # Idempotente Migrationen für Bestandsdatenbanken
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(receipts)")}
            for name, ddl in (
                ("seller_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("discount_percent", "REAL NOT NULL DEFAULT 0"),
                ("discount_amount", "REAL NOT NULL DEFAULT 0"),
            ):
                if name not in cols:
                    conn.execute(f"ALTER TABLE receipts ADD COLUMN {name} {ddl}")
            conn.execute("BEGIN IMMEDIATE")
            seed_defaults(conn)
            conn.execute("COMMIT")
        finally:
            conn.close()
