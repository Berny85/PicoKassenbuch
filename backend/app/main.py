"""PicoKasse – FastAPI-Backend für Kassenbuch, Kassenbericht & Quittungen (offene Ladenkasse)."""
from __future__ import annotations

import json
import logging
import math
import re
import sqlite3
import uuid
from contextlib import asynccontextmanager
from datetime import date as date_cls
from pathlib import Path
from typing import Any, Literal, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import database as db
from . import auth

logger = logging.getLogger("picokasse")

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
BACKUP_DIR = db.DATA_DIR / "backups"

# Stückelung in Cent (Zählprotokoll)
DENOM_CENTS = {"500": 50000, "200": 20000, "100": 10000, "50": 5000, "20": 2000, "10": 1000, "5": 500,
               "2": 200, "1": 100, "0.5": 50, "0.2": 20, "0.1": 10, "0.05": 5, "0.02": 2, "0.01": 1}

KINDS_MANUAL = ("Einnahme", "Ausgabe", "Wechselgeld / Anfangsbestand", "Einlage", "Entnahme")
KINDS_ALL = KINDS_MANUAL + ("Unbare Quittung", "Storno")
INFLOW_KINDS = ("Einnahme", "Einlage", "Wechselgeld / Anfangsbestand", "Unbare Quittung")
OUTFLOW_KINDS = ("Ausgabe", "Entnahme")
TAX_RATES = (0, 7, 19)
MAX_AMOUNT = 1_000_000.0
MAX_IMPORT_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_IMPORT_ROWS = 50_000

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ID_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,80}$")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    auth.init_auth()
    yield


app = FastAPI(title="PicoKasse", version="1.0.0", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.include_router(auth.router)


# --------------------------------------------------------------------------- Helfer
SMALL_AMOUNT_LIMIT = 250.0


def r2(value: Any) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(v):
        return 0.0
    return round(v + (1e-9 if v >= 0 else -1e-9), 2)


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


def check_date(value: str) -> str:
    if not isinstance(value, str) or not DATE_RE.match(value):
        raise ValueError("Datum muss im Format JJJJ-MM-TT angegeben werden.")
    try:
        date_cls.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("Ungültiges Datum.") from exc
    return value


def signed_amount(kind: str, amount: float) -> float:
    if kind in INFLOW_KINDS:
        return amount
    if kind in OUTFLOW_KINDS:
        return -amount
    if kind == "Storno":
        return amount  # Storno-Gegenbuchungen tragen ihr Vorzeichen selbst
    return 0.0


def cash_delta(kind: str, amount: float, is_cash: bool) -> float:
    return r2(signed_amount(kind, amount)) if is_cash else 0.0


def fail(status: int, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail=message)


# --------------------------------------------------------------------------- Modelle
class StrictModel(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)


class SettingsIn(StrictModel):
    company: str = Field("", max_length=200)
    street: str = Field("", max_length=200)
    zip: str = Field("", max_length=20)
    city: str = Field("", max_length=100)
    phone: str = Field("", max_length=60)
    email: str = Field("", max_length=200)
    taxId: str = Field("", max_length=60)
    openingBalance: float = Field(0, ge=-MAX_AMOUNT, le=MAX_AMOUNT)
    receiptPrefix: str = Field("", max_length=40)
    receiptNextNumber: int = Field(1, ge=1, le=99_999_999)
    isKleinunternehmer: bool = True


class ProductIn(StrictModel):
    sku: str = Field("", max_length=60)
    name: str = Field(..., min_length=1, max_length=200)
    price: float = Field(..., ge=0, le=MAX_AMOUNT)
    qty: float = Field(1, gt=0, le=100000)
    taxRate: int = 0

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Bezeichnung darf nicht leer sein.")
        return v

    @field_validator("taxRate")
    @classmethod
    def _tax(cls, v: int) -> int:
        if v not in TAX_RATES:
            raise ValueError("Steuersatz muss 0, 7 oder 19 sein.")
        return v


class ReceiptItemIn(StrictModel):
    productId: str = Field("", max_length=80)
    sku: str = Field("", max_length=60)
    desc: str = Field("", max_length=300)
    qty: float = Field(..., gt=0, le=100000)
    price: float = Field(..., ge=0, le=MAX_AMOUNT)
    taxRate: int = 0

    @field_validator("taxRate")
    @classmethod
    def _tax(cls, v: int) -> int:
        if v not in TAX_RATES:
            raise ValueError("Steuersatz muss 0, 7 oder 19 sein.")
        return v


class ReceiptIn(StrictModel):
    date: str
    items: list[ReceiptItemIn] = Field(..., min_length=1, max_length=100)
    paymentType: Literal["bar", "unbar"] = "bar"
    note: str = Field("", max_length=300)
    customer: str = Field("", max_length=500)
    alsoLedger: bool = True
    # Quittungsrabatt in Prozent; der Rabattbetrag wird ausschließlich serverseitig berechnet
    discountPercent: float = Field(0, ge=0, le=100)

    @field_validator("date")
    @classmethod
    def _date(cls, v: str) -> str:
        return check_date(v)


class CancelIn(StrictModel):
    reason: str = Field(..., min_length=3, max_length=500)

    @field_validator("reason")
    @classmethod
    def _reason(cls, v: str) -> str:
        v = v.strip()
        if len(v) < 3:
            raise ValueError("Bitte einen Stornogrund (mind. 3 Zeichen) angeben.")
        return v


class ReportIn(StrictModel):
    date: str
    counts: dict[str, int] = Field(default_factory=dict)
    startBalance: float = Field(0, ge=-MAX_AMOUNT, le=MAX_AMOUNT)
    expenses: float = Field(0, ge=0, le=MAX_AMOUNT)
    deposits: float = Field(0, ge=0, le=MAX_AMOUNT)
    withdrawals: float = Field(0, ge=0, le=MAX_AMOUNT)

    @field_validator("date")
    @classmethod
    def _date(cls, v: str) -> str:
        return check_date(v)

    @field_validator("counts")
    @classmethod
    def _counts(cls, v: dict[str, int]) -> dict[str, int]:
        for key, qty in v.items():
            if key not in DENOM_CENTS:
                raise ValueError(f"Unbekannte Stückelung: {key}")
            if qty < 0 or qty > 1_000_000:
                raise ValueError("Ungültige Stückzahl im Zählprotokoll.")
        return v


class LedgerIn(StrictModel):
    date: str
    docNo: str = Field("", max_length=60)
    kind: Literal["Einnahme", "Ausgabe", "Wechselgeld / Anfangsbestand", "Einlage", "Entnahme"]
    text: str = Field(..., min_length=1, max_length=500)
    amount: float = Field(..., gt=0, le=MAX_AMOUNT)

    @field_validator("date")
    @classmethod
    def _date(cls, v: str) -> str:
        return check_date(v)

    @field_validator("text")
    @classmethod
    def _text(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Buchungstext darf nicht leer sein.")
        return v


class ResetIn(StrictModel):
    confirm: bool = False


# --------------------------------------------------------------------------- Serialisierung
def settings_out(row: sqlite3.Row) -> dict:
    return {
        "company": row["company"], "street": row["street"], "zip": row["zip"], "city": row["city"],
        "phone": row["phone"], "email": row["email"], "taxId": row["tax_id"],
        "openingBalance": row["opening_balance"], "receiptPrefix": row["receipt_prefix"],
        "receiptNextNumber": row["receipt_next_number"], "isKleinunternehmer": bool(row["is_kleinunternehmer"]),
    }


def product_out(row: sqlite3.Row) -> dict:
    return {"id": row["id"], "sku": row["sku"], "name": row["name"], "price": row["price"],
            "qty": row["qty"], "taxRate": row["tax_rate"]}


def receipt_out(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"], "number": row["number"], "date": row["date"], "desc": row["desc"],
        "items": json.loads(row["items_json"] or "[]"), "gross": row["gross"], "net": row["net"],
        "vat": json.loads(row["vat_json"] or "{}"), "paymentType": row["payment_type"],
        "note": row["note"], "customer": row["customer"], "isKleinunternehmer": bool(row["is_kleinunternehmer"]),
        "status": row["status"], "cancelReason": row["cancel_reason"], "cancelledAt": row["cancelled_at"],
        "ledgerEntryId": row["ledger_entry_id"], "createdAt": row["created_at"],
        "seller": json.loads(row["seller_json"] or "{}"),
        "discountPercent": row["discount_percent"] or 0.0,
        "discountAmount": row["discount_amount"] or 0.0,
        "subtotalGross": r2((row["gross"] or 0) + (row["discount_amount"] or 0)),
    }


def ledger_out(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"], "date": row["date"], "docNo": row["doc_no"], "kind": row["kind"], "text": row["text"],
        "amount": row["amount"], "isCash": bool(row["is_cash"]),
        "isDailyReportTakings": bool(row["is_daily_report_takings"]), "refType": row["ref_type"],
        "refId": row["ref_id"], "status": row["status"], "cancelReason": row["cancel_reason"],
        "createdAt": row["created_at"],
    }


def report_out(row: sqlite3.Row) -> dict:
    return {
        "date": row["date"], "counts": json.loads(row["counts_json"] or "{}"), "endTotal": row["end_total"],
        "startBalance": row["start_balance"], "expenses": row["expenses"], "deposits": row["deposits"],
        "withdrawals": row["withdrawals"], "singleCashReceipts": row["single_cash_receipts"],
        "totalTakings": row["total_takings"], "remainingTakings": row["remaining_takings"],
        "updatedAt": row["updated_at"],
    }


def load_state(conn: sqlite3.Connection) -> dict:
    return {
        "settings": settings_out(conn.execute("SELECT * FROM settings WHERE id = 1").fetchone()),
        "products": [product_out(r) for r in conn.execute("SELECT * FROM products ORDER BY created_at DESC, rowid DESC")],
        "receipts": [receipt_out(r) for r in conn.execute("SELECT * FROM receipts ORDER BY created_at DESC, rowid DESC")],
        "dailyReports": [report_out(r) for r in conn.execute("SELECT * FROM daily_reports ORDER BY date DESC")],
        "ledgerEntries": [ledger_out(r) for r in conn.execute("SELECT * FROM ledger_entries ORDER BY date, created_at, rowid")],
    }


# --------------------------------------------------------------------------- Fachlogik
def to_cents(value: Any) -> int:
    return int(round(r2(value) * 100))


def allocate_cents(total: int, weights: list[int]) -> list[int]:
    """Verteilt `total` Cent proportional auf `weights` (kaufmännisch gerundet).

    Eine Rundungsdifferenz geht deterministisch an die größte Gruppe (bei Gleichstand die erste),
    damit die Summe der Anteile exakt `total` ergibt. Die Formel ist 1:1 im Frontend gespiegelt.
    """
    wsum = sum(weights)
    if total == 0 or wsum <= 0:
        return [0] * len(weights)
    shares = [int(math.floor(total * w / wsum + 0.5)) for w in weights]
    diff = total - sum(shares)
    if diff:
        idx = max(range(len(weights)), key=lambda i: weights[i])
        shares[idx] += diff
    return shares


def normalize_discount(value: Any) -> float:
    return max(0.0, min(100.0, r2(value)))


def compute_receipt(items: list[dict], is_ku: bool, discount_percent: float = 0.0) -> dict:
    """Summen einer Quittung (Single Source of Truth).

    Ohne Rabatt: Netto/USt zeilenweise (unverändertes Altverhalten).
    Mit Rabatt: Rabatt = Zwischensumme × Prozent (Cent-genau), anteilig je Steuersatz-Gruppe
    abgezogen; Netto/USt je Gruppe aus dem rabattierten Brutto, sodass net + Σ USt == gross.
    """
    pct = normalize_discount(discount_percent)
    gross_total = net_total = 0.0
    vat: dict[str, float] = {}
    groups: dict[int, int] = {}  # Steuersatz -> Brutto in Cent (vor Rabatt)
    out_items = []
    for it in items:
        qty = float(it["qty"])
        price = r2(it["price"])
        line_gross = r2(qty * price)
        rate = 0 if is_ku else int(it.get("taxRate", 0))
        line_net = r2(line_gross / (1 + rate / 100)) if rate > 0 else line_gross
        gross_total = r2(gross_total + line_gross)
        net_total = r2(net_total + line_net)
        if rate > 0:
            vat[str(rate)] = r2(vat.get(str(rate), 0) + (line_gross - line_net))
        groups[rate] = groups.get(rate, 0) + to_cents(line_gross)
        out_items.append({
            "productId": it.get("productId", ""), "sku": it.get("sku", ""),
            "desc": (it.get("desc") or "").strip() or "Position",
            "qty": qty, "price": price, "taxRate": rate, "lineGross": line_gross,
        })
    result = {"items": out_items, "gross": gross_total, "net": net_total, "vat": vat,
              "subtotalGross": gross_total, "discountPercent": 0.0, "discountAmount": 0.0}
    if pct <= 0:
        return result

    sub_c = to_cents(gross_total)
    disc_c = int(math.floor(sub_c * pct / 100 + 0.5))
    rates = sorted(groups, reverse=True)
    shares = allocate_cents(disc_c, [groups[r] for r in rates])
    net_c = 0
    vat = {}
    for rate, share in zip(rates, shares):
        g = groups[rate] - share
        n = int(math.floor(g / (1 + rate / 100) + 0.5)) if rate > 0 else g
        if rate > 0:
            vat[str(rate)] = r2((g - n) / 100)
        net_c += n
    result.update({
        "gross": r2((sub_c - disc_c) / 100), "net": r2(net_c / 100), "vat": vat,
        "discountPercent": pct, "discountAmount": r2(disc_c / 100),
    })
    return result


def summarize_items(items: list[dict]) -> str:
    return ", ".join(f"{it['qty']:g}× {it['desc']}" if it["qty"] != 1 else it["desc"] for it in items)


def cancel_ledger_row(conn: sqlite3.Connection, entry: sqlite3.Row, reason: str) -> str:
    """GoBD: Original bleibt erhalten (status=cancelled), Gegenbuchung ST-… gleicht den Saldo aus."""
    storno_amount = r2(-signed_amount(entry["kind"], entry["amount"]))
    storno_id = new_id("st")
    conn.execute(
        "INSERT INTO ledger_entries (id,date,doc_no,kind,text,amount,is_cash,is_daily_report_takings,ref_type,ref_id,status,created_at) "
        "VALUES (?,?,?,?,?,?,?,0,'storno',?,'active',?)",
        (storno_id, entry["date"], f"ST-{entry['doc_no']}", "Storno",
         f"Storno zu {entry['doc_no']} ({entry['kind']}): {reason}", storno_amount, entry["is_cash"],
         entry["id"], db.now_iso()),
    )
    conn.execute("UPDATE ledger_entries SET status='cancelled', cancel_reason=? WHERE id=?", (reason, entry["id"]))
    return storno_id


def cancel_receipt_row(conn: sqlite3.Connection, rec: sqlite3.Row, reason: str) -> None:
    conn.execute("UPDATE receipts SET status='cancelled', cancel_reason=?, cancelled_at=? WHERE id=?",
                 (reason, db.now_iso(), rec["id"]))
    if rec["ledger_entry_id"]:
        entry = conn.execute("SELECT * FROM ledger_entries WHERE id=?", (rec["ledger_entry_id"],)).fetchone()
        if entry and entry["status"] == "active":
            cancel_ledger_row(conn, entry, f"Quittung {rec['number']} storniert – {reason}")


def report_context(conn: sqlite3.Connection, day: str) -> dict:
    """Anfangsbestand & Tagesbewegungen (ohne Tageslosungs-Buchung) für das Zählprotokoll."""
    opening = conn.execute("SELECT opening_balance FROM settings WHERE id=1").fetchone()[0]
    start = r2(opening)
    for row in conn.execute("SELECT kind, amount, is_cash FROM ledger_entries WHERE date < ?", (day,)):
        start = r2(start + cash_delta(row["kind"], row["amount"], bool(row["is_cash"])))

    expenses = deposits = withdrawals = single = 0.0
    rows = conn.execute(
        "SELECT s.kind, s.amount, o.kind AS okind, o.is_daily_report_takings AS otl "
        "FROM ledger_entries s LEFT JOIN ledger_entries o ON o.id = s.ref_id AND s.kind = 'Storno' "
        "WHERE s.date = ? AND s.is_cash = 1 AND s.is_daily_report_takings = 0",
        (day,),
    ).fetchall()
    for row in rows:
        kind, amount = row["kind"], row["amount"]
        if kind == "Storno":
            if row["otl"] or not row["okind"]:
                continue  # Storno einer Tageslosungs-Buchung zählt nicht zu den Einzelbuchungen
            kind = row["okind"]
            # Gegenbuchung verringert den ursprünglichen Posten (Ausgabe/Entnahme: amount > 0 => Posten sinkt)
            delta = -amount if kind in OUTFLOW_KINDS else amount
        else:
            delta = amount
        if kind == "Ausgabe":
            expenses += delta
        elif kind in ("Einlage", "Wechselgeld / Anfangsbestand"):
            deposits += delta
        elif kind == "Entnahme":
            withdrawals += delta
        elif kind == "Einnahme":
            single += delta
    return {
        "date": day, "startBalance": start, "expenses": r2(expenses), "deposits": r2(deposits),
        "withdrawals": r2(withdrawals), "singleCashReceipts": r2(single),
    }


def snapshot_backup(conn: sqlite3.Connection, reason: str) -> None:
    """Sicherheitskopie vor Import/Reset als JSON-Datei im Datenvolume."""
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    stamp = db.now_iso()[:19].replace(":", "").replace("-", "").replace("T", "-")
    path = BACKUP_DIR / f"kasse-{stamp}-{reason}.json"
    path.write_text(json.dumps(load_state(conn), ensure_ascii=False, indent=1), encoding="utf-8")
    for old in sorted(BACKUP_DIR.glob("kasse-*.json"))[:-30]:
        old.unlink(missing_ok=True)


# --------------------------------------------------------------------------- Fehlerbehandlung
@app.exception_handler(RequestValidationError)
async def validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    err = exc.errors()[0] if exc.errors() else {}
    loc = ".".join(str(p) for p in err.get("loc", []) if p != "body")
    msg = str(err.get("msg", "Ungültige Eingabe")).replace("Value error, ", "")
    return JSONResponse(status_code=422, content={"detail": f"{loc}: {msg}" if loc else msg})


@app.exception_handler(sqlite3.Error)
async def sqlite_handler(_: Request, exc: sqlite3.Error) -> JSONResponse:
    logger.exception("SQLite error during request handling: %s", exc)
    return JSONResponse(status_code=500, content={"detail": "Interner Datenbankfehler."})


CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'self'; "
    "form-action 'self'"
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    # CSRF-Schutz für schreibende API-Aufrufe
    if request.url.path.startswith("/api/") and request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if sec_fetch_site == "cross-site":
            return JSONResponse(status_code=403, content={"detail": "Cross-Site-Anfrage blockiert."})
        origin = request.headers.get("origin")
        if origin is not None:
            expected_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip().lower()
            origin_host = urlparse(origin).netloc.lower()
            if not origin_host or not expected_host or origin_host != expected_host:
                return JSONResponse(status_code=403, content={"detail": "Ungültiger Origin-Header."})

    # Authentifizierung erzwingen, sobald AUTH_ENABLED aktiv ist (z. B. Live-Betrieb)
    if auth.AUTH_ENABLED:
        p = request.url.path
        if p not in ("/api/health", "/login", "/logout", "/api/auth/login") and not p.startswith("/static/"):
            if not auth.get_current_user(request):
                if p.startswith("/api/"):
                    return JSONResponse(status_code=401, content={"detail": "Nicht angemeldet."})
                return RedirectResponse(url="/login", status_code=302)

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", CSP_POLICY)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# --------------------------------------------------------------------------- API
@app.get("/api/health")
def health() -> dict:
    try:
        with db.reader() as conn:
            conn.execute("SELECT 1").fetchone()
    except sqlite3.Error as exc:
        logger.exception("Healthcheck SQLite error: %s", exc)
        raise fail(503, "Datenbank nicht erreichbar.")
    return {"status": "ok"}


@app.get("/api/state")
def get_state() -> dict:
    with db.reader() as conn:
        return load_state(conn)


@app.put("/api/settings")
def put_settings(body: SettingsIn) -> dict:
    with db.transaction() as conn:
        prefix = body.receiptPrefix.strip() or f"Q-{db.today_iso()[:4]}-"
        conn.execute(
            "UPDATE settings SET company=?, street=?, zip=?, city=?, phone=?, email=?, tax_id=?, opening_balance=?, "
            "receipt_prefix=?, receipt_next_number=?, is_kleinunternehmer=?, updated_at=? WHERE id=1",
            (body.company.strip(), body.street.strip(), body.zip.strip(), body.city.strip(), body.phone.strip(),
             body.email.strip(), body.taxId.strip(), r2(body.openingBalance), prefix, body.receiptNextNumber,
             int(body.isKleinunternehmer), db.now_iso()),
        )
        return {"settings": settings_out(conn.execute("SELECT * FROM settings WHERE id=1").fetchone())}


@app.post("/api/products", status_code=201)
def create_product(body: ProductIn) -> dict:
    pid = new_id("prod")
    with db.transaction() as conn:
        conn.execute("INSERT INTO products (id,sku,name,price,qty,tax_rate,created_at) VALUES (?,?,?,?,?,?,?)",
                     (pid, body.sku.strip(), body.name, r2(body.price), body.qty, body.taxRate, db.now_iso()))
        return product_out(conn.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone())


@app.put("/api/products/{pid}")
def update_product(pid: str, body: ProductIn) -> dict:
    with db.transaction() as conn:
        cur = conn.execute("UPDATE products SET sku=?, name=?, price=?, qty=?, tax_rate=? WHERE id=?",
                           (body.sku.strip(), body.name, r2(body.price), body.qty, body.taxRate, pid))
        if cur.rowcount == 0:
            raise fail(404, "Produkt nicht gefunden.")
        return product_out(conn.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone())


@app.delete("/api/products/{pid}")
def delete_product(pid: str) -> dict:
    with db.transaction() as conn:
        if conn.execute("DELETE FROM products WHERE id=?", (pid,)).rowcount == 0:
            raise fail(404, "Produkt nicht gefunden.")
    return {"ok": True}


@app.post("/api/receipts", status_code=201)
def create_receipt(body: ReceiptIn) -> dict:
    with db.transaction() as conn:
        st = conn.execute("SELECT * FROM settings WHERE id=1").fetchone()
        is_ku = bool(st["is_kleinunternehmer"])
        missing = [lbl for key, lbl in (("company", "Firmenname"), ("street", "Straße"), ("zip", "PLZ"), ("city", "Ort"))
                   if not (st[key] or "").strip()]
        if missing:
            raise fail(422, "Bitte zuerst die Stammdaten (Tab 5) ergänzen: " + ", ".join(missing) + ".")
        calc = compute_receipt([i.model_dump() for i in body.items], is_ku, body.discountPercent)
        if calc["gross"] > SMALL_AMOUNT_LIMIT and not body.customer.strip():
            raise fail(422, "Bei Quittungen über 250,00 € ist der Leistungsempfänger (Name/Anschrift) Pflicht (§ 14 Abs. 4 UStG).")
        seller = {k: st[c] for k, c in (("company", "company"), ("street", "street"), ("zip", "zip"), ("city", "city"),
                                         ("phone", "phone"), ("email", "email"), ("taxId", "tax_id"))}
        if calc["gross"] <= 0:
            raise fail(422, "Der Gesamtbetrag muss größer als 0,00 € sein.")
        if calc["gross"] > MAX_AMOUNT:
            raise fail(422, "Der Gesamtbetrag ist zu hoch.")

        # Nummernkreis atomar innerhalb der Transaktion hochzählen (Kollisionen überspringen)
        prefix = st["receipt_prefix"] or f"Q-{body.date[:4]}-"
        n = int(st["receipt_next_number"])
        while True:
            number = f"{prefix}{n:03d}"
            if not conn.execute("SELECT 1 FROM receipts WHERE number=?", (number,)).fetchone():
                break
            n += 1
        conn.execute("UPDATE settings SET receipt_next_number=?, updated_at=? WHERE id=1", (n + 1, db.now_iso()))

        rid = new_id("rec")
        desc = summarize_items(calc["items"])
        pct_de = f"{calc['discountPercent']:g}".replace(".", ",")
        discount_note = f" abzgl. {pct_de} % Rabatt" if calc["discountAmount"] > 0 else ""
        now = db.now_iso()
        ledger_id: Optional[str] = None
        if body.alsoLedger:
            ledger_id = new_id("led")
            is_cash = body.paymentType == "bar"
            conn.execute(
                "INSERT INTO ledger_entries (id,date,doc_no,kind,text,amount,is_cash,is_daily_report_takings,ref_type,ref_id,status,created_at) "
                "VALUES (?,?,?,?,?,?,?,0,'receipt',?,'active',?)",
                (ledger_id, body.date, number, "Einnahme" if is_cash else "Unbare Quittung",
                 (f"Quittung {number}: {desc}{discount_note}"
                  + (f" ({body.customer.strip()})" if body.customer.strip() else ""))[:500],
                 calc["gross"], int(is_cash), rid, now),
            )
        conn.execute(
            "INSERT INTO receipts (id,number,date,desc,items_json,gross,net,vat_json,payment_type,note,customer,"
            "is_kleinunternehmer,status,ledger_entry_id,created_at,seller_json,discount_percent,discount_amount) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'active',?,?,?,?,?)",
            (rid, number, body.date, desc, json.dumps(calc["items"], ensure_ascii=False), calc["gross"], calc["net"],
             json.dumps(calc["vat"]), body.paymentType, body.note.strip(), body.customer.strip(), int(is_ku),
             ledger_id, now, json.dumps(seller, ensure_ascii=False), calc["discountPercent"], calc["discountAmount"]),
        )
        return receipt_out(conn.execute("SELECT * FROM receipts WHERE id=?", (rid,)).fetchone())


@app.post("/api/receipts/{rid}/cancel")
def cancel_receipt(rid: str, body: CancelIn) -> dict:
    with db.transaction() as conn:
        rec = conn.execute("SELECT * FROM receipts WHERE id=?", (rid,)).fetchone()
        if not rec:
            raise fail(404, "Quittung nicht gefunden.")
        if rec["status"] == "cancelled":
            raise fail(409, "Quittung ist bereits storniert.")
        cancel_receipt_row(conn, rec, body.reason)
        return receipt_out(conn.execute("SELECT * FROM receipts WHERE id=?", (rid,)).fetchone())


@app.get("/api/reports/context/{day}")
def get_report_context(day: str) -> dict:
    try:
        check_date(day)
    except ValueError as exc:
        raise fail(422, str(exc))
    with db.reader() as conn:
        return report_context(conn, day)


@app.post("/api/reports")
def save_report(body: ReportIn) -> dict:
    cents = sum(DENOM_CENTS[k] * q for k, q in body.counts.items())
    end_total = r2(cents / 100)
    with db.transaction() as conn:
        ctx = report_context(conn, body.date)
        single = ctx["singleCashReceipts"]
        start, exp, dep, wit = r2(body.startBalance), r2(body.expenses), r2(body.deposits), r2(body.withdrawals)
        total = r2(end_total - start + exp - dep + wit)
        remaining = r2(total - single)
        if remaining < 0:
            raise fail(422, f"Die noch zu buchende Rest-Tageslosung ist negativ ({remaining:.2f} €). "
                            "Bitte Zählprotokoll, Anfangsbestand und einzeln gebuchte Quittungen prüfen.")

        counts = {k: q for k, q in body.counts.items() if q > 0}
        now = db.now_iso()
        conn.execute(
            "INSERT INTO daily_reports (date,counts_json,end_total,start_balance,expenses,deposits,withdrawals,"
            "single_cash_receipts,total_takings,remaining_takings,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(date) DO UPDATE SET counts_json=excluded.counts_json, end_total=excluded.end_total, "
            "start_balance=excluded.start_balance, expenses=excluded.expenses, deposits=excluded.deposits, "
            "withdrawals=excluded.withdrawals, single_cash_receipts=excluded.single_cash_receipts, "
            "total_takings=excluded.total_takings, remaining_takings=excluded.remaining_takings, updated_at=excluded.updated_at",
            (body.date, json.dumps(counts), end_total, start, exp, dep, wit, single, total, remaining, now),
        )

        # Tageslosungs-Buchung TL-YYYYMMDD: bei Änderung per Storno + Neubuchung (nachvollziehbar)
        existing = conn.execute(
            "SELECT * FROM ledger_entries WHERE date=? AND is_daily_report_takings=1 AND status='active'", (body.date,)
        ).fetchone()
        if existing and abs(existing["amount"] - remaining) < 0.005:
            pass
        else:
            if existing:
                cancel_ledger_row(conn, existing, "Kassenbericht neu erfasst")
            if remaining > 0:
                conn.execute(
                    "INSERT INTO ledger_entries (id,date,doc_no,kind,text,amount,is_cash,is_daily_report_takings,"
                    "ref_type,ref_id,status,created_at) VALUES (?,?,?,?,?,?,1,1,'report',?,'active',?)",
                    (new_id("takings"), body.date, f"TL-{body.date.replace('-', '')}", "Einnahme",
                     f"Rest-Tageslosung Bar laut Zählprotokoll ({body.date[8:]}.{body.date[5:7]}.{body.date[:4]})"
                     + (f", davon {single:.2f} € bereits einzeln gebucht".replace(".", ",") if single > 0 else ""),
                     remaining, body.date, now),
                )
        return report_out(conn.execute("SELECT * FROM daily_reports WHERE date=?", (body.date,)).fetchone())


@app.post("/api/ledger", status_code=201)
def create_ledger(body: LedgerIn) -> dict:
    with db.transaction() as conn:
        count = conn.execute("SELECT COUNT(*) FROM ledger_entries").fetchone()[0]
        doc_no = body.docNo.strip() or f"K-{body.date[:4]}-{count + 1:03d}"
        eid = new_id("led")
        conn.execute(
            "INSERT INTO ledger_entries (id,date,doc_no,kind,text,amount,is_cash,is_daily_report_takings,ref_type,"
            "status,created_at) VALUES (?,?,?,?,?,?,1,0,'manual','active',?)",
            (eid, body.date, doc_no, body.kind, body.text, r2(body.amount), db.now_iso()),
        )
        return ledger_out(conn.execute("SELECT * FROM ledger_entries WHERE id=?", (eid,)).fetchone())


@app.post("/api/ledger/{eid}/cancel")
def cancel_ledger(eid: str, body: CancelIn) -> dict:
    with db.transaction() as conn:
        entry = conn.execute("SELECT * FROM ledger_entries WHERE id=?", (eid,)).fetchone()
        if not entry:
            raise fail(404, "Buchung nicht gefunden.")
        if entry["kind"] == "Storno":
            raise fail(422, "Storno-Gegenbuchungen können nicht erneut storniert werden.")
        if entry["status"] == "cancelled":
            raise fail(409, "Buchung ist bereits storniert.")
        rec = None
        if entry["ref_type"] == "receipt" and entry["ref_id"]:
            rec = conn.execute("SELECT * FROM receipts WHERE id=? AND status='active'", (entry["ref_id"],)).fetchone()
        if rec:
            cancel_receipt_row(conn, rec, body.reason)  # storniert Quittung + zugehörige Buchung
        else:
            cancel_ledger_row(conn, entry, body.reason)
        return ledger_out(conn.execute("SELECT * FROM ledger_entries WHERE id=?", (eid,)).fetchone())


# --------------------------------------------------------------------------- Backup / Import / Reset
def _str(v: Any, n: int) -> str:
    return ("" if v is None else str(v))[:n]


def _num(v: Any, default: float = 0.0, lo: float = -MAX_AMOUNT, hi: float = MAX_AMOUNT) -> float:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(f):
        return default
    return max(lo, min(hi, f))


def _seller_snapshot(v: Any) -> dict:
    v = v if isinstance(v, dict) else {}
    return {k: _str(v.get(k), 200) for k in ("company", "street", "zip", "city", "phone", "email", "taxId")}


def _ts(now: str, i: int) -> str:
    """Eindeutiger, aufsteigender created_at-Zeitstempel für importierte Datensätze."""
    return f"{now[:20]}{i:06d}{now[26:]}"


def _ident(v: Any, prefix: str, used: set[str]) -> str:
    ident = v if isinstance(v, str) and ID_RE.match(v) else new_id(prefix)
    while ident in used:
        ident = new_id(prefix)
    used.add(ident)
    return ident


def _valid_date(v: Any) -> Optional[str]:
    try:
        return check_date(v)
    except (ValueError, TypeError):
        return None


def import_state(conn: sqlite3.Connection, data: dict) -> dict:
    """Ersetzt den kompletten Datenbestand (neues Backup-Format und altes localStorage-Format)."""
    snapshot_backup(conn, "vor-import")
    year = db.today_iso()[:4]
    s = data.get("settings") if isinstance(data.get("settings"), dict) else {}
    is_ku = bool(s.get("isKleinunternehmer", True))

    for table in ("receipts", "ledger_entries", "daily_reports", "products"):
        conn.execute(f"DELETE FROM {table}")
    conn.execute("DELETE FROM settings")
    conn.execute(
        "INSERT INTO settings (id,company,street,zip,city,phone,email,tax_id,opening_balance,receipt_prefix,"
        "receipt_next_number,is_kleinunternehmer,updated_at) VALUES (1,?,?,?,?,?,?,?,?,?,?,?,?)",
        (_str(s.get("company"), 200), _str(s.get("street"), 200), _str(s.get("zip"), 20), _str(s.get("city"), 100),
         _str(s.get("phone"), 60), _str(s.get("email"), 200), _str(s.get("taxId"), 60),
         r2(_num(s.get("openingBalance"))), _str(s.get("receiptPrefix"), 40) or f"Q-{year}-",
         max(1, min(99_999_999, int(_num(s.get("receiptNextNumber"), 1, 1, 99_999_999)))), int(is_ku), db.now_iso()),
    )

    now = db.now_iso()
    # Produkte
    if isinstance(data.get("products"), list):
        used: set[str] = set()
        for p in data["products"][:MAX_IMPORT_ROWS]:
            if not isinstance(p, dict) or not _str(p.get("name"), 200).strip():
                continue
            tax = int(_num(p.get("taxRate"), 0, 0, 100)) if int(_num(p.get("taxRate"), 0, 0, 100)) in TAX_RATES else 0
            qty = _num(p.get("qty"), 1.0, 0.01, 100_000.0)
            conn.execute("INSERT INTO products (id,sku,name,price,qty,tax_rate,created_at) VALUES (?,?,?,?,?,?,?)",
                         (_ident(p.get("id"), "prod", used), _str(p.get("sku"), 60), _str(p.get("name"), 200).strip(),
                          r2(_num(p.get("price"), 0.0, 0.0, MAX_AMOUNT)), qty, tax, now))
    else:
        for pid, sku, name, price, qty, tax in db.DEFAULT_PRODUCTS:
            conn.execute("INSERT INTO products (id,sku,name,price,qty,tax_rate,created_at) VALUES (?,?,?,?,?,?,?)",
                         (pid, sku, name, price, qty, tax, now))

    # Kassenbuch
    used_led: set[str] = set()
    led_by_doc: dict[str, str] = {}
    led_ids: dict[Any, str] = {}
    entries = [e for e in data.get("ledgerEntries", [])[:MAX_IMPORT_ROWS] if isinstance(e, dict)] if isinstance(data.get("ledgerEntries"), list) else []
    for i, e in enumerate(entries):
        day, kind = _valid_date(e.get("date")), e.get("kind")
        if not day or kind not in KINDS_ALL:
            continue
        eid = _ident(e.get("id"), "led", used_led)
        if isinstance(e.get("id"), str):
            led_ids[e["id"]] = eid
        amount = r2(_num(e.get("amount")))
        if kind != "Storno":
            amount = abs(amount)
        is_cash = bool(e.get("isCash", kind != "Unbare Quittung")) and kind != "Unbare Quittung"
        is_tl = bool(e.get("isDailyReportTakings"))
        ref_type = e.get("refType") if e.get("refType") in ("manual", "receipt", "report", "storno") else ("report" if is_tl else "manual")
        ref_id = _str(e.get("refId"), 80) if isinstance(e.get("refId"), str) else None
        status = "cancelled" if e.get("status") == "cancelled" else "active"
        conn.execute(
            "INSERT INTO ledger_entries (id,date,doc_no,kind,text,amount,is_cash,is_daily_report_takings,ref_type,"
            "ref_id,status,cancel_reason,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (eid, day, _str(e.get("docNo"), 60) or f"K-{i + 1}", kind, _str(e.get("text"), 500), amount, int(is_cash),
             int(is_tl), ref_type, ref_id, status,
             _str(e.get("cancelReason"), 500) or None, _ts(now, i)),
        )
        if kind in ("Einnahme", "Unbare Quittung"):
            led_by_doc.setdefault(_str(e.get("docNo"), 60), eid)

    # Quittungen
    used_rec: set[str] = set()
    numbers: set[str] = set()
    receipts = [r for r in data.get("receipts", [])[:MAX_IMPORT_ROWS] if isinstance(r, dict)] if isinstance(data.get("receipts"), list) else []
    for i, r in enumerate(reversed(receipts)):  # älteste zuerst, damit created_at passt
        day = _valid_date(r.get("date"))
        if not day:
            continue
        raw_items = r.get("items")[:100] if isinstance(r.get("items"), list) and r.get("items") else [
            {"desc": r.get("desc", "Position"), "qty": 1, "price": _num(r.get("gross"), 0.0, 0.0, MAX_AMOUNT), "taxRate": 0}]
        items = []
        for it in raw_items:
            if not isinstance(it, dict):
                continue
            rate = int(_num(it.get("taxRate"), 0, 0, 100))
            items.append({"productId": _str(it.get("productId"), 80), "sku": _str(it.get("sku"), 60),
                          "desc": _str(it.get("desc"), 300), "qty": _num(it.get("qty"), 1.0, 0.0, 100_000.0),
                          "price": r2(_num(it.get("price"), 0.0, 0.0, MAX_AMOUNT)), "taxRate": rate if rate in TAX_RATES else 0})
        if not items:
            continue
        rec_ku = bool(r.get("isKleinunternehmer", is_ku))
        calc = compute_receipt(items, rec_ku, _num(r.get("discountPercent"), 0.0, 0.0, 100.0))
        base_number = _str(r.get("number"), 60) or f"IMP-{i + 1:03d}"
        number = base_number
        suffix = 2
        while number in numbers:
            number = f"{base_number[:50]}-{suffix}"
            suffix += 1
        numbers.add(number)
        rid = _ident(r.get("id"), "rec", used_rec)
        raw_led_ref = r.get("ledgerEntryId")
        led_id = (led_ids.get(raw_led_ref) if isinstance(raw_led_ref, str) else None) or led_by_doc.get(number)
        status = "cancelled" if r.get("status") == "cancelled" else "active"
        conn.execute(
            "INSERT INTO receipts (id,number,date,desc,items_json,gross,net,vat_json,payment_type,note,customer,"
            "is_kleinunternehmer,status,cancel_reason,cancelled_at,ledger_entry_id,created_at,seller_json,"
            "discount_percent,discount_amount) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rid, number, day, _str(r.get("desc"), 1000) or summarize_items(calc["items"]),
             json.dumps(calc["items"], ensure_ascii=False), calc["gross"], calc["net"], json.dumps(calc["vat"]),
             "unbar" if (r.get("paymentType") or r.get("payment_type")) == "unbar" else "bar",
             _str(r.get("note"), 300), _str(r.get("customer"), 500), int(rec_ku), status,
             _str(r.get("cancelReason"), 500) or None, _str(r.get("cancelledAt"), 40) or None, led_id,
             _ts(now, i), json.dumps(_seller_snapshot(r.get("seller")), ensure_ascii=False),
             calc["discountPercent"], calc["discountAmount"]),
        )
        if led_id:
            conn.execute("UPDATE ledger_entries SET ref_type='receipt', ref_id=? WHERE id=? AND ref_type='manual'", (rid, led_id))

    # Kassenberichte
    reports = [r for r in data.get("dailyReports", [])[:MAX_IMPORT_ROWS] if isinstance(r, dict)] if isinstance(data.get("dailyReports"), list) else []
    for r in reports:
        day = _valid_date(r.get("date"))
        if not day:
            continue
        counts_raw = r.get("counts") if isinstance(r.get("counts"), dict) else {}
        counts = {}
        for k, q in counts_raw.items():
            key_num = _num(k, -1.0, -1.0, 1000.0)
            key = str(float(k)).rstrip("0").rstrip(".") if key_num >= 0 else None
            qty_int = int(_num(q, 0, 0, 1_000_000))
            if key in DENOM_CENTS and qty_int > 0:
                counts[key] = qty_int
        total = r2(_num(r.get("totalTakings", r.get("takings"))))
        single = r2(_num(r.get("singleCashReceipts")))
        remaining = r2(_num(r.get("remainingTakings"), total - single))
        conn.execute(
            "INSERT OR REPLACE INTO daily_reports (date,counts_json,end_total,start_balance,expenses,deposits,"
            "withdrawals,single_cash_receipts,total_takings,remaining_takings,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (day, json.dumps(counts), r2(_num(r.get("endTotal"))), r2(_num(r.get("startBalance"))),
             r2(_num(r.get("expenses"))), r2(_num(r.get("deposits"))), r2(_num(r.get("withdrawals"))),
             single, total, remaining, now),
        )
    return load_state(conn)


@app.get("/api/backup/export")
def backup_export() -> Response:
    with db.reader() as conn:
        payload = {"app": "PicoKasse", "version": 2, "exportedAt": db.now_iso(), **load_state(conn)}
    return Response(
        content=json.dumps(payload, ensure_ascii=False, indent=2), media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="Kassenbuch_Backup_{db.today_iso()}.json"'},
    )


def _reject_nonfinite(constant: str) -> Any:
    raise ValueError(f"Ungültige JSON-Konstante: {constant}")


@app.post("/api/backup/import")
async def backup_import(request: Request) -> dict:
    ctype = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
    if ctype != "application/json":
        raise fail(415, "Content-Type muss application/json sein.")
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_IMPORT_BYTES:
                raise fail(413, "Import-Datei überschreitet das Limit von 10 MB.")
        except ValueError:
            raise fail(400, "Ungültiger Content-Length-Header.")
    chunks: list[bytes] = []
    total_bytes = 0
    async for chunk in request.stream():
        total_bytes += len(chunk)
        if total_bytes > MAX_IMPORT_BYTES:
            raise fail(413, "Import-Datei überschreitet das Limit von 10 MB.")
        chunks.append(chunk)
    try:
        data = json.loads(b"".join(chunks).decode("utf-8"), parse_constant=_reject_nonfinite)
    except Exception:
        raise fail(422, "Ungültige JSON-Datei.")
    if not isinstance(data, dict) or not any(k in data for k in ("settings", "ledgerEntries", "receipts", "products", "dailyReports")):
        raise fail(422, "Die Datei enthält keine Kassenbuch-Daten.")
    with db.transaction() as conn:
        return import_state(conn, data)


@app.post("/api/backup/reset")
def backup_reset(body: ResetIn) -> dict:
    if not body.confirm:
        raise fail(422, "Zurücksetzen muss bestätigt werden (confirm=true).")
    with db.transaction() as conn:
        snapshot_backup(conn, "vor-reset")
        for table in ("receipts", "ledger_entries", "daily_reports", "products", "settings"):
            conn.execute(f"DELETE FROM {table}")
        db.seed_defaults(conn)
        return load_state(conn)


# --------------------------------------------------------------------------- Frontend
@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html", headers={"Cache-Control": "no-cache"})


app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")
