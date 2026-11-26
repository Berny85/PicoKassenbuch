# PicoKasse – Kassenbuch, Kassenbericht & Quittungen (offene Ladenkasse)

Containerisierte Web-App (FastAPI + SQLite) für eine offene Ladenkasse nach § 146 AO / GoBD.
Alle Daten liegen persistent in einer SQLite-Datenbank (`data/kasse.db`, WAL-Modus) – kein `localStorage` mehr.

- Quittungen (4×6-Zoll-Thermodruck), Produktkatalog, Kassenbericht/Zählprotokoll (DIN A4), Kassenbuch, Stammdaten
- § 19 UStG (Kleinunternehmer) standardmäßig aktiv
- Doppelbuchungsschutz im Kassenbericht: bereits einzeln gebuchte Bar-Quittungen werden von der Tageslosung abgezogen, gebucht wird nur die Rest-Tageslosung
- GoBD-Storno statt Löschen: Original bleibt als `STORNIERT` erhalten, Gegenbuchung `ST-…` gleicht den Saldo aus
- Quittungsnummern werden serverseitig atomar vergeben; Archiv-Quittungen öffnen im Ansichts-/Nachdruck-Modus
- Einmalige Übernahme alter Browser-Daten (`offene_ladenkasse_app_v3`) per Banner-Klick
- Tailwind und Inter werden lokal ausgeliefert (`frontend/vendor`), keine externen CDN-Aufrufe

## Betrieb

```bash
cp .env.example .env      # PICO_PORT=8089, APP_UID=1001 (UID des Host-Users für ./data)
docker compose up -d --build
curl -i http://127.0.0.1:8089/api/health
```

- Port strikt `127.0.0.1:8089` -> Container `picokasse-app:8080` (Docker umgeht ufw, nie `0.0.0.0`)
- Öffentlich über Caddy + PicoHub-SSO: `https://kasse.dev.picobellu.de`
- Daten: `./data/kasse.db`; vor Import/Reset entstehen automatisch JSON-Sicherungen in `./data/backups/`
- Backup extern: `curl http://127.0.0.1:8089/api/backup/export > backup.json`

## API

`GET /api/health` · `GET /api/state` · `PUT /api/settings` · `POST|PUT|DELETE /api/products[/{id}]` ·
`POST /api/receipts` · `POST /api/receipts/{id}/cancel` · `GET /api/reports/context/{datum}` · `POST /api/reports` ·
`POST /api/ledger` · `POST /api/ledger/{id}/cancel` · `GET /api/backup/export` · `POST /api/backup/import` · `POST /api/backup/reset`

## Struktur

```
backend/app/{main,database}.py   FastAPI + SQLite
frontend/index.html              Single-Page-Frontend (fetch gegen /api)
frontend/vendor/                 Tailwind + Inter (lokal)
data/                            SQLite-Volume (nicht im Git)
```
