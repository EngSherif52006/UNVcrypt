## 🔗 Live Demo

https://frames-subscriptions-biz-operation.trycloudflare.com
#> الموقع شغّال من لابتوب صاحب المشروع. لو اللينك مش شغال يبقى الجهاز مقفول
# UniCrypt - Secure University Chat + Encryption Lab

A web platform where students and professors chat in real time (text + voice), and an educational
**Encryption Laboratory** for the algorithms of a Data Encryption course.

* **Backend:** Python 3.11+, FastAPI, WebSockets, SQLAlchemy 2, Alembic, PostgreSQL (SQLite for dev)
* **Frontend:** HTML5, CSS3, JavaScript, Bootstrap 5 (English + Arabic RTL, light/dark)
* **Crypto:** Argon2id (passwords), AES-256-GCM (chat + voice), ECDH P-256 + HKDF (E2E keys), PyCryptodome (DES),
  Caesar / Hill / Vigenere / Playfair / Rail Fence implemented from scratch

> **ملخص بالعربي:** التطبيق شات جامعي بين الطلاب والدكاترة (نص + صوت) ومعاه معمل تشفير. شغّله محليًا بالأوامر
> تحت، وللنشر على الإنترنت ارفع المشروع على GitHub وبعدين اربطه بـ Render (الخطوات في قسم Deploy).

## Project structure
```
unicrypt/
  app/  main.py config.py database.py models.py schemas.py authentication.py
        chat.py websocket_manager.py secure_store.py seed.py
        encryption/  caesar.py hill.py vigenere.py playfair.py rail_fence.py des.py aes.py
        routes/      auth.py users.py conversations.py messages.py voice.py encryption.py keys.py pages.py
        templates/   (12 pages)   static/ css js images
  alembic/ (migrations)  tests/  scripts/  docs/
  requirements.txt  Dockerfile  docker-compose.yml  render.yaml  .env.example
```

## Run locally (development)
```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
pytest                                                    # run the tests first
python -m app.seed                                        # optional: demo users
uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000. In development the app uses SQLite, creates the tables automatically and writes random
dev secrets to `.dev_secrets.json` (git-ignored). Demo users (development only): `dr_ahmed`, `dr_sara` (professors),
`student_ali`, `student_mona`, `student_omar`, password `Demo@12345`.

To try it from a phone on the same Wi-Fi: `uvicorn app.main:app --host 0.0.0.0` (microphone access needs HTTPS or localhost).

## Deploy so anyone can open a link

**GitHub only stores the code - it cannot run a Python/WebSocket server.** Push the code to GitHub, then connect the repo to a host.

### Option A: Render (recommended, auto-deploys from GitHub)
1. Create a GitHub repository and push this project (`.env`, `.dev_secrets.json`, `*.db` and `uploads/` are git-ignored).
2. Generate secrets: `python scripts/generate_keys.py`.
3. On render.com: **New > Blueprint** > select the repository. `render.yaml` creates the web service (Docker) and a PostgreSQL database.
4. When asked, paste `MESSAGE_MASTER_KEY` (and optionally `PROFESSOR_INVITE_CODE`). Keep the master key: if it is lost or changed, old
   server-mode messages and voice files can no longer be decrypted.
5. After the first deploy, set `ALLOWED_ORIGINS` to your site URL (for example `https://unicrypt.onrender.com`). Render gives you HTTPS and WSS automatically.
6. Open the URL, register, and share the link. Every push to GitHub redeploys.

Things to know about free hosting tiers (check the host's current terms):
* Free web services may sleep after inactivity (first request is slow) and WebSocket connections drop and reconnect.
* **The disk is usually ephemeral**: uploaded voice files and avatars disappear on redeploy/restart unless you attach a persistent disk
  (set `UPLOAD_DIR` to its mount path) or move files to object storage. Text messages live in PostgreSQL and persist.
* Free databases can have expiry limits.

### Option B: your own server with Docker (PostgreSQL + HTTPS)
```bash
cp .env.example .env              # fill SECRET_KEY, MESSAGE_MASTER_KEY, POSTGRES_PASSWORD, DOMAIN
docker compose --profile https up -d --build
```
Point your domain's DNS at the server; Caddy obtains a Let's Encrypt certificate (HTTPS + WSS). Set `FORCE_HTTPS=true`, `COOKIE_SECURE=true`.

### Production configuration
| Variable | Purpose |
|---|---|
| `APP_ENV=production` | enables strict settings (requires the secrets below; disables API docs, demo data and auto table creation) |
| `DATABASE_URL` | PostgreSQL URL (`postgres://` is accepted) |
| `SECRET_KEY` | >= 32 chars, signs session cookies |
| `MESSAGE_MASTER_KEY` | base64 of 32 bytes, encrypts server-mode data |
| `ALLOWED_ORIGINS` | comma-separated public origins for the WebSocket origin check |
| `PROFESSOR_INVITE_CODE` | optional code required to register as a professor |
| `UPLOAD_DIR` | where encrypted voice files and avatars are stored |

The container runs `alembic upgrade head` on start, then uvicorn. `GET /health` is the health check.

### Scaling
Online/offline status and live delivery use an in-memory connection table, so run **one** app process (the default).
For several workers or instances, replace `ConnectionManager` with a Redis pub/sub backed one.

## Features checklist
Auth (Argon2id, sessions, roles, rate limit) · student/professor dashboards · search · private conversations · WebSocket chat
(delivery status sent/delivered/read, presence, typing, notifications) · two secure chat modes (server AES-256-GCM, browser E2E)
· encrypted voice messages · professor voice profile with consent · Encryption Lab (7 algorithms, timings, explanations) ·
comparison dashboard with charts · Arabic/English with RTL · light/dark theme · Docker, migrations, health check.

## Documentation
* [docs/SECURITY.md](docs/SECURITY.md) - threat model, what is and is not protected
* [docs/PRESENTATION.md](docs/PRESENTATION.md) - step-by-step demo for the university presentation
