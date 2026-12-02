# Running PERSEPTOR with Docker

```bash
cp .env.example .env       # from the project root; optional
cd docker
docker compose up -d --build
```

The UI is on http://localhost:3000. The backend is reachable only inside the compose network; nginx forwards `/api` to it.

## Containers

**backend**: Python 3.13, FastAPI on uvicorn, Playwright Chromium. The SQLite database and the cached SigmaHQ index live in the `perseptor-data` volume. `Global_Sigma_Rules/` is mounted read-only, and `modules/` and `api/` are mounted from the host, so a backend restart picks up code changes without a rebuild.

**frontend**: the Vite build served by nginx. Analysis streams have their own locations with buffering off and a 10-minute timeout. PDF uploads are capped at 50 MB by nginx and at `MAX_UPLOAD_SIZE_MB` (20 by default) by the backend.

## Build options

| | |
|---|---|
| `OCR=tesseract` | Default. Tesseract for text inside report images |
| `OCR=easyocr` | EasyOCR, better on screenshots; the image grows by about 1 GB (PyTorch) |
| `OCR=none` | Images are skipped |
| `NGINX_PORT=8080` | Serve the UI on another port |

```bash
OCR=easyocr docker compose up -d --build
```

All runtime settings are described in the main [README](../README.md#configuration). Set `SECRET_KEY` in `.env` if connected keys should survive a container restart; without it a random key is used and you reconnect after each restart.

## Everyday commands

```bash
docker compose ps                    # backend should be "healthy"
docker compose logs -f backend
docker compose restart backend       # after editing modules/ or api/
curl http://localhost:3000/api/health
docker compose down                  # keeps the data volume
docker compose down -v               # deletes reports, rules and sessions too
```

## When something is off

- **Analysis progress doesn't move:** check `docker compose logs backend`. A proxy in front of nginx must not buffer `text/event-stream`.
- **Port 3000 is taken:** `NGINX_PORT=8080 docker compose up -d`.
- **Build runs out of space with EasyOCR:** use `OCR=tesseract`, or `docker system prune`.
