# Stage 1: Build React + Vite frontend
FROM node:22-alpine AS ui-builder
WORKDIR /ui
COPY frontend/package.json ./
RUN npm install --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 2: Production Python 3.13 image with FastAPI + Z3 solver
FROM python:3.13-slim AS runtime
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    BLASTPROOF_FIXTURES_DIR=/app/fixtures \
    BLASTPROOF_FRONTEND_DIST=/app/frontend/dist

# Non-root runtime user
RUN groupadd --system blastproof && useradd --system --gid blastproof --create-home blastproof

COPY pyproject.toml README.md ./
COPY blastproof/ ./blastproof/
COPY fixtures/ ./fixtures/
COPY --from=ui-builder /ui/dist ./frontend/dist

RUN pip install --upgrade pip && pip install . \
    && chown -R blastproof:blastproof /app

USER blastproof
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')" || exit 1

CMD ["blastproof", "serve", "--host", "0.0.0.0", "--port", "8000"]
