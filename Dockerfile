FROM node:20-alpine AS frontend-build

WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim AS runtime

ENV MOCK_LLM=true \
    PORT=8000 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY backend/pyproject.toml /app/backend/pyproject.toml
COPY backend/src/ /app/backend/src/
COPY backend/policies/ /app/backend/policies/
RUN pip install --no-cache-dir --no-compile --editable /app/backend

COPY --from=frontend-build /app/frontend/out/ /app/frontend/out/

RUN groupadd --system taintguard \
    && useradd --system --gid taintguard --home-dir /app taintguard \
    && chown -R taintguard:taintguard /app

USER taintguard
EXPOSE 8000

CMD ["sh", "-c", "uvicorn taintguard.api.main:app --host 0.0.0.0 --port \"${PORT:-8000}\" --workers 1"]
