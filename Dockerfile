FROM ghcr.io/astral-sh/uv:0.13.13 AS uv

FROM python:3.15-slim AS builder

COPY --from=uv /uv /bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0

WORKDIR /app

RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    uv sync --locked --no-install-project --no-editable

COPY pyproject.toml uv.lock README.md ./
COPY app ./app
RUN --mount=type=cache,target=/root/.cache/uv uv sync --locked --no-editable

FROM python:3.15-slim AS runtime

LABEL org.opencontainers.image.title="scanasservice" \
      org.opencontainers.image.description="Scan as a Service"

# Runtime tools only: curl (healthcheck), netcat (entrypoint waits), CA certificates
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl netcat-openbsd ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin scanav

COPY --from=builder /app/.venv /app/.venv

# Version shown by the API (build argument set by the CI)
ARG VERSION=0.0.0

ENV VERSION=${VERSION} \
    PATH="/app/.venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8000

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -f http://localhost:8000/api/health || exit 1

COPY --chmod=0755 scripts/entrypoint.sh /usr/local/bin/docker-entrypoint
ENTRYPOINT ["docker-entrypoint"]
