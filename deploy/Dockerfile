# EvoNet-Security Open-Core — Production Multi-Stage AI Security Sidecar Container
# Non-root UID/GID 1000:1000, pinned Debian Bookworm Python 3.12.9 runtime, built-in HEALTHCHECK.
ARG BASE_IMAGE=python:3.12.9-slim-bookworm

FROM ${BASE_IMAGE} AS builder

WORKDIR /src

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY evonet_security ./evonet_security
COPY contracts ./contracts

RUN python3 -m pip install --no-cache-dir --upgrade pip "setuptools>=78.1.1" wheel && \
    python3 -m pip wheel --no-cache-dir --wheel-dir /wheels .

FROM ${BASE_IMAGE} AS runtime

WORKDIR /app

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1
ENV EVONET_UPSTREAM_URL="http://evonet-studio:8080"
ENV EVONET_LICENSE_FILE="/app/license/license.key"
ENV EVONET_TRUST_PROXY="true"

COPY --from=builder /wheels /tmp/wheels

RUN apt-get update && \
    apt-get upgrade -y --no-install-recommends && \
    rm -rf /var/lib/apt/lists/* && \
    python3 -m pip install --no-cache-dir --no-index --find-links=/tmp/wheels evonet-security && \
    rm -rf /tmp/wheels && \
    (python3 -m pip uninstall -y setuptools wheel pip || true) && \
    find /usr \( -iname "*setuptools*" -o -name "ensurepip" \) -prune -exec rm -rf {} +

RUN (getent group 1000 >/dev/null || groupadd -g 1000 evonet) && \
    (id -u 1000 >/dev/null 2>&1 || useradd -m -u 1000 -g 1000 -s /usr/sbin/nologin evonet) && \
    mkdir -p /app/license /app/data && \
    chown -R 1000:1000 /app

USER 1000:1000

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/_evonet_sec/health', timeout=4)" || exit 1

CMD ["evonet-sec", "serve", "--host", "0.0.0.0", "--port", "8090"]
