# syntax=docker/dockerfile:1

# ---- Stage 1: Build static Go binaries ----
FROM golang:1.26-bookworm AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/tracefall ./cmd/tracefall \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/tracefall-inspect ./cmd/tracefall-inspect

# ---- Stage 2: Minimal hardened runtime with bubblewrap, Chromium PDF, and Volatility 3 ----
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bubblewrap \
      ca-certificates \
      chromium \
      curl \
      fonts-liberation \
      python3 \
      python3-venv \
 && rm -rf /var/lib/apt/lists/*

# Install Volatility 3 inside an isolated virtualenv so memory-image triage works out of the box.
RUN python3 -m venv /opt/volatility3 \
 && /opt/volatility3/bin/pip install --no-cache-dir --upgrade pip \
 && /opt/volatility3/bin/pip install --no-cache-dir volatility3

COPY --from=builder /out/tracefall /usr/local/bin/tracefall
COPY --from=builder /out/tracefall-inspect /usr/local/bin/tracefall-inspect

# Create a dedicated non-root user and owner-only persistent state directories.
RUN groupadd --system --gid 10001 tracefall \
 && useradd --system --uid 10001 --gid tracefall --home-dir /var/lib/tracefall --shell /usr/sbin/nologin tracefall \
 && mkdir -p /var/lib/tracefall/data /var/lib/tracefall/vol-cache /var/lib/tracefall/vol-symbols \
 && chown -R tracefall:tracefall /var/lib/tracefall \
 && chmod 0700 /var/lib/tracefall /var/lib/tracefall/data

ENV TRACEFALL_HOST=0.0.0.0 \
    TRACEFALL_PORT=8080 \
    TRACEFALL_DB=/var/lib/tracefall/tracefall.db \
    TRACEFALL_DATA_DIR=/var/lib/tracefall/data \
    TRACEFALL_CHROME=/usr/bin/chromium \
    TRACEFALL_VOLATILITY=/opt/volatility3/bin/vol \
    TRACEFALL_VOLATILITY_CACHE=/var/lib/tracefall/vol-cache \
    TRACEFALL_VOLATILITY_SYMBOLS=/var/lib/tracefall/vol-symbols \
    TMPDIR=/tmp

USER tracefall
WORKDIR /var/lib/tracefall

VOLUME ["/var/lib/tracefall"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/api/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/tracefall"]
CMD ["--status-read-isolation"]
