FROM python:3.11-slim

RUN apt-get update -qq \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        git \
        openssh-client \
        procps \
        sshpass \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/tma-sync

COPY web ./web
COPY scripts ./scripts
COPY app-build ./app-build
COPY config ./config

RUN chmod +x \
        /opt/tma-sync/scripts/ze/dumpze.sh \
        /opt/tma-sync/scripts/remote/import-tma-zip.sh \
        /opt/tma-sync/app-build/build.sh \
    && mkdir -p /opt/tma-sync/logs /opt/tma-sync/state

ENV PYTHONUNBUFFERED=1 \
    WEB_HOST=0.0.0.0 \
    WEB_PORT=8090 \
    WEB_BASE_PATH="" \
    WEB_AUTH_USER="" \
    WEB_AUTH_PASS=""

EXPOSE 8090

CMD ["sh", "-c", "exec python3 /opt/tma-sync/web/server.py --host \"${WEB_HOST}\" --port \"${WEB_PORT}\""]
