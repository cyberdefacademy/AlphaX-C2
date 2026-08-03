# AlphaX C2 — server image (Alpine + Python, well under 200MB)
FROM python:3.13-alpine

RUN apk add --no-cache openssl

WORKDIR /srv/alphax

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server server
COPY ai_agent ai_agent
COPY webui webui
COPY tools tools
COPY config config

RUN mkdir -p storage logs certs

EXPOSE 8443   # beacon HTTPS (mTLS)
EXPOSE 8444   # operator Web UI (loopback)

VOLUME ["/srv/alphax/storage", "/srv/alphax/logs", "/srv/alphax/certs"]

# Beacon server + operator UI on the same container.
CMD ["sh", "-c", "python server/main.py --config config/server.json & exec python webui/app.py"]
