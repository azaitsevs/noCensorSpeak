FROM node:22.20.0-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    openssl \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Explicit selective COPY of ONLY application code (NEVER wildcard-copy relay-server/,
# so operator secrets such as relay.json or certs/privkey.pem can NEVER enter image layers).
COPY config/network-profile.schema.json config/validate-profile.cjs /app/config/
COPY overlay/package.json overlay/package-lock.json /app/overlay/
RUN npm ci --prefix /app/overlay --omit=dev --no-audit --no-fund

COPY overlay/allowlist.cjs \
     overlay/bridge-adapter.cjs \
     overlay/ipc-bridge.cjs \
     overlay/pv5.cjs \
     overlay/relay-auth.cjs \
     overlay/route-controller.cjs \
     overlay/session-framing.cjs \
     overlay/tcp-tunnel.cjs \
     /app/overlay/

COPY relay-server/server.cjs \
     relay-server/tcp-relay.cjs \
     relay-server/config.example.json \
     /app/relay-server/

RUN mkdir -p /data

ENV NODE_ENV=production
ENV NODE_PATH=/app/overlay/node_modules
EXPOSE 443/tcp
EXPOSE 31001/udp

CMD ["node", "/app/relay-server/server.cjs"]
