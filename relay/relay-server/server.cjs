#!/usr/bin/env node
'use strict';

/**
 * noCensorSpeak Unified Relay Server (D4)
 *
 * Runs BOTH:
 * 1. UDP Blind-Relay Gate (`hyperdht@6.36.0` + `BlindRelayGateServer`, pre-activation auth & limits)
 * 2. TCP/TLS 443 Relay (`TcpRelayServer`, TLS 1.3 + ALPN `nocensorspeak-relay/1`, Ed25519 host proof,
 *    62B HMAC `guestTicket`, per-IP/session/bandwidth limits, TTL outbound queue)
 *
 * Security invariants:
 * - Zero hardcoded tokens, keys, or secrets (loaded strictly from config file or environment variables)
 * - NEVER logs tokens, private keys, tickets, or room secrets
 * - Optional non-secret JSON `/stats` HTTP endpoint (disabled unless `statsPort > 0`)
 */

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
let HyperDHT;
try {
  HyperDHT = require('hyperdht');
} catch {
  HyperDHT = require(path.join(__dirname, '../overlay/node_modules/hyperdht'));
}
const { BlindRelayGateServer } = require('../overlay/relay-auth.cjs');
const { TcpRelayServer } = require('./tcp-relay.cjs');

const PLACEHOLDER_TOKEN_RE = /^(replace_with|change_me|changeme|your_token|example_token|placeholder|<[^>]+>)/i;

function isPlaceholderToken(token) {
  if (typeof token !== 'string') return true;
  const t = token.trim();
  if (t.length === 0) return true;
  return PLACEHOLDER_TOKEN_RE.test(t);
}

function loadOrCreateSecret32(filePath, label = 'secret') {
  if (!filePath) return null;
  if (fs.existsSync(filePath)) {
    const raw = fs.readFileSync(filePath);
    if (raw.length === 32) {
      return Buffer.from(raw);
    }
    const hex = raw.toString('utf8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(hex)) {
      return Buffer.from(hex, 'hex');
    }
    throw new Error(`Invalid ${label} file (${filePath}): expected 32 raw bytes or 64 hex chars`);
  }
  const seed = crypto.randomBytes(32);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, seed, { mode: 0o600 });
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // ignore chmod errors on platforms that do not support POSIX modes
  }
  return seed;
}

function loadOrCreateUdpKeyPair(identityKeyFile) {
  const seed = loadOrCreateSecret32(identityKeyFile, 'UDP identity key');
  if (!seed) return null;
  return HyperDHT.keyPair(seed);
}

function parseBootstrap(raw) {
  if (!raw) return undefined;
  if (Array.isArray(raw)) return raw;
  return String(raw)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => {
      const idx = s.lastIndexOf(':');
      return { host: s.slice(0, idx), port: Number(s.slice(idx + 1)) };
    });
}

function loadConfig() {
  const cfgPath = process.env.RELAY_CONFIG || '';
  let fileCfg = {};
  if (cfgPath && fs.existsSync(cfgPath)) {
    fileCfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  }

  const envTokens = (process.env.RELAY_AUTH_TOKENS || process.env.RELAY_AUTH_TOKEN || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const authTokens = envTokens.length > 0 ? envTokens : fileCfg.authTokens || [];

  return {
    udpEnabled: process.env.RELAY_UDP_ENABLED !== 'false' && fileCfg.udpEnabled !== false,
    udpPort: Number(process.env.RELAY_UDP_PORT || fileCfg.udpPort || 31001),
    udpHost: process.env.RELAY_UDP_HOST || fileCfg.udpHost || undefined,
    bootstrap: parseBootstrap(process.env.RELAY_BOOTSTRAP || fileCfg.bootstrap),

    tcpEnabled: process.env.RELAY_TCP_ENABLED !== 'false' && fileCfg.tcpEnabled !== false,
    tcpPort: Number(process.env.RELAY_TCP_PORT || fileCfg.tcpPort || 443),
    tcpHost: process.env.RELAY_TCP_HOST || fileCfg.tcpHost || '0.0.0.0',
    publicEndpoint:
      process.env.RELAY_PUBLIC_ENDPOINT || fileCfg.publicEndpoint || '127.0.0.1:443',
    tlsCertPath: process.env.RELAY_TLS_CERT || fileCfg.tlsCertPath || '',
    tlsKeyPath: process.env.RELAY_TLS_KEY || fileCfg.tlsKeyPath || '',
    autoSelfSignedCn: process.env.RELAY_AUTO_SELF_SIGNED_CN || fileCfg.autoSelfSignedCn || '',

    authRequired:
      process.env.RELAY_AUTH_REQUIRED !== undefined
        ? process.env.RELAY_AUTH_REQUIRED !== 'false'
        : fileCfg.authRequired !== false,
    authTokens,
    maxPairs: Number(process.env.RELAY_MAX_PAIRS || fileCfg.maxPairs || 256),
    maxRooms: Number(process.env.RELAY_MAX_ROOMS || fileCfg.maxRooms || 256),
    maxSessionsPerIp: Number(
      process.env.RELAY_MAX_SESSIONS_PER_IP || fileCfg.maxSessionsPerIp || 32
    ),
    maxBpsPerSession: Number(
      process.env.RELAY_MAX_BPS_PER_SESSION || fileCfg.maxBpsPerSession || 2 * 1024 * 1024
    ),
    voiceMaxLatencyMs: Number(
      process.env.RELAY_VOICE_MAX_LATENCY_MS || fileCfg.voiceMaxLatencyMs || 150
    ),
    idleTimeoutMs: Number(process.env.RELAY_IDLE_TIMEOUT_MS || fileCfg.idleTimeoutMs || 60000),
    statsPort: Number(process.env.RELAY_STATS_PORT || fileCfg.statsPort || 0),
    statsHost: process.env.RELAY_STATS_HOST || fileCfg.statsHost || '127.0.0.1',
    stateFile: process.env.RELAY_STATE_FILE || fileCfg.stateFile || '',
    identityKeyFile: process.env.RELAY_IDENTITY_KEY_FILE || fileCfg.identityKeyFile || '',
    ticketSecretFile: process.env.RELAY_TICKET_SECRET_FILE || fileCfg.ticketSecretFile || '',
    ticketStateFile: process.env.RELAY_TICKET_STATE_FILE || fileCfg.ticketStateFile || '',
  };
}

function loadOrGenerateTlsCredentials(cfg) {
  if (cfg.tlsCertPath && cfg.tlsKeyPath) {
    const cert = fs.readFileSync(cfg.tlsCertPath);
    const key = fs.readFileSync(cfg.tlsKeyPath);
    const x509 = new crypto.X509Certificate(cert);
    const pinSha256 = crypto
      .createHash('sha256')
      .update(x509.raw)
      .digest('hex')
      .toLowerCase();
    return { cert, key, pinSha256 };
  }

  if (!cfg.autoSelfSignedCn) {
    throw new Error(
      'TLS cert/key required for TCP relay (set RELAY_TLS_CERT & RELAY_TLS_KEY, or RELAY_AUTO_SELF_SIGNED_CN for test stands)'
    );
  }

  const tmpDir = fs.mkdtempSync('/tmp/nocensorspeak-relay-tls-');
  const keyPath = path.join(tmpDir, 'key.pem');
  const certPath = path.join(tmpDir, 'cert.pem');
  const cn = cfg.autoSelfSignedCn;
  const san = /^\d+\.\d+\.\d+\.\d+$/.test(cn) ? `IP:${cn}` : `DNS:${cn}`;

  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '7',
      '-nodes',
      '-subj',
      `/CN=${cn}`,
      '-addext',
      `subjectAltName=${san}`,
    ],
    { stdio: 'ignore' }
  );

  const cert = fs.readFileSync(certPath);
  const key = fs.readFileSync(keyPath);
  fs.rmSync(tmpDir, { recursive: true, force: true });

  const x509 = new crypto.X509Certificate(cert);
  const pinSha256 = crypto
    .createHash('sha256')
    .update(x509.raw)
    .digest('hex')
    .toLowerCase();
  return { cert, key, pinSha256 };
}

async function startUnifiedRelayServer(customCfg = null) {
  const cfg = customCfg || loadConfig();
  if (cfg.authRequired) {
    if (!Array.isArray(cfg.authTokens) || cfg.authTokens.length === 0) {
      throw new Error('authRequired=true but no authTokens configured');
    }
    if (cfg.authTokens.some((t) => isPlaceholderToken(t))) {
      throw new Error(
        'Refusing to start with placeholder authToken (set RELAY_AUTH_TOKEN or replace placeholder in relay.json)'
      );
    }
  }

  let dht = null;
  let udpGate = null;
  let udpServer = null;
  let udpPubKeyHex = null;

  if (cfg.udpEnabled) {
    dht = new HyperDHT({
      ...(cfg.bootstrap ? { bootstrap: cfg.bootstrap } : {}),
      ...(cfg.udpPort ? { port: cfg.udpPort } : {}),
      ...(cfg.udpHost ? { host: cfg.udpHost } : {}),
    });
    await dht.ready();

    const udpKeyPair = loadOrCreateUdpKeyPair(cfg.identityKeyFile);

    udpGate = new BlindRelayGateServer(dht, {
      authRequired: cfg.authRequired,
      authTokens: cfg.authTokens,
      maxPairs: cfg.maxPairs,
      maxSessionsPerIp: cfg.maxSessionsPerIp,
    });
    udpServer = dht.createServer((sock) => udpGate.acceptSocket(sock));
    if (udpKeyPair) {
      await udpServer.listen(udpKeyPair);
    } else {
      await udpServer.listen();
    }
    udpPubKeyHex = Buffer.from(udpServer.publicKey).toString('hex');
  }

  let tcpServer = null;
  let tlsPinSha256 = null;
  let tcpListenAddr = null;

  if (cfg.tcpEnabled) {
    const creds = loadOrGenerateTlsCredentials(cfg);
    tlsPinSha256 = creds.pinSha256;
    const persistedTicketSecret = loadOrCreateSecret32(cfg.ticketSecretFile, 'TCP ticket signing key');
    tcpServer = new TcpRelayServer({
      tlsKey: creds.key,
      tlsCert: creds.cert,
      endpointAscii: cfg.publicEndpoint,
      authRequired: cfg.authRequired,
      authTokens: cfg.authTokens,
      ticketSecret: persistedTicketSecret || undefined,
      ticketStateFile: cfg.ticketStateFile || null,
      maxPairs: cfg.maxPairs,
      maxRooms: cfg.maxRooms,
      maxSessionsPerIp: cfg.maxSessionsPerIp,
      maxBpsPerSession: cfg.maxBpsPerSession,
      voiceMaxLatencyMs: cfg.voiceMaxLatencyMs,
      idleTimeoutMs: cfg.idleTimeoutMs,
      ...(cfg.ticketMaxUses ? { ticketMaxUses: cfg.ticketMaxUses } : {}),
    });
    tcpListenAddr = await tcpServer.listen(cfg.tcpPort, cfg.tcpHost);
  }

  let statsHttp = null;
  const getCombinedStats = () => ({
    udp: udpGate ? udpGate.getStats() : null,
    tcp: tcpServer ? { ...tcpServer.stats } : null,
    uptimeSec: Math.floor(process.uptime()),
  });

  if (cfg.statsPort > 0) {
    statsHttp = http.createServer((req, res) => {
      if (req.url === '/stats' || req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(getCombinedStats()));
        return;
      }
      res.writeHead(404);
      res.end('Not found');
    });
    await new Promise((resolve, reject) => {
      statsHttp.once('error', reject);
      statsHttp.listen(cfg.statsPort, cfg.statsHost, () => {
        statsHttp.off('error', reject);
        resolve();
      });
    });
  }

  if (cfg.stateFile) {
    const statePayload = {
      udpPubKeyHex,
      udpPort: cfg.udpPort,
      tcpEndpoint: tcpServer ? tcpServer.endpointAscii : null,
      tlsPinSha256,
      statsUrl: cfg.statsPort > 0 ? `http://${cfg.statsHost}:${cfg.statsPort}/stats` : null,
    };
    fs.mkdirSync(path.dirname(cfg.stateFile), { recursive: true });
    fs.writeFileSync(cfg.stateFile, JSON.stringify(statePayload, null, 2));
  }

  // Non-secret startup summary only!
  console.log(
    `[nocensorspeak-relay] ready udp=${cfg.udpEnabled ? `port:${cfg.udpPort}` : 'off'} tcp=${
      cfg.tcpEnabled ? `port:${tcpListenAddr.port}` : 'off'
    } auth=${cfg.authRequired ? 'required' : 'open'} maxPairs=${cfg.maxPairs}`
  );

  return {
    cfg,
    udpPubKeyHex,
    tlsPinSha256,
    tcpListenAddr,
    tcpEndpoint: tcpServer ? tcpServer.endpointAscii : null,
    udpGate,
    tcpServer,
    getStats: getCombinedStats,
    async close() {
      if (statsHttp) {
        await new Promise((r) => statsHttp.close(r));
      }
      if (tcpServer) await tcpServer.close();
      if (udpGate) udpGate.close();
      if (udpServer) await udpServer.close();
      if (dht) await dht.destroy();
    },
  };
}

if (require.main === module) {
  let instance = null;
  startUnifiedRelayServer()
    .then((inst) => {
      instance = inst;
    })
    .catch((err) => {
      console.error(`[nocensorspeak-relay] fatal: ${err.message}`);
      process.exit(1);
    });

  const shutdown = async () => {
    if (instance) await instance.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = {
  isPlaceholderToken,
  loadOrCreateSecret32,
  loadOrCreateUdpKeyPair,
  loadConfig,
  startUnifiedRelayServer,
};
