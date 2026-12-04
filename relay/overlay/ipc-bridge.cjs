#!/usr/bin/env node
'use strict';

/**
 * noCensorSpeak Overlay IPC Bridge CLI (D2 / D3 / M3.1)
 *
 * Supports TWO strictly separated modes:
 * 1. Legacy IPC v1 (default, no `--ipc-version 2`):
 *    - CLI: `node overlay/ipc-bridge.cjs host <quicPort>`
 *           `node overlay/ipc-bridge.cjs guest <quicPort> <hostPubKeyHex>`
 *    - Host emits strictly <= 68B lines: `KEY <64hex>`, `READY`, `ERROR ...`
 *    - Guest emits strictly <= 68B lines matching `src/network/overlay.rs:417`:
 *      `SEARCHING`, `PUNCHING`, `PORT <u16>` (NO extra `READY` line!) and uses legacy raw
 *      `[u16 BE len][quicDatagram]` passthrough framing for legacy PV4 clients.
 *    - NEVER prints `V2`, `STATUS`, or `METRICS` lines
 *    - Exits cleanly on `stdin` EOF
 *
 * 2. Extended IPC v2 (`--ipc-version 2`, Rust single-timer-owner orchestration):
 *    - Keeps `stdin` open for NDJSON commands (init up to 64 KiB, other commands up to 8 KiB):
 *      Host:  `init` (with optional `roomIdHex`, `certFingerprintHex`, `tcpRelays`, `disableUdp`), `shutdown`
 *      Guest: `init`, `start_direct`, `start_relay`, `commit_attempt`, `cancel_attempt`, `probe_upgrade`, `metrics`, `shutdown`
 *    - Host registers on TCP/TLS 443 relays even when external UDP/HyperDHT is unavailable,
 *      returning `KEY <64hex>`, `V2 TCP_REG idx=<i> ep=<endpoint> tkt=<base64url|none>`, `READY`
 *      (NEVER leaks permanent `authToken`).
 *    - Guest uses SSR2 E2E authenticated control channel (`hostPublicKey` pinned), enforces
 *      `budgetMs`, cancels in-flight `commit_attempt` cleanly on `cancel_attempt`, and reports
 *      live queue/RTT metrics via `V2 METRICS`.
 */

const fs = require('node:fs');
const dgram = require('node:dgram');
const readline = require('node:readline');
const HyperDHT = require('hyperdht');
const NoiseWrap = require('hyperdht/lib/noise-wrap');
const { validateNetworkProfile, isValidHostPort, DEFAULTS } = require('../config/validate-profile.cjs');
const { buildRelayAllowlist, createAllowlistedHandshake } = require('./allowlist.cjs');
const {
  MAX_DATAGRAM_BYTES,
  GuestTunnelMux,
  HostTunnelMux,
  TRANSPORT_KIND,
  encodeLegacyRawFrame,
  LegacyRawFrameDecoder,
} = require('./session-framing.cjs');
const { probeAndAuthenticateRelay } = require('./relay-auth.cjs');
const { formatIpcLine, buildRelayCandidates, ROUTE_STATUS, IPC_V2_MAX_LINE_BYTES } = require('./route-controller.cjs');
const { TcpRelayHostClient, computeRendezvousId, connectTcpRelayGuest } = require('./tcp-tunnel.cjs');

const MAX_STDIN_LINE_BYTES = 8192;
const MAX_INIT_LINE_BYTES = 64 * 1024;
const V2_SESSION_IDLE_TIMEOUT_MS = 130000;
const ATTEMPT_ID = /^[a-zA-Z0-9_-]{1,32}$/;
const ROUTE_ERROR_CODES = new Set([
  'ERR_NO_ROUTE', 'ERR_RELAY_AUTH', 'ERR_RELAY_LIMIT', 'ERR_BUDGET_EXCEEDED',
  'ERR_PROTOCOL', 'ERR_HOST_CONFLICT', 'ERR_CONTROL_OVERLOAD',
]);

function parseBootstrapEndpoint(endpoint) {
  const separator = endpoint.lastIndexOf(':');
  const host = endpoint.slice(0, separator).replace(/^\[(.*)\]$/, '$1');
  return { host, port: Number(endpoint.slice(separator + 1)) };
}

function createDht(opts, profile) {
  const bootstrap = opts.bootstrap ?? profile.dhtBootstrap.map(parseBootstrapEndpoint);
  return new HyperDHT(bootstrap.length ? { ephemeral: true, bootstrap } : {});
}

function boundedTimeout(requested, fallback, remaining) {
  const timeout = Number.isSafeInteger(requested) && requested >= 0 ? requested : fallback;
  return Math.min(timeout, fallback, remaining);
}

function parseArgs(argv) {
  const positional = [];
  let ipcVersion = 1;
  let bootstrap = null;
  let profilePath = null;
  let disableUdp = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--ipc-version' && i + 1 < argv.length) {
      ipcVersion = Number(argv[++i]) || 1;
    } else if (arg === '--bootstrap' && i + 1 < argv.length) {
      const raw = argv[++i];
      bootstrap = raw
        .split(',')
        .map((part) => part.trim())
        .filter(Boolean)
        .map(parseBootstrapEndpoint);
    } else if (arg === '--profile' && i + 1 < argv.length) {
      profilePath = argv[++i];
    } else if (arg === '--no-udp') {
      disableUdp = true;
    } else {
      positional.push(arg);
    }
  }

  return {
    mode: positional[0] || '',
    quicPort: Number(positional[1] || 0),
    hostKeyHex: positional[2] || '',
    ipcVersion,
    bootstrap,
    profilePath,
    disableUdp,
  };
}

function createStdoutWriter(ipcVersion) {
  return (line) => {
    // KEY <64hex> is 68 bytes exact in v1 and carries the public host DHT key needed by core.
    if (line.startsWith('KEY ') && /^KEY [0-9a-f]{64}$/.test(line)) {
      process.stdout.write(`${line}\n`);
      return;
    }
    const safe = formatIpcLine(ipcVersion, line);
    process.stdout.write(`${safe}\n`);
  };
}

function routeErrorCode(error, fallback) {
  return ROUTE_ERROR_CODES.has(error?.code) ? error.code : fallback;
}

function loadProfileFromFile(profilePath) {
  if (!profilePath) return { ...DEFAULTS };
  const raw = JSON.parse(fs.readFileSync(profilePath, 'utf8'));
  const res = validateNetworkProfile(raw);
  if (!res.valid) {
    throw new Error(`Invalid profile: ${res.errors.join('; ')}`);
  }
  return res.profile;
}

async function runHostMode(opts) {
  const writeLine = createStdoutWriter(opts.ipcVersion);
  let profile = loadProfileFromFile(opts.profilePath);
  let dht = null;
  let server = null;
  let hostMux = null;
  const tcpClients = [];

  const cleanup = async () => {
    for (const c of tcpClients) {
      try {
        c.close();
      } catch {
        // ignore
      }
    }
    tcpClients.length = 0;
    if (hostMux) {
      hostMux.close();
      hostMux = null;
    }
    if (server) {
      try {
        await server.close();
      } catch {
        // ignore
      }
      server = null;
    }
    if (dht) {
      try {
        await dht.destroy();
      } catch {
        // ignore
      }
      dht = null;
    }
  };

  const startHost = async ({
    inviteRelays = [],
    roomIdHex = null,
    certFingerprintHex = null,
    tcpRelays = [],
    disableUdp = false,
  } = {}) => {
    const keyPair = HyperDHT.keyPair();
    const allowedRelayKeys = buildRelayAllowlist({ inviteRelays, profile });
    hostMux = new HostTunnelMux({
      quicPort: opts.quicPort,
      hostKeyPair: keyPair,
      allowLegacyRaw: true,
      sessionIdleTimeoutMs: opts.ipcVersion >= 2 ? V2_SESSION_IDLE_TIMEOUT_MS : undefined,
    });

    const wantUdp = !opts.disableUdp && !disableUdp && (
      profile.transportPolicy === 'auto' ||
      (opts.ipcVersion < 2 && profile.transportPolicy === 'force-relay')
    );

    // Determine TCP relays from explicit init.tcpRelays or enabled profile.externalRelays
    const resolvedTcpRelays = Array.isArray(tcpRelays) && tcpRelays.length > 0
      ? tcpRelays
      : (profile.externalRelays || [])
          .filter((r) => r && r.enabled !== false && r.tcpEndpoint)
          .map((r) => ({
            endpoint: r.tcpEndpoint,
            tlsPinSha256: r.tlsPinSha256 || null,
            authToken: r.token || '',
            wantGuestTicket: true,
          }));

    const withTimeout = (promise, ms, label = 'TIMEOUT') =>
      new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(label)), ms);
        promise.then(
          (v) => {
            clearTimeout(t);
            resolve(v);
          },
          (e) => {
            clearTimeout(t);
            reject(e);
          }
        );
      });

    const udpStartupTimeoutMs =
      resolvedTcpRelays.length > 0
        ? Math.min(Number(opts.udpStartupTimeoutMs || 4000), 6000)
        : 10000;

    // Run HyperDHT UDP startup (with bounded timeout when TCP relays are available) IN PARALLEL
    // with TCP/TLS 443 relay registration so host startup finishes well inside Rust's 12s limit
    // even when UDP bootstrap accepts packets and silently blackholes responses!
    const startUdpTask = async () => {
      if (!wantUdp) return false;
      try {
        dht = createDht(opts, profile);
        await withTimeout(dht.ready(), udpStartupTimeoutMs, 'UDP_BOOTSTRAP_TIMEOUT');
        server = dht.createServer(
          {
            shareLocalAddress: true,
            createHandshake: createAllowlistedHandshake(NoiseWrap, allowedRelayKeys),
          },
          (stream) => hostMux.acceptStream(stream)
        );
        await withTimeout(server.listen(keyPair), udpStartupTimeoutMs, 'UDP_LISTEN_TIMEOUT');
        return true;
      } catch (err) {
        if (server) {
          try { await server.close(); } catch {}
          server = null;
        }
        if (dht) {
          try { await dht.destroy(); } catch {}
          dht = null;
        }
        if (resolvedTcpRelays.length === 0) throw err;
        return false;
      }
    };

    const startTcpTask = async () => {
      const regs = [];
      if (resolvedTcpRelays.length > 0 && roomIdHex && certFingerprintHex) {
        const roomId = Buffer.from(roomIdHex, 'hex');
        const certFingerprint = Buffer.from(certFingerprintHex, 'hex');
        if (roomId.length !== 16 || certFingerprint.length !== 32) {
          throw new Error('Invalid roomIdHex or certFingerprintHex');
        }
        await Promise.all(
          resolvedTcpRelays.map(async (rc, i) => {
            if (!rc || !rc.endpoint) return;
            const client = new TcpRelayHostClient({
              endpoint: rc.endpoint,
              tlsPinSha256: rc.tlsPinSha256 || null,
              ca: rc.caPem || undefined,
              authToken: rc.authToken || '',
              roomId,
              certFingerprint,
              hostKeyPair: keyPair,
              wantGuestTicket: rc.wantGuestTicket !== false,
              voiceMaxLatencyMs: profile.voiceMaxLatencyMs || DEFAULTS.voiceMaxLatencyMs,
              onPairedStream: (duplexStream) => {
                hostMux.acceptStream(duplexStream);
              },
            });
            try {
              const reg = await client.start(Math.min(rc.timeoutMs || 8000, 8000));
              tcpClients.push(client);
              regs.push({ idx: i, ...reg });
            } catch {
              client.close();
            }
          })
        );
        regs.sort((a, b) => a.idx - b.idx);
      }
      return regs;
    };

    const [udpReady, tcpRegs] = await Promise.all([startUdpTask(), startTcpTask()]);

    if (!udpReady && tcpRegs.length === 0) {
      throw new Error('Neither UDP nor TCP relay transport could start');
    }

    writeLine(`KEY ${Buffer.from(keyPair.publicKey).toString('hex')}`);
    if (opts.ipcVersion >= 2) {
      for (const reg of tcpRegs) {
        const tktB64 = reg.guestTicket ? reg.guestTicket.toString('base64url') : 'none';
        const line = `V2 TCP_REG idx=${reg.idx} ep=${reg.normalizedEndpoint} tkt=${tktB64}`;
        // This validated line carries structured registration data for the parent, never a log.
        if (isValidHostPort(reg.normalizedEndpoint) && Buffer.byteLength(line) <= IPC_V2_MAX_LINE_BYTES) {
          process.stdout.write(`${line}\n`);
        }
      }
      process.stdout.write(`V2 EVENT HOST_READY id=host code=${udpReady ? 'udp_ready' : 'udp_unavailable'} ms=0\n`);
    }
    writeLine('READY');
  };

  if (opts.ipcVersion < 2) {
    try {
      await startHost({});
    } catch {
      writeLine('ERROR START');
      await cleanup();
      process.exit(1);
    }
    process.stdin.resume();
    process.stdin.once('end', async () => {
      await cleanup();
      process.exit(0);
    });
    return;
  }

  // IPC v2 host mode: accepts `init` and `shutdown` over open stdin NDJSON
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  let started = false;
  let exiting = false;
  rl.on('line', async (line) => {
    if (exiting) return;
    const maxBytes = started ? MAX_STDIN_LINE_BYTES : MAX_INIT_LINE_BYTES;
    if (Buffer.byteLength(line, 'utf8') > maxBytes) {
      if (!started) {
        exiting = true;
        writeLine('V2 EVENT INIT_ERROR id=init code=ERR_INIT_TOO_LARGE ms=0');
        writeLine('ERROR INIT_TOO_LARGE');
        rl.close();
        await cleanup();
        process.exit(1);
      }
      return;
    }
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      return;
    }
    if (!msg || typeof msg.cmd !== 'string') return;
    if (msg.cmd === 'init' && !started) {
      started = true;
      if (msg.profile !== undefined) {
        const res = validateNetworkProfile(msg.profile);
        if (!res.valid) {
          exiting = true;
          if (opts.ipcVersion >= 2) {
            writeLine('V2 EVENT INIT_ERROR id=init code=ERR_INVALID_PROFILE ms=0');
          }
          writeLine('ERROR INVALID_PROFILE');
          rl.close();
          await cleanup();
          process.exit(1);
          return;
        }
        profile = res.profile;
      }
      try {
        await startHost({
          inviteRelays: msg.inviteRelays || [],
          roomIdHex: msg.roomIdHex || null,
          certFingerprintHex: msg.certFingerprintHex || null,
          tcpRelays: msg.tcpRelays || [],
          disableUdp: Boolean(msg.disableUdp),
        });
      } catch {
        exiting = true;
        writeLine('ERROR START');
        rl.close();
        await cleanup();
        process.exit(1);
      }
    } else if (msg.cmd === 'shutdown') {
      exiting = true;
      rl.close();
      await cleanup();
      process.exit(0);
    }
  });
  rl.once('close', async () => {
    if (exiting) return;
    exiting = true;
    await cleanup();
    process.exit(0);
  });
}

/**
 * Legacy Guest IPC v1 mode:
 * - Uses the legacy PV4 frame layout expected by the native overlay.
 * - Emits ONLY `SEARCHING`, `PUNCHING`, `PORT <u16>` (NO trailing `READY` line!).
 * - Uses raw `[u16 BE len][quicDatagram]` passthrough framing for 100% PV4 compatibility!
 */
async function runGuestV1Mode(opts) {
  const writeLine = createStdoutWriter(1);
  const profile = loadProfileFromFile(opts.profilePath);
  const hostKeyBuf = Buffer.from(opts.hostKeyHex, 'hex');
  if (hostKeyBuf.length !== 32) {
    writeLine('ERROR START');
    process.exit(1);
  }

  const dht = createDht(opts, profile);
  await dht.ready();

  const udp = dgram.createSocket('udp4');
  let peerUdpAddr = null;
  await new Promise((resolve, reject) => {
    udp.once('error', reject);
    udp.bind(0, '127.0.0.1', () => {
      udp.off('error', reject);
      resolve();
    });
  });
  const localPort = udp.address().port;

  const allowedRelayKeys = buildRelayAllowlist({ profile });
  const createHandshake = createAllowlistedHandshake(NoiseWrap, allowedRelayKeys);

  let closed = false;
  let activeStream = null;
  const cleanup = async () => {
    if (closed) return;
    closed = true;
    if (activeStream && !activeStream.destroyed) activeStream.destroy();
    try {
      udp.close();
    } catch {
      // ignore
    }
    try {
      await dht.destroy();
    } catch {
      // ignore
    }
  };

  process.stdin.resume();
  process.stdin.once('end', async () => {
    await cleanup();
    process.exit(0);
  });

  writeLine('SEARCHING');
  writeLine('PUNCHING');

  const stream = dht.connect(hostKeyBuf, {
    keyPair: HyperDHT.keyPair(),
    createHandshake,
    fastOpen: true,
    lan: true,
  });
  activeStream = stream;

  const timeout = setTimeout(async () => {
    if (!closed) {
      stream.destroy();
      writeLine('ERROR DIRECT');
      await cleanup();
      process.exit(1);
    }
  }, Math.min(profile.totalConnectBudgetMs || 22000, 22000));

  let portEmitted = false;
  const emitReadyPort = () => {
    if (portEmitted || closed) return;
    portEmitted = true;
    clearTimeout(timeout);
    // Strict v1 contract (`src/network/overlay.rs:417`): emit `PORT <u16>` and STOP handshake lines!
    writeLine(`PORT ${localPort}`);
  };

  const decoder = new LegacyRawFrameDecoder(
    (dgramBuf) => {
      if (closed) return;
      emitReadyPort();
      const targetPort = opts.quicPort || (peerUdpAddr && peerUdpAddr.port);
      const targetHost = (peerUdpAddr && peerUdpAddr.address) || '127.0.0.1';
      if (targetPort) {
        udp.send(dgramBuf, targetPort, targetHost);
      }
    },
    () => {
      if (!stream.destroyed) stream.destroy();
    },
    () => {
      // Host sent 0x00 0x00 PV4 greeting confirming Noise handshake acceptance
      emitReadyPort();
    }
  );

  stream.on('data', (chunk) => decoder.push(chunk));
  udp.on('message', (msg, rinfo) => {
    peerUdpAddr = { address: rinfo.address, port: rinfo.port };
    if (msg.length === 0 || msg.length > MAX_DATAGRAM_BYTES) return;
    if (!stream.destroyed) {
      stream.write(encodeLegacyRawFrame(msg));
    }
  });

  stream.once('error', async () => {
    clearTimeout(timeout);
    if (!closed) {
      writeLine('ERROR DIRECT');
      await cleanup();
      process.exit(1);
    }
  });
}

async function runGuestV2Mode(opts) {
  const writeLine = createStdoutWriter(2);
  const hostKeyBuf = Buffer.from(opts.hostKeyHex, 'hex');
  if (hostKeyBuf.length !== 32) {
    writeLine('ERROR START');
    process.exit(1);
  }

  let profile = loadProfileFromFile(opts.profilePath);
  let candidates = [];
  let allowedRelayKeys = new Set();
  let rendezvousId = null;
  let caPem = undefined;
  let dht = null;
  let initialized = false;
  let closed = false;
  const startedAt = performance.now();
  let budgetDeadlineMs = 0;
  let configuredBudgetMs = profile.totalConnectBudgetMs;
  let activeAttemptId = null;

  const guestMux = new GuestTunnelMux({
    quicPort: opts.quicPort,
    hostPublicKey: hostKeyBuf,
  });
  const localPort = await guestMux.open();

  // Track in-flight attempts, ready handles, AND in-flight commits keyed by attemptId!
  const inFlight = new Map(); // attemptId -> AbortController
  const readyHandles = new Map(); // attemptId -> { stream, transportKind, routeType, destroy() }
  const committingAborts = new Map(); // attemptId -> AbortController

  const elapsed = () => Math.floor(performance.now() - startedAt);
  const remainingBudgetMs = () =>
    budgetDeadlineMs > 0 ? Math.max(0, budgetDeadlineMs - performance.now()) : profile.totalConnectBudgetMs;

  guestMux.on('active-stream-closed', () => {
    if (closed) return;
    const lostId = activeAttemptId || 'active';
    const lostKind = guestMux.activeTransportKind || 0;
    activeAttemptId = null;
    // Refresh recovery budget so post-connect reconnect attempts are not rejected by initial deadline.
    budgetDeadlineMs = performance.now() + configuredBudgetMs;
    writeLine(
      `V2 EVENT TRANSPORT_LOST id=${lostId} epoch=${guestMux.activeEpoch} kind=${lostKind} ms=${elapsed()}`
    );
  });

  const cleanup = async () => {
    if (closed) return;
    closed = true;
    for (const ac of inFlight.values()) ac.abort();
    inFlight.clear();
    for (const ac of committingAborts.values()) ac.abort();
    committingAborts.clear();
    for (const h of readyHandles.values()) {
      try {
        h.destroy();
      } catch {
        // ignore
      }
    }
    readyHandles.clear();
    guestMux.close();
    if (dht) {
      try {
        await dht.destroy();
      } catch {
        // ignore
      }
      dht = null;
    }
  };

  const dialDhtStream = (relayKeyBuf, timeoutMs, signal) =>
    new Promise((resolve, reject) => {
      if (!dht) return reject(new Error('UDP_DISABLED'));
      if (signal && signal.aborted) return reject(new Error('ABORTED'));
      const createHandshake = createAllowlistedHandshake(NoiseWrap, allowedRelayKeys);
      const stream = dht.connect(hostKeyBuf, {
        keyPair: HyperDHT.keyPair(),
        createHandshake,
        fastOpen: true,
        lan: true,
        ...(relayKeyBuf ? { relayThrough: relayKeyBuf } : {}),
      });
      let settled = false;
      const fail = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(t);
        if (signal) signal.removeEventListener('abort', onAbort);
        if (!stream.destroyed) stream.destroy();
        reject(err);
      };
      const onAbort = () => fail(new Error('ABORTED'));
      if (signal) signal.addEventListener('abort', onAbort, { once: true });
      const t = setTimeout(() => fail(new Error('CONNECT_TIMEOUT')), timeoutMs);
      stream.once('open', () => {
        if (settled) return;
        settled = true;
        clearTimeout(t);
        if (signal) signal.removeEventListener('abort', onAbort);
        resolve(stream);
      });
      stream.once('error', fail);
      stream.once('close', () => fail(new Error('STREAM_CLOSED')));
    });

  const handleStartDirect = async (attemptId, requestedTimeoutMs, isUpgrade = false) => {
    if (!dht) {
      writeLine(`V2 EVENT ATTEMPT_FAIL id=${attemptId} code=ERR_NO_ROUTE ms=${elapsed()}`);
      return;
    }
    const rem = isUpgrade ? profile.directTimeoutMs : remainingBudgetMs();
    const timeoutMs = boundedTimeout(requestedTimeoutMs, profile.directTimeoutMs, rem);
    if (timeoutMs <= 0) {
      writeLine(`V2 EVENT ATTEMPT_FAIL id=${attemptId} code=ERR_BUDGET_EXCEEDED ms=${elapsed()}`);
      return;
    }
    const ac = new AbortController();
    inFlight.set(attemptId, ac);
    writeLine(
      `V2 STATUS ${isUpgrade ? ROUTE_STATUS.UPGRADING : ROUTE_STATUS.DIRECT_CONNECTING} route=direct elapsed_ms=${elapsed()} cand=0`
    );
    try {
      const stream = await dialDhtStream(null, timeoutMs, ac.signal);
      inFlight.delete(attemptId);
      if (closed || ac.signal.aborted) {
        stream.destroy();
        return;
      }
      readyHandles.set(attemptId, {
        stream,
        transportKind: TRANSPORT_KIND.DIRECT,
        routeType: 'direct',
        destroy: () => {
          if (!stream.destroyed) stream.destroy();
        },
      });
      writeLine(`V2 EVENT TRANSPORT_READY id=${attemptId} code=ok ms=${elapsed()}`);
    } catch (err) {
      inFlight.delete(attemptId);
      if (!closed && !ac.signal.aborted) {
        writeLine(
          `V2 EVENT ATTEMPT_FAIL id=${attemptId} code=${routeErrorCode(err, 'DIRECT_FAIL')} ms=${elapsed()}`
        );
      }
    }
  };

  const handleStartRelay = async (attemptId, candidateIndex, transport, timeouts) => {
    const rem = remainingBudgetMs();
    const phaseTimeout = boundedTimeout(timeouts.phaseTimeoutMs, rem, rem);
    if (phaseTimeout <= 0) {
      writeLine(`V2 EVENT ATTEMPT_FAIL id=${attemptId} code=ERR_BUDGET_EXCEEDED ms=${elapsed()}`);
      return;
    }
    const cand = candidates[candidateIndex];
    if (!cand) {
      writeLine(`V2 EVENT ATTEMPT_FAIL id=${attemptId} code=ERR_NO_ROUTE ms=${elapsed()}`);
      return;
    }
    const ac = new AbortController();
    inFlight.set(attemptId, ac);
    writeLine(
      `V2 STATUS ${ROUTE_STATUS.RELAY_CONNECTING} route=${transport} elapsed_ms=${elapsed()} cand=${candidateIndex}`
    );
    try {
      const deadline = performance.now() + phaseTimeout;
      const remainingPhase = () => Math.max(0, Math.min(deadline - performance.now(), remainingBudgetMs()));
      const relayTimeout = () => boundedTimeout(timeouts.relayTimeoutMs, profile.relayTimeoutMs, remainingPhase());
      if (transport === 'tcp_443') {
        if (!rendezvousId || !cand.tcpEndpoint) {
          throw Object.assign(new Error('ERR_NO_ROUTE'), { code: 'ERR_NO_ROUTE' });
        }
        const res = await connectTcpRelayGuest({
          candidate: cand,
          profile,
          rendezvousId,
          sessionId: guestMux.sessionId,
          ca: caPem,
          timeoutMs: relayTimeout(),
          signal: ac.signal,
        });
        inFlight.delete(attemptId);
        if (closed || ac.signal.aborted) {
          res.destroy();
          return;
        }
        readyHandles.set(attemptId, {
          stream: res.stream,
          transportKind: TRANSPORT_KIND.TCP_443,
          routeType: 'tcp_443',
          destroy: res.destroy,
        });
        writeLine(`V2 EVENT TRANSPORT_READY id=${attemptId} code=ok ms=${elapsed()}`);
        return;
      }

      // Default: UDP blind-relay
      if (!dht || !cand.publicKey) {
        throw Object.assign(new Error('ERR_NO_ROUTE'), { code: 'ERR_NO_ROUTE' });
      }
      const relayKey = Buffer.from(cand.publicKey, 'hex');
      const probe = await probeAndAuthenticateRelay(dht, relayKey, {
        token: cand.token || '',
        timeoutMs: boundedTimeout(timeouts.probeTimeoutMs, profile.probeTimeoutMs, remainingPhase()),
        signal: ac.signal,
      });
      if (ac.signal.aborted) return;
      if (!probe.ok) {
        throw Object.assign(new Error(probe.code || 'ERR_RELAY_AUTH'), {
          code: probe.code || 'ERR_RELAY_AUTH',
        });
      }
      const timeoutMs = relayTimeout();
      if (timeoutMs <= 0) {
        throw Object.assign(new Error('ERR_BUDGET_EXCEEDED'), { code: 'ERR_BUDGET_EXCEEDED' });
      }
      const stream = await dialDhtStream(relayKey, timeoutMs, ac.signal);
      inFlight.delete(attemptId);
      if (closed || ac.signal.aborted) {
        stream.destroy();
        return;
      }
      readyHandles.set(attemptId, {
        stream,
        transportKind:
          cand.kind === 'peer' ? TRANSPORT_KIND.RELAY_PEER : TRANSPORT_KIND.RELAY_EXTERNAL,
        routeType: cand.kind === 'peer' ? 'relay_peer' : 'relay_external',
        destroy: () => {
          if (!stream.destroyed) stream.destroy();
        },
      });
      writeLine(`V2 EVENT TRANSPORT_READY id=${attemptId} code=ok ms=${elapsed()}`);
    } catch (err) {
      inFlight.delete(attemptId);
      if (!closed && !ac.signal.aborted) {
        writeLine(
          `V2 EVENT ATTEMPT_FAIL id=${attemptId} code=${routeErrorCode(err, 'RELAY_FAIL')} ms=${elapsed()}`
        );
      }
    }
  };

  const handleCommitAttempt = async (attemptId, requestedTimeoutMs = null) => {
    const handle = readyHandles.get(attemptId);
    if (!handle) {
      writeLine(`V2 EVENT ATTEMPT_FAIL id=${attemptId} code=ERR_NO_HANDLE ms=${elapsed()}`);
      return;
    }
    readyHandles.delete(attemptId);

    const hadLiveStream = Boolean(guestMux.activeStream && !guestMux.activeStream.destroyed);
    const rem = hadLiveStream ? 8000 : remainingBudgetMs();
    const commitTimeoutMs = boundedTimeout(requestedTimeoutMs, 8000, rem);
    if (commitTimeoutMs <= 0) {
      handle.destroy();
      writeLine(`V2 EVENT ATTEMPT_FAIL id=${attemptId} code=ERR_BUDGET_EXCEEDED ms=${elapsed()}`);
      return;
    }

    const commitAc = new AbortController();
    committingAborts.set(attemptId, commitAc);
    try {
      await guestMux.commitStream(handle.stream, handle.transportKind, commitTimeoutMs, commitAc.signal);
      committingAborts.delete(attemptId);
      if (closed || commitAc.signal.aborted) {
        handle.destroy();
        return;
      }
      activeAttemptId = attemptId;
      const status =
        handle.routeType === 'direct'
          ? ROUTE_STATUS.CONNECTED_DIRECT
          : handle.routeType === 'relay_peer'
          ? ROUTE_STATUS.CONNECTED_RELAY_PEER
          : ROUTE_STATUS.CONNECTED_RELAY_EXTERNAL;
      writeLine(
        `V2 STATUS ${status} route=${handle.routeType} elapsed_ms=${elapsed()} cand=0`
      );
      writeLine(
        `V2 EVENT ${hadLiveStream && handle.routeType === 'direct' ? 'UPGRADE_OK' : 'COMMIT_OK'} id=${attemptId} code=ok ms=${elapsed()}`
      );
    } catch (err) {
      committingAborts.delete(attemptId);
      handle.destroy();
      if (!closed && !commitAc.signal.aborted) {
        writeLine(
          `V2 EVENT ATTEMPT_FAIL id=${attemptId} code=${routeErrorCode(err, 'COMMIT_FAIL')} ms=${elapsed()}`
        );
      }
    }
  };

  const handleCancelAttempt = (attemptId) => {
    const ac = inFlight.get(attemptId);
    if (ac) {
      inFlight.delete(attemptId);
      ac.abort();
    }
    const commitAc = committingAborts.get(attemptId);
    if (commitAc) {
      committingAborts.delete(attemptId);
      commitAc.abort();
    }
    const handle = readyHandles.get(attemptId);
    if (handle) {
      readyHandles.delete(attemptId);
      handle.destroy();
    }
    writeLine(`V2 EVENT CANCELLED id=${attemptId} code=ok ms=${elapsed()}`);
  };

  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  let exiting = false;
  rl.on('line', async (line) => {
    if (exiting) return;
    const maxBytes = initialized ? MAX_STDIN_LINE_BYTES : MAX_INIT_LINE_BYTES;
    if (Buffer.byteLength(line, 'utf8') > maxBytes) {
      if (!initialized) {
        exiting = true;
        writeLine(`V2 EVENT INIT_ERROR id=init code=ERR_INIT_TOO_LARGE ms=${elapsed()}`);
        writeLine('ERROR INIT_TOO_LARGE');
        rl.close();
        await cleanup();
        process.exit(1);
      }
      return;
    }
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      return;
    }
    if (!msg || typeof msg.cmd !== 'string') return;
    const attemptId = typeof msg.attemptId === 'string' || Number.isSafeInteger(msg.attemptId)
      ? String(msg.attemptId)
      : '';
    const validAttemptId = ATTEMPT_ID.test(attemptId);

    if (msg.cmd === 'init' && !initialized) {
      initialized = true;
      if (msg.profile !== undefined) {
        const res = validateNetworkProfile(msg.profile);
        if (!res.valid) {
          exiting = true;
          writeLine(`V2 EVENT INIT_ERROR id=init code=ERR_INVALID_PROFILE ms=${elapsed()}`);
          writeLine('ERROR INVALID_PROFILE');
          rl.close();
          await cleanup();
          process.exit(1);
          return;
        }
        profile = res.profile;
      }
      const effectiveBudget =
        Number.isFinite(Number(msg.budgetMs)) && Number(msg.budgetMs) > 0
          ? Number(msg.budgetMs)
          : profile.totalConnectBudgetMs;
      configuredBudgetMs = effectiveBudget;

      if (typeof msg.rendezvousIdHex === 'string' && /^[0-9a-f]{64}$/i.test(msg.rendezvousIdHex)) {
        rendezvousId = Buffer.from(msg.rendezvousIdHex, 'hex');
      } else if (
        typeof msg.roomIdHex === 'string' && /^[0-9a-f]{32}$/i.test(msg.roomIdHex) &&
        typeof msg.certFingerprintHex === 'string' && /^[0-9a-f]{64}$/i.test(msg.certFingerprintHex)
      ) {
        rendezvousId = computeRendezvousId({
          roomId: Buffer.from(msg.roomIdHex, 'hex'),
          certFingerprint: Buffer.from(msg.certFingerprintHex, 'hex'),
          hostDhtPubKey: hostKeyBuf,
        });
      }
      if (typeof msg.caPem === 'string' && msg.caPem.length > 0) {
        caPem = msg.caPem;
      }
      const inviteRelays = Array.isArray(msg.inviteRelays) ? msg.inviteRelays.map((relay) => {
        if (typeof relay?.guestTicket !== 'string' || !relay.guestTicket) return relay;
        return { ...relay, guestTicket: Buffer.from(relay.guestTicket, 'base64url') };
      }) : [];
      candidates = buildRelayCandidates({
        inviteRelays,
        inviteGuestTicket: msg.inviteGuestTicket
          ? Buffer.from(msg.inviteGuestTicket, 'base64url')
          : null,
        inviteGuestTicketRelayIndex: Number.isInteger(msg.inviteGuestTicketRelayIndex)
          ? msg.inviteGuestTicketRelayIndex
          : null,
        profile,
        participantRelays: msg.participantRelays || [],
        isReconnect: Boolean(msg.isReconnect),
      });
      allowedRelayKeys = buildRelayAllowlist({
        inviteRelays,
        profile,
        participantRelays: msg.participantRelays || [],
        isReconnect: Boolean(msg.isReconnect),
      });
      if (!opts.disableUdp && !msg.disableUdp && profile.transportPolicy === 'auto') {
        try {
          dht = createDht(opts, profile);
          let readyTimer;
          try {
            await Promise.race([dht.ready(), new Promise((resolve) => {
              readyTimer = setTimeout(resolve, 3000);
            })]);
          } finally {
            clearTimeout(readyTimer);
          }
        } catch {
          if (dht) {
            await dht.destroy().catch(() => {});
            dht = null;
          }
        }
      }
      if (exiting) return;
      budgetDeadlineMs = performance.now() + effectiveBudget;
      writeLine(`PORT ${localPort}`);
      writeLine('READY');
    } else if (msg.cmd === 'start_direct' && validAttemptId) {
      void handleStartDirect(attemptId, msg.timeoutMs, false);
    } else if (msg.cmd === 'probe_upgrade' && validAttemptId) {
      void handleStartDirect(attemptId, msg.timeoutMs, true);
    } else if (msg.cmd === 'start_relay' && validAttemptId) {
      const transport = msg.transport ?? 'udp_blind_relay';
      if (transport === 'udp_blind_relay' || transport === 'tcp_443') {
        const candidateIndex = Number.isSafeInteger(msg.candidateIndex) ? msg.candidateIndex : 0;
        void handleStartRelay(attemptId, candidateIndex, transport, msg);
      } else {
        writeLine(`V2 EVENT ATTEMPT_FAIL id=${attemptId} code=ERR_NO_ROUTE ms=${elapsed()}`);
      }
    } else if (msg.cmd === 'commit_attempt' && validAttemptId) {
      void handleCommitAttempt(attemptId, msg.timeoutMs);
    } else if (msg.cmd === 'cancel_attempt' && validAttemptId) {
      handleCancelAttempt(attemptId);
    } else if (msg.cmd === 'metrics') {
      const m =
        guestMux.activeStream && typeof guestMux.activeStream.getMetrics === 'function'
          ? guestMux.activeStream.getMetrics()
          : null;
      const qAge = m ? Math.round(m.p95QueueAgeMs || 0) : 0;
      const qDrop = m ? (m.droppedStale || 0) + (m.droppedOverflow || 0) : 0;
      const rtt = m ? Math.round(m.rttMs || 0) : 0;
      writeLine(
        `V2 METRICS q_age_ms=${qAge} q_drop=${qDrop} rtt_ms=${rtt} epoch=${guestMux.activeEpoch} kind=${guestMux.activeTransportKind || 0}`
      );
    } else if (msg.cmd === 'shutdown') {
      exiting = true;
      rl.close();
      await cleanup();
      process.exit(0);
    }
  });

  rl.once('close', async () => {
    if (exiting) return;
    exiting = true;
    await cleanup();
    process.exit(0);
  });
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.mode === 'host' && opts.quicPort > 0) {
    await runHostMode(opts);
  } else if (opts.mode === 'guest' && opts.quicPort > 0 && opts.hostKeyHex) {
    if (opts.ipcVersion >= 2) {
      await runGuestV2Mode(opts);
    } else {
      await runGuestV1Mode(opts);
    }
  } else {
    process.stderr.write(
      'Usage: node overlay/ipc-bridge.cjs <host <quicPort> | guest <quicPort> <hostPubKeyHex>> [--ipc-version 2] [--bootstrap host:port] [--no-udp]\n'
    );
    process.exit(2);
  }
}

if (require.main === module) {
  main().catch(() => {
    process.stdout.write('ERROR START\n');
    process.exit(1);
  });
}

module.exports = { parseArgs };
