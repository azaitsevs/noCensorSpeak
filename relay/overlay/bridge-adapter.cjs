'use strict';

const HyperDHT = require('hyperdht');
const NoiseWrap = require('hyperdht/lib/noise-wrap');
const { buildRelayAllowlist, createAllowlistedHandshake } = require('./allowlist.cjs');
const { GuestTunnelMux, HostTunnelMux, TRANSPORT_KIND } = require('./session-framing.cjs');
const { probeAndAuthenticateRelay } = require('./relay-auth.cjs');
const { RouteController, formatIpcLine } = require('./route-controller.cjs');
const {
  TcpRelayHostClient,
  connectTcpRelayGuest,
  computeRendezvousId,
} = require('./tcp-tunnel.cjs');
const { DEFAULTS } = require('../config/validate-profile.cjs');

/**
 * Starts a noCensorSpeak host room with:
 * - Optional HyperDHT UDP transport (can be null when UDP is completely disabled!)
 * - Strict relayThrough allowlist replacing overlay/bridge.cjs:49-58 unconditional rejection
 * - Optional TCP/TLS 443 relay registration (works even without UDP / HyperDHT!)
 * - Dual-end session framing (HostTunnelMux) with bounded reconnect window & UDP socket cleanup
 */
async function createRelayAwareHost({
  dht = null,
  quicPort,
  hostKeyPair = null,
  profile = DEFAULTS,
  inviteRelays = [],
  participantRelays = [],
  isReconnect = false,
  shareLocalAddress = true,
  sessionIdleTimeoutMs = 30000,
  roomId = null,
  certFingerprint = null,
  tcpRelays = [],
  onRelayRejected = null,
} = {}) {
  const allowedRelayKeys = buildRelayAllowlist({
    inviteRelays,
    profile,
    participantRelays,
    isReconnect,
  });

  const keyPair = hostKeyPair || HyperDHT.keyPair();
  const hostMux = new HostTunnelMux({
    quicPort,
    hostKeyPair: keyPair,
    sessionIdleTimeoutMs,
  });

  let server = null;
  if (dht) {
    server = dht.createServer(
      {
        shareLocalAddress,
        createHandshake: createAllowlistedHandshake(NoiseWrap, allowedRelayKeys, {
          onRelayRejected,
        }),
      },
      (stream) => {
        hostMux.acceptStream(stream);
      }
    );
    await server.listen(keyPair);
  }

  const tcpClients = [];
  const tcpRegistrations = [];
  if (Array.isArray(tcpRelays) && tcpRelays.length > 0) {
    if (!roomId || !certFingerprint) {
      throw new Error('roomId and certFingerprint are required for TCP/TLS relay registration');
    }
    for (const relayCfg of tcpRelays) {
      const client = new TcpRelayHostClient({
        endpoint: relayCfg.endpoint,
        tlsPinSha256: relayCfg.tlsPinSha256 || null,
        ca: relayCfg.ca,
        authToken: relayCfg.authToken || '',
        roomId,
        certFingerprint,
        hostKeyPair: keyPair,
        wantGuestTicket: relayCfg.wantGuestTicket !== false,
        voiceMaxLatencyMs: profile.voiceMaxLatencyMs || DEFAULTS.voiceMaxLatencyMs,
        ...(relayCfg.standbyPoolSize ? { standbyPoolSize: relayCfg.standbyPoolSize } : {}),
        ...(relayCfg.reconnectBaseMs ? { reconnectBaseMs: relayCfg.reconnectBaseMs } : {}),
        ...(relayCfg.reconnectMaxMs ? { reconnectMaxMs: relayCfg.reconnectMaxMs } : {}),
        onPairedStream: (duplexStream) => {
          hostMux.acceptStream(duplexStream);
        },
      });
      const reg = await client.start(relayCfg.timeoutMs || 10000);
      tcpClients.push(client);
      tcpRegistrations.push(reg);
    }
  }

  const rendezvousId =
    roomId && certFingerprint
      ? computeRendezvousId({
          roomId,
          certFingerprint,
          hostDhtPubKey: keyPair.publicKey,
        })
      : null;

  return {
    keyPair,
    publicKeyHex: Buffer.from(keyPair.publicKey).toString('hex'),
    rendezvousId,
    allowedRelayKeys,
    server,
    hostMux,
    tcpClients,
    tcpRegistrations,
    async close() {
      for (const c of tcpClients) c.close();
      hostMux.close();
      if (server) {
        await server.close();
      }
    },
  };
}

/**
 * Connects a noCensorSpeak guest to a host using single-owner RouteController selection:
 * - Candidate callbacks (`connectDirect`, `connectRelayUdp`, `connectRelayTcp`) ONLY open and
 *   return ready transport handles without modifying active transport.
 * - ONLY `RouteController` invokes `commitRoute(handle)` after selecting a single winner (or
 *   executing a serialized upgrade), destroying losing/late/cancelled handles immediately.
 * - Supports `dht === null` (pure TCP/TLS 443 when UDP is blocked).
 */
async function createRelayAwareGuest({
  dht = null,
  hostPublicKey,
  quicPort,
  profile = DEFAULTS,
  inviteRelays = [],
  inviteGuestTicket = null,
  inviteGuestTicketRelayIndex = null,
  participantRelays = [],
  isReconnect = false,
  rendezvousId = null,
  ca = undefined,
  ipcVersion = 1,
  fastOpen = true,
  lan = true,
  logFn = null,
  onRelayRejected = null,
  onStatus = null,
} = {}) {
  const hostKeyBuf = Buffer.isBuffer(hostPublicKey)
    ? hostPublicKey
    : Buffer.from(hostPublicKey, 'hex');

  const allowedRelayKeys = buildRelayAllowlist({
    inviteRelays,
    profile,
    participantRelays,
    isReconnect,
  });

  const guestMux = new GuestTunnelMux({ quicPort, hostPublicKey: hostKeyBuf });
  const localPort = await guestMux.open();

  const createHandshake = createAllowlistedHandshake(NoiseWrap, allowedRelayKeys, {
    onRelayRejected,
  });

  const dialStream = (relayKeyBuf, timeoutMs, signal) =>
    new Promise((resolve, reject) => {
      if (!dht) {
        return reject(new Error('UDP_DISABLED'));
      }
      if (signal && signal.aborted) {
        return reject(new Error('ABORTED'));
      }

      // Fresh ephemeral Noise keyPair per attempt prevents host pending duplicate collision
      const attemptKeyPair = HyperDHT.keyPair();
      const opts = {
        keyPair: attemptKeyPair,
        createHandshake,
        fastOpen,
        lan,
      };
      if (relayKeyBuf) {
        opts.relayThrough = relayKeyBuf;
      }

      let settled = false;
      const stream = dht.connect(hostKeyBuf, opts);

      const finishErr = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (signal) signal.removeEventListener('abort', onAbort);
        if (!stream.destroyed) stream.destroy();
        reject(err);
      };

      const onAbort = () => finishErr(new Error('ABORTED'));
      if (signal) signal.addEventListener('abort', onAbort, { once: true });

      const timer = setTimeout(() => {
        finishErr(new Error('CONNECT_TIMEOUT'));
      }, timeoutMs);

      stream.once('open', () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (signal) signal.removeEventListener('abort', onAbort);
        resolve(stream);
      });
      stream.once('error', (err) => finishErr(err));
      stream.once('close', () => finishErr(new Error('STREAM_CLOSED')));
    });

  const controller = new RouteController({
    profile,
    inviteRelays,
    inviteGuestTicket,
    inviteGuestTicketRelayIndex,
    participantRelays,
    isReconnect,
    ipcVersion,
    logFn,
    connectDirect: dht
      ? async ({ attemptId, timeoutMs, signal }) => {
          const stream = await dialStream(null, timeoutMs, signal);
          return {
            attemptId,
            stream,
            transportKind: TRANSPORT_KIND.DIRECT,
            destroy() {
              if (!stream.destroyed) stream.destroy();
            },
          };
        }
      : null,
    probeRelay: dht
      ? async (cand, { timeoutMs }) =>
          probeAndAuthenticateRelay(dht, Buffer.from(cand.publicKey, 'hex'), {
            token: cand.token || '',
            timeoutMs,
          })
      : null,
    connectRelayUdp: dht
      ? async (cand, { attemptId, timeoutMs, signal }) => {
          const stream = await dialStream(Buffer.from(cand.publicKey, 'hex'), timeoutMs, signal);
          const transportKind =
            cand.kind === 'peer' ? TRANSPORT_KIND.RELAY_PEER : TRANSPORT_KIND.RELAY_EXTERNAL;
          return {
            attemptId,
            stream,
            transportKind,
            destroy() {
              if (!stream.destroyed) stream.destroy();
            },
          };
        }
      : null,
    connectRelayTcp: rendezvousId
      ? async (cand, { attemptId, timeoutMs, signal }) => {
          const res = await connectTcpRelayGuest({
            candidate: cand,
            profile,
            rendezvousId,
            sessionId: guestMux.sessionId,
            ca,
            timeoutMs,
            signal,
          });
          return {
            attemptId,
            stream: res.stream,
            transportKind: TRANSPORT_KIND.TCP_443,
            credKindUsed: res.credKindUsed,
            destroy: res.destroy,
          };
        }
      : null,
    async commitRoute(handle, routeInfo) {
      const budgetCap =
        !guestMux.boundOnce && routeInfo && typeof routeInfo.remainingBudgetMs === 'number'
          ? Math.max(200, routeInfo.remainingBudgetMs)
          : 8000;
      const commitTimeout = Math.min(profile.relayTimeoutMs || 8000, budgetCap, 8000);
      await guestMux.commitStream(handle.stream, handle.transportKind, commitTimeout);
    },
  });

  if (typeof onStatus === 'function') {
    controller.on('status', (rec) => {
      onStatus(rec);
    });
  }

  return {
    localPort,
    guestMux,
    controller,
    allowedRelayKeys,
    formatIpc(line) {
      return formatIpcLine(ipcVersion, line);
    },
    async connect() {
      return controller.connect();
    },
    close() {
      controller.stop();
      guestMux.close();
    },
  };
}

module.exports = {
  createRelayAwareHost,
  createRelayAwareGuest,
};
