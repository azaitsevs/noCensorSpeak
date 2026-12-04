'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const crypto = require('node:crypto');
const dgram = require('node:dgram');
const { PassThrough } = require('node:stream');
const { execFileSync } = require('node:child_process');

const requireOverlay = require('./overlay-require.cjs');
const HyperDHT = requireOverlay('hyperdht');
const {
  DEFAULTS,
  validateNetworkProfile,
  loadAndValidateProfile,
} = require('../config/validate-profile.cjs');
const {
  buildRelayAllowlist,
  findTrustedLocalTcpEntry,
  resolveBoundTcpToken,
  resolveLocalUdpToken,
  assertRelayThroughAllowed,
} = require('../overlay/allowlist.cjs');
const {
  ROUTE_STATUS,
  IPC_V1_MAX_LINE_BYTES,
  IPC_V2_MAX_LINE_BYTES,
  sanitizeLogText,
  formatIpcLine,
  buildRelayCandidates,
  RouteController,
} = require('../overlay/route-controller.cjs');
const {
  encodePv5Binary,
  decodePv5Binary,
  encodePv5String,
  decodePv5String,
  encodeCapabilities,
  decodeCapabilities,
} = require('../overlay/pv5.cjs');
const {
  GuestTunnelMux,
  HostTunnelMux,
  FRAME_TYPE,
  TRANSPORT_KIND,
  ReplaySeqGuard,
  encodeRebindFrame,
  encodeSwitchCommitAckFrame,
  encodeStateSyncFrame,
  encodeLegacyRawFrame,
  LegacyRawFrameDecoder,
} = require('../overlay/session-framing.cjs');
const { computeAggregateRuntimeManifest } = require('../overlay/hash-runtime-files.cjs');

const ROOT = path.resolve(__dirname, '..');

function createPairedStreams() {
  const aToB = new PassThrough();
  const bToA = new PassThrough();
  const sideA = {
    write: (buf) => aToB.write(buf),
    on: (ev, fn) => {
      if (ev === 'data' || ev === 'close' || ev === 'error') bToA.on(ev, fn);
      return sideA;
    },
    off: (ev, fn) => {
      bToA.off(ev, fn);
      return sideA;
    },
    destroy: () => {
      aToB.destroy();
      bToA.destroy();
    },
    get destroyed() {
      return aToB.destroyed || bToA.destroyed;
    },
  };
  const sideB = {
    write: (buf) => bToA.write(buf),
    on: (ev, fn) => {
      if (ev === 'data' || ev === 'close' || ev === 'error') aToB.on(ev, fn);
      return sideB;
    },
    off: (ev, fn) => {
      aToB.off(ev, fn);
      return sideB;
    },
    destroy: () => {
      aToB.destroy();
      bToA.destroy();
    },
    get destroyed() {
      return aToB.destroyed || bToA.destroyed;
    },
  };
  return { sideA, sideB };
}

test('D6 validator accepts both example profiles and rejects invalid invariants', () => {
  const defRes = loadAndValidateProfile(path.join(ROOT, 'config/network-profile.example.json'));
  assert.equal(defRes.valid, true, defRes.errors.join('; '));
  assert.deepEqual(defRes.profile.externalRelays, []);
  assert.equal(defRes.profile.participantRelay, 'off');

  const extRes = loadAndValidateProfile(
    path.join(ROOT, 'config/network-profile.external-relay.example.json')
  );
  assert.equal(extRes.valid, true, extRes.errors.join('; '));
  assert.equal(extRes.profile.externalRelays.length, 2);

  const badTimers = validateNetworkProfile({
    ...DEFAULTS,
    relayStartDelayMs: 5000,
    directTimeoutMs: 5000,
  });
  assert.equal(badTimers.valid, false);
  assert.ok(badTimers.errors.some((e) => e.includes('directTimeoutMs')));

  const badPort = validateNetworkProfile({
    ...DEFAULTS,
    externalRelays: [{ name: 'bad', tcpEndpoint: 'relay.test:70000', priority: 10 }],
  });
  assert.equal(badPort.valid, false);

  const dupNames = validateNetworkProfile({
    ...DEFAULTS,
    externalRelays: [
      { name: 'same', tcpEndpoint: 'a.test:443', priority: 1 },
      { name: 'SAME', tcpEndpoint: 'b.test:443', priority: 2 },
    ],
  });
  assert.equal(dupNames.valid, false);
});

test('Allowlist is strict: excludes enabled=false and rejects unlisted relayThrough keys', () => {
  const disabledKey = '11'.repeat(32);
  const enabledKey = '22'.repeat(32);
  const attackerKey = '99'.repeat(32);

  const profile = {
    ...DEFAULTS,
    externalRelays: [
      { name: 'disabled', publicKey: disabledKey, priority: 1, enabled: false },
      { name: 'enabled', publicKey: enabledKey, priority: 2, enabled: true },
    ],
  };

  const allow = buildRelayAllowlist({ profile });
  assert.equal(allow.has(disabledKey), false, 'Disabled local entry must NEVER allow key');
  assert.equal(allow.has(enabledKey), true);

  assert.doesNotThrow(() =>
    assertRelayThroughAllowed(
      { relayThrough: { version: 1, publicKey: Buffer.from(enabledKey, 'hex'), token: Buffer.alloc(32, 7) } },
      allow
    )
  );

  assert.throws(
    () =>
      assertRelayThroughAllowed(
        { relayThrough: { version: 1, publicKey: Buffer.from(disabledKey, 'hex'), token: Buffer.alloc(32, 7) } },
        allow
      ),
    /RELAY_NOT_ALLOWED/
  );

  assert.throws(
    () =>
      assertRelayThroughAllowed(
        { relayThrough: { version: 1, publicKey: Buffer.from(attackerKey, 'hex'), token: Buffer.alloc(32, 7) } },
        allow
      ),
    /RELAY_NOT_ALLOWED/
  );
});

test('TCP local token is strictly bound to trusted endpoint + verified TLS (no redirect via invite)', () => {
  const trustedKey = 'aa'.repeat(32);
  const profile = {
    ...DEFAULTS,
    externalRelays: [
      {
        name: 'my-relay',
        publicKey: trustedKey,
        tcpEndpoint: 'trusted.example.net:443',
        token: 'OWNER_SECRET_TOKEN_1234',
        priority: 10,
        enabled: true,
      },
    ],
  };

  assert.equal(
    resolveBoundTcpToken(profile, {
      tcpEndpoint: 'attacker.example.net:443',
      publicKey: trustedKey,
      tlsVerified: true,
    }),
    null
  );

  assert.equal(
    resolveBoundTcpToken(profile, {
      tcpEndpoint: 'trusted.example.net:443',
      publicKey: trustedKey,
      tlsVerified: false,
    }),
    null
  );

  const bound = resolveBoundTcpToken(profile, {
    tcpEndpoint: 'trusted.example.net:443',
    publicKey: trustedKey,
    tlsVerified: true,
  });
  assert.ok(bound);
  assert.equal(bound.token, 'OWNER_SECRET_TOKEN_1234');

  // Single-record local TLS policy: entry without tlsPinSha256 MUST mandate 'ca_sni'
  const localEntry = findTrustedLocalTcpEntry(profile, {
    tcpEndpoint: 'trusted.example.net:443',
    publicKey: trustedKey,
  });
  assert.ok(localEntry);
  assert.equal(localEntry.tlsPolicy, 'ca_sni');
  assert.equal(localEntry.tlsPinSha256, null);

  // Local UDP token merge when invite relay matches enabled local externalRelays
  const udpToken = resolveLocalUdpToken(profile, trustedKey);
  assert.equal(udpToken, 'OWNER_SECRET_TOKEN_1234');
  const merged = buildRelayCandidates({
    inviteRelays: [{ publicKey: trustedKey }],
    profile,
  });
  assert.equal(merged[0].publicKey, trustedKey);
  assert.equal(merged[0].token, 'OWNER_SECRET_TOKEN_1234');
  const mergedFull = buildRelayCandidates({
    inviteRelays: [{ publicKey: trustedKey, tcpEndpoint: 'trusted.example.net:443' }],
    profile,
  });
  assert.equal(mergedFull.length, 1);
  assert.equal(mergedFull[0].token, 'OWNER_SECRET_TOKEN_1234');
});

test('PV5 draft codec matches SPEC Vector 1 & Vector 2 (with guestTicketRelayIndex) and binds ticket strictly to 1 relay', () => {
  for (const natType of ['unknown', 'open', 'cone', 'symmetric', 'blocked']) {
    const bits = encodeCapabilities({ natType });
    assert.equal(decodeCapabilities(bits).natType, natType);
  }

  // Vector 1 (123B / 168 chars)
  const v1 = {
    localIpv4: '192.168.1.42',
    localPort: 51820,
    roomId: Buffer.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
    joinSecret: Buffer.alloc(32, 0x11),
    certFingerprint: Buffer.alloc(32, 0x22),
    hostDhtPublicKey: Buffer.alloc(32, 0x33),
    capabilities: {
      natType: 'cone',
      ipv6: 'supported',
      udpPortReachable: 'unknown',
      tcp443Reachable: 'reachable',
    },
    relays: [],
    guestTicket: null,
  };
  const v1Str = encodePv5String(v1);
  assert.equal(
    v1Str,
    'PV5:BQDAqAEqymwBAgMEBQYHCAkKCwwNDg8QEREREREREREREREREREREREREREREREREREREREREREiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIjMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzAIoA'
  );
  const v1Dec = decodePv5String(v1Str);
  assert.equal(v1Dec.localIpv4, '192.168.1.42');
  assert.equal(v1Dec.localPort, 51820);
  assert.equal(v1Dec.capabilities.natType, 'cone');

  // Vector 2 (1 relay hint + guestTicketRelayIndex=0 + guestTicket, 219B / 296 chars)
  const v2 = {
    ...v1,
    capabilities: {
      natType: 'symmetric',
      ipv6: 'unsupported',
      udpPortReachable: 'unreachable',
      tcp443Reachable: 'reachable',
    },
    relays: [
      {
        publicKey: Buffer.alloc(32, 0x44),
        tcpEndpoint: 'relay.test:443',
        tlsPinSha256: Buffer.alloc(32, 0x55),
        isHostRole: false,
      },
    ],
    guestTicket: Buffer.from('tkt-room1-demo', 'utf8'),
    guestTicketRelayIndex: 0,
  };
  const v2Bin = encodePv5Binary(v2);
  assert.equal(v2Bin.length, 219);
  const v2Str = encodePv5String(v2);
  assert.equal(v2Str.length, 296);
  assert.equal(
    v2Str,
    'PV5:BQLAqAEqymwBAgMEBQYHCAkKCwwNDg8QEREREREREREREREREREREREREREREREREREREREREREiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIjMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzANMBB0REREREREREREREREREREREREREREREREREREREREREDnJlbGF5LnRlc3Q6NDQzVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVUADnRrdC1yb29tMS1kZW1v'
  );
  const v2Dec = decodePv5String(v2Str);
  assert.equal(v2Dec.relays[0].tcpEndpoint, 'relay.test:443');
  assert.equal(v2Dec.guestTicketRelayIndex, 0);
  assert.equal(v2Dec.guestTicket.toString('utf8'), 'tkt-room1-demo');

  // Out-of-range guestTicketRelayIndex must be rejected
  assert.throws(
    () => encodePv5Binary({ ...v2, guestTicketRelayIndex: 2 }),
    /guestTicketRelayIndex/i
  );

  // Unknown critical flag bit 7 must be rejected
  const mutated = Buffer.from(v2Bin);
  mutated[1] |= 0x80;
  assert.throws(() => decodePv5Binary(mutated), /critical/i);

  // Strict relay binding: 2 relays in invite, guestTicket bound strictly to index 1
  const twoRelays = encodePv5String({
    ...v1,
    relays: [
      { tcpEndpoint: 'relay-a.test:443' },
      { tcpEndpoint: 'relay-b.test:443' },
    ],
    guestTicket: Buffer.from('ticket-only-for-b', 'utf8'),
    guestTicketRelayIndex: 1,
  });
  const dec2 = decodePv5String(twoRelays);
  const cands = buildRelayCandidates({
    inviteRelays: dec2.relays,
    inviteGuestTicket: dec2.guestTicket,
    inviteGuestTicketRelayIndex: dec2.guestTicketRelayIndex,
    profile: DEFAULTS,
  });
  assert.equal(cands.length, 2);
  assert.equal(cands[0].tcpEndpoint, 'relay-a.test:443');
  assert.equal(cands[0].guestTicket, null, 'Relay #0 MUST NOT receive Relay #1 guestTicket');
  assert.equal(cands[1].tcpEndpoint, 'relay-b.test:443');
  assert.equal(cands[1].guestTicket.toString('utf8'), 'ticket-only-for-b');
});

test('RouteController single-owner switching: all 4 race orders + immediate cancel on stop()', async () => {
  const kRel = '55'.repeat(32);
  const baseProfile = {
    ...DEFAULTS,
    relayStartDelayMs: 25,
    directTimeoutMs: 400,
    relayTimeoutMs: 400,
    probeTimeoutMs: 100,
    retryCount: 0,
    upgradeIntervalMs: 5000,
    totalConnectBudgetMs: 2000,
    externalRelays: [{ name: 'r1', publicKey: kRel, priority: 1, enabled: true }],
  };

  // Race 1: Direct wins first -> in-flight relay aborted & late relay handle destroyed!
  {
    const committed = [];
    let relaySignalAborted = false;
    let lateRelayDestroyed = false;

    const ctrl = new RouteController({
      profile: baseProfile,
      connectDirect: async ({ attemptId }) => {
        await new Promise((r) => setTimeout(r, 40));
        return { attemptId, kind: 'direct', destroyed: false, destroy() { this.destroyed = true; } };
      },
      probeRelay: async () => ({ ok: true }),
      connectRelayUdp: async (_cand, { attemptId, signal }) => {
        signal.addEventListener('abort', () => { relaySignalAborted = true; });
        await new Promise((r) => setTimeout(r, 80));
        return {
          attemptId,
          kind: 'relay',
          destroy() { lateRelayDestroyed = true; },
        };
      },
      commitRoute: async (handle) => {
        committed.push(handle.kind);
      },
    });

    const winner = await ctrl.connect();
    await new Promise((r) => setTimeout(r, 100));
    ctrl.stop();
    assert.equal(winner.routeType, 'direct');
    assert.deepEqual(committed, ['direct']);
    assert.equal(relaySignalAborted, true, 'Relay attempt must receive abort signal when Direct wins');
    assert.equal(lateRelayDestroyed, true, 'Late Relay handle must be destroyed without committing');
  }

  // Race 2: Relay wins first, Direct succeeds later -> single-owner serialized upgrade!
  {
    const committed = [];
    const ctrl = new RouteController({
      profile: baseProfile,
      connectDirect: async ({ attemptId }) => {
        await new Promise((r) => setTimeout(r, 90));
        return { attemptId, kind: 'direct', destroy() {} };
      },
      probeRelay: async () => ({ ok: true }),
      connectRelayUdp: async (_cand, { attemptId }) => {
        await new Promise((r) => setTimeout(r, 10));
        return { attemptId, kind: 'relay', destroy() {} };
      },
      commitRoute: async (handle) => {
        await new Promise((r) => setTimeout(r, 15));
        committed.push(handle.kind);
      },
    });

    const winner = await ctrl.connect();
    assert.equal(winner.routeType, 'relay_external');
    await new Promise((r) => setTimeout(r, 130));
    ctrl.stop();
    assert.equal(ctrl.status, ROUTE_STATUS.CONNECTED_DIRECT);
    assert.deepEqual(committed, ['relay', 'direct']);
  }

  // Race 3: Simultaneous readiness (same tick) -> serialized commitRoute, zero overlap, loser destroyed
  {
    let activeCommits = 0;
    let maxConcurrentCommits = 0;
    const destroyed = [];
    let releaseBoth;
    const gate = new Promise((res) => { releaseBoth = res; });

    const ctrl = new RouteController({
      profile: { ...baseProfile, relayStartDelayMs: 5 },
      connectDirect: async ({ attemptId }) => {
        await gate;
        return { attemptId, kind: 'direct', destroy() { destroyed.push('direct'); } };
      },
      probeRelay: async () => ({ ok: true }),
      connectRelayUdp: async (_cand, { attemptId }) => {
        await gate;
        return { attemptId, kind: 'relay', destroy() { destroyed.push('relay'); } };
      },
      commitRoute: async () => {
        activeCommits++;
        maxConcurrentCommits = Math.max(maxConcurrentCommits, activeCommits);
        await new Promise((r) => setTimeout(r, 30));
        activeCommits--;
      },
    });

    const p = ctrl.connect();
    await new Promise((r) => setTimeout(r, 30));
    releaseBoth();
    const winner = await p;
    await new Promise((r) => setTimeout(r, 80));
    ctrl.stop();

    assert.equal(maxConcurrentCommits, 1, 'commitRoute MUST NEVER overlap concurrently');
    assert.equal(
      ctrl.status,
      ROUTE_STATUS.CONNECTED_DIRECT,
      'Simultaneous Direct + Relay readiness must serialize and converge to CONNECTED_DIRECT'
    );
    if (winner.routeType === 'direct') {
      assert.ok(destroyed.includes('relay'), 'Losing simultaneous relay handle must be destroyed');
    }
  }

  // Race 4: stop() / LeaveRoom mid-connect settles pending connect() immediately & cancels attempts
  {
    let directAborted = false;
    let commitCalled = false;
    const ctrl = new RouteController({
      profile: baseProfile,
      connectDirect: async ({ signal }) => {
        return new Promise((_res, rej) => {
          signal.addEventListener('abort', () => {
            directAborted = true;
            rej(new Error('ABORTED'));
          });
        });
      },
      commitRoute: async () => { commitCalled = true; },
    });

    const p = ctrl.connect();
    setTimeout(() => ctrl.stop(), 30);
    await assert.rejects(() => p, /ERR_CANCELLED/);
    assert.equal(directAborted, true);
    assert.equal(commitCalled, false);
  }
});

test('HostTunnelMux closes loopback UDP sockets and evicts guest sessions after reconnect window', async () => {
  const hostSink = dgram.createSocket('udp4');
  await new Promise((res) => hostSink.bind(0, '127.0.0.1', res));
  const hostPort = hostSink.address().port;

  const hostKeyPair = HyperDHT.keyPair();
  const hostMux = new HostTunnelMux({
    quicPort: hostPort,
    hostKeyPair,
    graceDrainMs: 20,
    sessionIdleTimeoutMs: 100,
  });

  try {
    const BURST = 12;
    const guests = [];
    for (let i = 0; i < BURST; i++) {
      const { sideA, sideB } = createPairedStreams();
      hostMux.acceptStream(sideB);
      const gm = new GuestTunnelMux({
        quicPort: hostPort,
        hostPublicKey: hostKeyPair.publicKey,
        graceDrainMs: 20,
      });
      await gm.open();
      await gm.commitStream(sideA, TRANSPORT_KIND.DIRECT, 2000);
      guests.push(gm);
    }

    assert.equal(hostMux.sessions.size, BURST);
    assert.equal(hostMux.stats.activeUdpSockets, BURST);

    // All guests disconnect
    for (const gm of guests) gm.close();

    // Wait past sessionIdleTimeoutMs (100ms) -> every host loopback UDP socket MUST close!
    await new Promise((r) => setTimeout(r, 250));
    assert.equal(hostMux.sessions.size, 0, 'All expired guest sessions must be evicted');
    assert.equal(hostMux.stats.activeUdpSockets, 0, 'All host loopback UDP sockets must return to baseline 0');
    assert.equal(hostMux.stats.sessionsExpired, BURST);
  } finally {
    hostMux.close();
    hostSink.close();
  }
});

test('SSR2 rejects forged host Ed25519 identity (ERR_HOST_IDENTITY_MISMATCH) and HostTunnelMux auto-detects legacy PV4 raw framing', async () => {
  const hostSink = dgram.createSocket('udp4');
  await new Promise((res) => hostSink.bind(0, '127.0.0.1', res));
  const hostPort = hostSink.address().port;
  hostSink.on('message', (msg, rinfo) => {
    hostSink.send(Buffer.from(`RAW:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const realHostKeyPair = HyperDHT.keyPair();
  const otherHostKeyPair = HyperDHT.keyPair();
  const hostMux = new HostTunnelMux({
    quicPort: hostPort,
    hostKeyPair: realHostKeyPair,
    graceDrainMs: 20,
    sessionIdleTimeoutMs: 200,
  });

  try {
    // 1. Guest expects otherHostKeyPair.publicKey, connects to realHostKeyPair -> ERR_HOST_IDENTITY_MISMATCH!
    const { sideA, sideB } = createPairedStreams();
    hostMux.acceptStream(sideB);
    const badGuest = new GuestTunnelMux({
      quicPort: hostPort,
      hostPublicKey: otherHostKeyPair.publicKey,
    });
    await badGuest.open();
    await assert.rejects(
      () => badGuest.commitStream(sideA, TRANSPORT_KIND.TCP_443, 2000),
      (err) => err && err.code === 'ERR_HOST_IDENTITY_MISMATCH'
    );
    badGuest.close();

    // 2. A legacy PV4 client using raw `[u16 BE len][QUIC]` frames works with HostTunnelMux.
    const pair2 = createPairedStreams();
    hostMux.acceptStream(pair2.sideB);
    const echoed = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('Legacy raw echo timeout')), 2000);
      const dec = new LegacyRawFrameDecoder(
        (dgramBuf) => {
          clearTimeout(t);
          resolve(dgramBuf.toString('utf8'));
        },
        (err) => {
          clearTimeout(t);
          reject(err);
        }
      );
      pair2.sideA.on('data', (c) => dec.push(c));
      pair2.sideA.write(encodeLegacyRawFrame(Buffer.from('PV4_LEGACY_PKT')));
    });
    assert.equal(echoed, 'RAW:PV4_LEGACY_PKT');
    assert.equal(hostMux.stats.legacySessionsCreated, 1);
    pair2.sideA.destroy();
  } finally {
    hostMux.close();
    hostSink.close();
  }
});

test('IPC v1/v2 line bounds, log sanitizer, and all 9 RouteStatus states are reproducible', async () => {
  const secretToken = 'tok_super_secret_987654';
  const rawKey = 'ab'.repeat(32);
  const sanitized = sanitizeLogText(
    `connect token=${secretToken} key=${rawKey} invite=PV5:BQDAqAEqymwBAgMEBQYHCAkKCwwNDg8QERER`,
    [secretToken]
  );
  assert.equal(sanitized.includes(secretToken), false);
  assert.equal(sanitized.includes(rawKey), false);
  assert.equal(sanitized.includes('PV5:'), false);

  const v1Line = formatIpcLine(1, 'X'.repeat(120));
  assert.ok(Buffer.byteLength(v1Line, 'utf8') <= IPC_V1_MAX_LINE_BYTES);
  const v2Line = formatIpcLine(2, 'Y'.repeat(400));
  assert.ok(Buffer.byteLength(v2Line, 'utf8') <= IPC_V2_MAX_LINE_BYTES);

  const kInv = '10'.repeat(32);
  const kCfgHigh = '20'.repeat(32);
  const kCfgLow = '30'.repeat(32);
  const kPeer = '40'.repeat(32);
  const profile = {
    ...DEFAULTS,
    participantRelay: 'auto',
    externalRelays: [
      { name: 'low', publicKey: kCfgLow, priority: 50, enabled: true },
      { name: 'high', publicKey: kCfgHigh, priority: 5, enabled: true },
    ],
  };

  const firstJoinCands = buildRelayCandidates({
    inviteRelays: [{ publicKey: kInv }],
    profile,
    participantRelays: [{ publicKey: kPeer }],
    isReconnect: false,
  });
  assert.deepEqual(
    firstJoinCands.map((c) => c.alias),
    ['invite-0', 'high', 'low']
  );

  const reconnectCands = buildRelayCandidates({
    inviteRelays: [{ publicKey: kInv }],
    profile,
    participantRelays: [{ publicKey: kPeer }],
    isReconnect: true,
  });
  assert.deepEqual(
    reconnectCands.map((c) => c.alias),
    ['invite-0', 'high', 'low', 'peer-0']
  );

  const seenStatuses = new Set();
  const fastProfile = {
    ...DEFAULTS,
    relayStartDelayMs: 30,
    directTimeoutMs: 120,
    relayTimeoutMs: 120,
    probeTimeoutMs: 80,
    retryCount: 0,
    upgradeIntervalMs: 500,
    totalConnectBudgetMs: 1000,
  };

  const c1 = new RouteController({
    profile: {
      ...fastProfile,
      externalRelays: [{ name: 'ext1', publicKey: kCfgHigh, priority: 1, enabled: true }],
    },
    connectDirect: () => new Promise((res) => setTimeout(() => res({ id: 'd' }), 90)),
    probeRelay: async () => ({ ok: true, code: 'OK' }),
    connectRelayUdp: async () => ({ id: 'r' }),
    commitRoute: async () => {},
  });
  c1.on('status', (r) => seenStatuses.add(r.status));
  await c1.connect();
  await new Promise((res) => setTimeout(res, 110));
  c1.stop();

  const c2 = new RouteController({
    profile: { ...fastProfile, transportPolicy: 'force-relay', participantRelay: 'auto' },
    participantRelays: [{ publicKey: kPeer }],
    isReconnect: true,
    probeRelay: async () => ({ ok: true, code: 'OK' }),
    connectRelayUdp: async () => ({ id: 'peer' }),
    commitRoute: async () => {},
  });
  c2.on('status', (r) => seenStatuses.add(r.status));
  await c2.connect();
  c2.stop();

  const c3 = new RouteController({
    profile: fastProfile,
    connectDirect: async () => { throw new Error('fail'); },
  });
  c3.on('status', (r) => seenStatuses.add(r.status));
  await assert.rejects(() => c3.connect(), /ERR_NO_ROUTE/);
  c3.stop();

  const c4 = new RouteController({
    profile: {
      ...fastProfile,
      transportPolicy: 'force-relay',
      externalRelays: [{ name: 'ext-auth', publicKey: kCfgHigh, priority: 1, enabled: true }],
    },
    probeRelay: async () => ({ ok: false, code: ROUTE_STATUS.ERR_RELAY_AUTH }),
    connectRelayUdp: async () => null,
  });
  c4.on('status', (r) => seenStatuses.add(r.status));
  await assert.rejects(() => c4.connect(), /ERR_RELAY_AUTH/);
  c4.stop();

  const c5 = new RouteController({
    profile: {
      ...fastProfile,
      transportPolicy: 'force-relay',
      externalRelays: [{ name: 'ext-lim', publicKey: kCfgHigh, priority: 1, enabled: true }],
    },
    probeRelay: async () => ({ ok: false, code: ROUTE_STATUS.ERR_RELAY_LIMIT }),
    connectRelayUdp: async () => null,
  });
  c5.on('status', (r) => seenStatuses.add(r.status));
  await assert.rejects(() => c5.connect(), /ERR_RELAY_LIMIT/);
  c5.stop();

  for (const status of Object.values(ROUTE_STATUS)) {
    assert.ok(seenStatuses.has(status), `Missing reproduced status: ${status}`);
  }
});

test('Aggregate runtime-files.txt hash is deterministic and the CLI requires explicit --list', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-hash-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'b.txt'), 'beta');
    fs.writeFileSync(path.join(tmpDir, 'a.txt'), 'alpha');
    fs.writeFileSync(path.join(tmpDir, 'extra-ignored.txt'), 'not-in-list');
    const listFile = path.join(tmpDir, 'list.txt');
    fs.writeFileSync(listFile, 'b.txt\na.txt\n');

    const m1 = computeAggregateRuntimeManifest(tmpDir, ['b.txt', 'a.txt']);
    const m2 = computeAggregateRuntimeManifest(tmpDir, ['a.txt', 'b.txt']);
    assert.equal(m1.aggregateHash, m2.aggregateHash);
    assert.deepEqual(m1.paths, ['a.txt', 'b.txt']);
    assert.equal(m1.aggregateHash.length, 64);

    // CLI without --list / --file / --recursive MUST refuse accidental unfiltered walk
    const hashCli = path.join(ROOT, 'overlay/hash-runtime-files.cjs');
    assert.throws(() => {
      execFileSync(process.execPath, [hashCli, '--root', tmpDir], { stdio: 'pipe' });
    });

    // CLI with explicit --list hashes ONLY listed files
    const out = execFileSync(
      process.execPath,
      [hashCli, '--root', tmpDir, '--list', listFile],
      { encoding: 'utf8' }
    );
    const lines = out.trim().split('\n');
    assert.equal(lines[0], m1.aggregateHash);
    assert.deepEqual(lines.slice(1), ['a.txt', 'b.txt']);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('M3.2 SSR2 uses strictly unique AES-GCM nonces across retries/cancels/switches and rejects replayed control frames', async () => {
  const hostSink = dgram.createSocket('udp4');
  await new Promise((res) => hostSink.bind(0, '127.0.0.1', res));
  const hostPort = hostSink.address().port;
  hostSink.on('message', (msg, rinfo) => {
    hostSink.send(Buffer.from(`U:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const guestNonces = new Set();
  const hostNonces = new Set();
  const duplicateNonces = [];

  const hostKeyPair = HyperDHT.keyPair();
  const hostMux = new HostTunnelMux({
    quicPort: hostPort,
    hostKeyPair,
    graceDrainMs: 20,
    onSealNonce: ({ nonceHex }) => {
      if (hostNonces.has(nonceHex)) duplicateNonces.push(`host:${nonceHex}`);
      hostNonces.add(nonceHex);
    },
  });
  const guestMux = new GuestTunnelMux({
    quicPort: hostPort,
    hostPublicKey: hostKeyPair.publicKey,
    graceDrainMs: 20,
    onSealNonce: ({ nonceHex }) => {
      if (guestNonces.has(nonceHex)) duplicateNonces.push(`guest:${nonceHex}`);
      guestNonces.add(nonceHex);
    },
  });

  try {
    await guestMux.open();

    // 1. Initial bind (epoch 1)
    const p1 = createPairedStreams();
    hostMux.acceptStream(p1.sideB);
    const r1 = await guestMux.commitStream(p1.sideA, TRANSPORT_KIND.RELAY_UDP, 2000);
    assert.equal(r1.epoch, 1);

    // 2. Cancelled switch attempt (consumes epoch 2)
    const p2 = createPairedStreams();
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 20);
    await assert.rejects(
      () => guestMux.commitStream(p2.sideA, TRANSPORT_KIND.DIRECT, 2000, ac.signal),
      /COMMIT_CANCELLED/
    );

    // 3. Successful switch (epoch 3 -> never reuses epoch 2 or prior recordSeq!)
    const p3 = createPairedStreams();
    let capturedRebindChunk = null;
    const origWrite = p3.sideA.write;
    p3.sideA.write = (buf) => {
      if (!capturedRebindChunk && buf.length >= 3 && buf[2] === FRAME_TYPE.REBIND) {
        capturedRebindChunk = Buffer.from(buf);
      }
      return origWrite(buf);
    };
    hostMux.acceptStream(p3.sideB);
    const r3 = await guestMux.commitStream(p3.sideA, TRANSPORT_KIND.DIRECT, 2000);
    assert.equal(r3.epoch, 3);
    assert.ok(capturedRebindChunk, 'Expected to capture wire REBIND frame');

    // 4. Replay the captured REBIND frame on a fresh stream -> Host MUST reject as replay!
    const replayPair = createPairedStreams();
    hostMux.acceptStream(replayPair.sideB);
    replayPair.sideA.write(capturedRebindChunk);
    await new Promise((r) => setTimeout(r, 80));
    assert.ok(hostMux.stats.replayRejects >= 1, 'Host must reject replayed SSR2 REBIND frame');

    // 5. Another valid switch (epoch 4) still succeeds with brand-new nonces
    const p4 = createPairedStreams();
    hostMux.acceptStream(p4.sideB);
    const r4 = await guestMux.commitStream(p4.sideA, TRANSPORT_KIND.RELAY_UDP, 2000);
    assert.equal(r4.epoch, 4);

    // Also verify forged REBIND with recycled recordSeq=1 is rejected
    const forgedPair = createPairedStreams();
    hostMux.acceptStream(forgedPair.sideB);
    forgedPair.sideA.write(
      encodeRebindFrame({
        sessionId: guestMux.sessionId,
        epoch: 5,
        transportKind: TRANSPORT_KIND.DIRECT,
        recordSeq: 1,
        sessionBindKey: guestMux.sessionBindKey,
        ctrlKey: guestMux.ctrlKey,
      })
    );
    await new Promise((r) => setTimeout(r, 80));
    assert.ok(hostMux.stats.replayRejects >= 2, 'Host must reject recycled recordSeq=1');

    assert.deepEqual(duplicateNonces, [], 'AES-GCM nonces MUST NEVER repeat under ctrlKey');
    assert.ok(guestNonces.size >= 6, `Expected >=6 unique guest nonces, got ${guestNonces.size}`);
    assert.ok(hostNonces.size >= 4, `Expected >=4 unique host nonces, got ${hostNonces.size}`);
  } finally {
    guestMux.close();
    hostMux.close();
    hostSink.close();
  }
});

test('M3.2 Coordinated switch recovery: dropped SWITCH_COMMIT_ACK rolls back via STATE_SYNC without losing active session, then retry succeeds', async () => {
  const hostSink = dgram.createSocket('udp4');
  const guestApp = dgram.createSocket('udp4');
  await Promise.all([
    new Promise((res) => hostSink.bind(0, '127.0.0.1', res)),
    new Promise((res) => guestApp.bind(0, '127.0.0.1', res)),
  ]);
  const hostPort = hostSink.address().port;
  const guestAppPort = guestApp.address().port;
  hostSink.on('message', (msg, rinfo) => {
    hostSink.send(Buffer.from(`SYNC_ECHO:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const hostKeyPair = HyperDHT.keyPair();
  const hostMux = new HostTunnelMux({
    quicPort: hostPort,
    hostKeyPair,
    graceDrainMs: 25,
  });
  const guestMux = new GuestTunnelMux({
    quicPort: guestAppPort,
    hostPublicKey: hostKeyPair.publicKey,
    graceDrainMs: 25,
  });

  const echoRoundTrip = (payload) =>
    new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`Echo timeout for ${payload}`)), 2500);
      guestApp.once('message', (msg) => {
        clearTimeout(t);
        resolve(msg.toString('utf8'));
      });
      guestApp.send(Buffer.from(payload), guestMux.localPort, '127.0.0.1');
    });

  try {
    await guestMux.open();

    // 1. Establish initial stream (epoch 1)
    const p1 = createPairedStreams();
    hostMux.acceptStream(p1.sideB);
    await guestMux.commitStream(p1.sideA, TRANSPORT_KIND.TCP_443, 2000);
    assert.equal(await echoRoundTrip('BEFORE_FAILED_SWITCH'), 'SYNC_ECHO:BEFORE_FAILED_SWITCH');

    for (const failedSwitch of [1, 2]) {
      const pair = createPairedStreams();
      const rawHostWrite = pair.sideB.write;
      let droppedAck = false;
      pair.sideB.write = (buf) => {
        if (buf.length >= 3 && buf[2] === FRAME_TYPE.SWITCH_COMMIT_ACK) {
          droppedAck = true;
          return true;
        }
        return rawHostWrite(buf);
      };
      hostMux.acceptStream(pair.sideB);
      await assert.rejects(
        () => guestMux.commitStream(pair.sideA, TRANSPORT_KIND.DIRECT, 180),
        /SWITCH_COMMIT_ACK timeout/
      );
      assert.equal(droppedAck, true);
      await new Promise((resolve) => setTimeout(resolve, 80));
      assert.equal(guestMux.epoch, 1);
      assert.ok(guestMux.stats.stateSyncSent >= failedSwitch);
      assert.ok(hostMux.stats.rollbacks + hostMux.stats.reconciles >= failedSwitch);
      assert.equal(await echoRoundTrip('SURVIVED_DROP'), 'SYNC_ECHO:SURVIVED_DROP');
    }

    const recovered = createPairedStreams();
    hostMux.acceptStream(recovered.sideB);
    const result = await guestMux.commitStream(recovered.sideA, TRANSPORT_KIND.DIRECT, 2000);
    assert.equal(result.epoch, 4);
    assert.equal(await echoRoundTrip('AFTER_RECOVERY_SWITCH'), 'SYNC_ECHO:AFTER_RECOVERY_SWITCH');
  } finally {
    guestMux.close();
    hostMux.close();
    hostSink.close();
    guestApp.close();
  }
});

test('M3.2 D4 Docker build isolation: .dockerignore excludes operator secrets and Dockerfile uses selective COPY', () => {
  const dockerignore = fs.readFileSync(path.join(ROOT, '.dockerignore'), 'utf8');
  for (const pattern of ['relay-server/relay.json', 'relay-server/certs/', '**/*.pem', '**/*.key', '.env', '.env.*']) {
    assert.ok(dockerignore.includes(pattern), `.dockerignore must exclude ${pattern}`);
  }

  const dockerfile = fs.readFileSync(path.join(ROOT, 'relay-server/Dockerfile'), 'utf8');
  assert.equal(/COPY\s+relay-server\/?\s/.test(dockerfile), false, 'Dockerfile must NOT wildcard-COPY relay-server/');
  assert.equal(/COPY\s+\.\s/.test(dockerfile), false, 'Dockerfile must NOT COPY entire build context');
  assert.ok(dockerfile.includes('relay-server/server.cjs'), 'Dockerfile must selectively copy server.cjs');
  assert.ok(dockerfile.includes('relay-server/tcp-relay.cjs'), 'Dockerfile must selectively copy tcp-relay.cjs');
});

test('M3.3 Rust-serialized NetworkProfile with null optional fields passes validateNetworkProfile preserving relays and CA+SNI policy', () => {
  const example = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'config/network-profile.external-relay.example.json'), 'utf8')
  );
  const directRes = validateNetworkProfile(example);
  assert.equal(directRes.valid, true, `Example profile failed: ${directRes.errors.join('; ')}`);

  // Simulate older Rust serde_json output with explicit null for Option<T> fields
  const rustNullSerialized = {
    ...example,
    probeTimeoutMs: null,
    totalConnectBudgetMs: null,
    capabilities: {
      natType: 'symmetric',
      ipv6: 'unknown',
      udpPortReachable: 'unreachable',
      tcp443Reachable: 'reachable',
    },
    externalRelays: [
      {
        ...example.externalRelays[0],
        tlsPinSha256: null,
      },
      {
        ...example.externalRelays[1],
        publicKey: null,
        tlsPinSha256: null,
      },
    ],
  };

  const res = validateNetworkProfile(rustNullSerialized);
  assert.equal(res.valid, true, `Rust null-serialized profile must validate: ${res.errors.join('; ')}`);
  assert.equal(res.profile.externalRelays.length, 2);
  assert.equal(res.profile.externalRelays[0].tlsPinSha256, null);
  assert.equal(res.profile.externalRelays[1].publicKey, null);
  assert.equal(res.profile.externalRelays[1].tcpEndpoint, example.externalRelays[1].tcpEndpoint);

  // Entry with BOTH publicKey: null and tcpEndpoint: null MUST still be rejected
  const invalidBothNull = validateNetworkProfile({
    version: 1,
    externalRelays: [{ name: 'empty', publicKey: null, tcpEndpoint: null, priority: 1, enabled: true }],
  });
  assert.equal(invalidBothNull.valid, false);
});

test('M3.3 SSR2 forged unauthenticated control frame with huge recordSeq does NOT poison ReplaySeqGuard', async () => {
  // Pure ReplaySeqGuard split check
  const guard = new ReplaySeqGuard(16);
  assert.equal(guard.canAccept(999999), true);
  assert.equal(guard.maxSeq, 0, 'canAccept MUST NOT mutate maxSeq');
  assert.equal(guard.commit(1), true);
  assert.equal(guard.maxSeq, 1);

  const hostSink = dgram.createSocket('udp4');
  await new Promise((res) => hostSink.bind(0, '127.0.0.1', res));
  const hostPort = hostSink.address().port;

  const hostKeyPair = HyperDHT.keyPair();
  const hostMux = new HostTunnelMux({ quicPort: hostPort, hostKeyPair, graceDrainMs: 20 });
  const guestMux = new GuestTunnelMux({
    quicPort: hostPort,
    hostPublicKey: hostKeyPair.publicKey,
    graceDrainMs: 20,
  });

  try {
    await guestMux.open();
    const p1 = createPairedStreams();
    hostMux.acceptStream(p1.sideB);
    await guestMux.commitStream(p1.sideA, TRANSPORT_KIND.RELAY_EXTERNAL, 2000);

    const hostSession = hostMux.sessions.get(guestMux.sessionId.toString('hex'));
    assert.ok(hostSession);
    const maxSeqBeforeHost = hostSession.rxSeqGuard.maxSeq;
    const maxSeqBeforeGuest = guestMux._rxSeqGuard.maxSeq;

    // 1. Attacker injects unauthenticated forged REBIND with huge recordSeq = 9_999_999 (wrong ctrlKey)
    const fakeKey = crypto.randomBytes(32);
    const forgedPair = createPairedStreams();
    hostMux.acceptStream(forgedPair.sideB);
    forgedPair.sideA.write(
      encodeRebindFrame({
        sessionId: guestMux.sessionId,
        epoch: 2,
        transportKind: TRANSPORT_KIND.DIRECT,
        recordSeq: 9999999,
        sessionBindKey: fakeKey,
        ctrlKey: fakeKey,
      })
    );
    await new Promise((r) => setTimeout(r, 60));

    assert.ok(hostMux.stats.authRejects >= 1, 'Forged REBIND must be rejected');
    assert.equal(
      hostSession.rxSeqGuard.maxSeq,
      maxSeqBeforeHost,
      'Unauthenticated forged REBIND MUST NOT advance Host ReplaySeqGuard.maxSeq'
    );

    // 2. Attacker injects forged STATE_SYNC_ACK with huge recordSeq on Guest active stream
    p1.sideB.write(
      encodeSwitchCommitAckFrame({
        sessionId: guestMux.sessionId,
        epoch: 2,
        recordSeq: 8888888,
        ctrlKey: fakeKey,
      })
    );
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(
      guestMux._rxSeqGuard.maxSeq,
      maxSeqBeforeGuest,
      'Unauthenticated forged control frame MUST NOT advance Guest ReplaySeqGuard.maxSeq'
    );

    // 3. Legitimate epoch-2 switch from Guest still succeeds cleanly!
    const p2 = createPairedStreams();
    hostMux.acceptStream(p2.sideB);
    const switched = await guestMux.commitStream(p2.sideA, TRANSPORT_KIND.DIRECT, 2000);
    assert.equal(switched.epoch, 2);
  } finally {
    guestMux.close();
    hostMux.close();
    hostSink.close();
  }
});

test('M3.3 Initial connect BIND_CHALLENGE_ACK / epoch-1 SWITCH_COMMIT_ACK loss recovers on Path #2 with same GuestTunnelMux', async () => {
  const hostSink = dgram.createSocket('udp4');
  const guestApp = dgram.createSocket('udp4');
  await Promise.all([
    new Promise((res) => hostSink.bind(0, '127.0.0.1', res)),
    new Promise((res) => guestApp.bind(0, '127.0.0.1', res)),
  ]);
  const hostPort = hostSink.address().port;
  const guestAppPort = guestApp.address().port;
  hostSink.on('message', (msg, rinfo) => {
    hostSink.send(Buffer.from(`INIT:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const hostKeyPair = HyperDHT.keyPair();
  const sessionIdleTimeoutMs = 200;
  const hostMux = new HostTunnelMux({ quicPort: hostPort, hostKeyPair, graceDrainMs: 20, sessionIdleTimeoutMs });
  const guestMuxA = new GuestTunnelMux({
    quicPort: guestAppPort,
    hostPublicKey: hostKeyPair.publicKey,
    graceDrainMs: 20,
  });
  const guestMuxB = new GuestTunnelMux({
    quicPort: guestAppPort,
    hostPublicKey: hostKeyPair.publicKey,
    graceDrainMs: 20,
  });

  const echo = (port, txt) =>
    new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error(`echo timeout ${txt}`)), 2500);
      guestApp.once('message', (m) => { clearTimeout(t); res(m.toString('utf8')); });
      guestApp.send(Buffer.from(txt), port, '127.0.0.1');
    });

  try {
    await guestMuxA.open();
    await guestMuxB.open();

    // Subcase A: Path #1 loses BIND_CHALLENGE_ACK after Host already inserted sessionId
    const a1 = createPairedStreams();
    const rawA1 = a1.sideB.write;
    a1.sideB.write = (buf) => {
      if (buf.length >= 3 && buf[2] === FRAME_TYPE.BIND_CHALLENGE_ACK) return true;
      return rawA1(buf);
    };
    const originalOn = a1.sideB.on;
    let oldHostClose;
    a1.sideB.on = (event, callback) => originalOn(event,
      event === 'close' ? (...args) => { oldHostClose = () => callback(...args); } : callback);
    hostMux.acceptStream(a1.sideB);
    await assert.rejects(
      () => guestMuxA.commitStream(a1.sideA, TRANSPORT_KIND.DIRECT, 160),
      /BIND_ACK timeout/
    );

    // Retry on Path #2 with SAME guestMuxA (same sessionId) -> MUST succeed!
    const a2 = createPairedStreams();
    hostMux.acceptStream(a2.sideB);
    const resA = await guestMuxA.commitStream(a2.sideA, TRANSPORT_KIND.RELAY_EXTERNAL, 2000);
    assert.equal(resA.epoch, 1);
    assert.ok(hostMux.stats.unconfirmedReplaced >= 1);
    assert.equal(await echo(guestMuxA.localPort, 'PATH2_A'), 'INIT:PATH2_A');
    assert.equal(typeof oldHostClose, 'function');
    oldHostClose();
    await new Promise((resolve) => setTimeout(resolve, sessionIdleTimeoutMs + 50));
    assert.equal(hostMux.sessions.size, 1);
    assert.equal(await echo(guestMuxA.localPort, 'AFTER_OLD_CLOSE'), 'INIT:AFTER_OLD_CLOSE');

    // Subcase B: Path #1 loses epoch-1 SWITCH_COMMIT_ACK (Host reached activeEpoch=1, unconfirmed)
    const b1 = createPairedStreams();
    const rawB1 = b1.sideB.write;
    b1.sideB.write = (buf) => {
      if (buf.length >= 3 && buf[2] === FRAME_TYPE.SWITCH_COMMIT_ACK) return true;
      return rawB1(buf);
    };
    hostMux.acceptStream(b1.sideB);
    await assert.rejects(
      () => guestMuxB.commitStream(b1.sideA, TRANSPORT_KIND.DIRECT, 180),
      /SWITCH_COMMIT_ACK timeout/
    );

    // Retry on Path #2 with SAME guestMuxB (same sessionId) -> MUST succeed!
    const b2 = createPairedStreams();
    hostMux.acceptStream(b2.sideB);
    const resB = await guestMuxB.commitStream(b2.sideA, TRANSPORT_KIND.TCP_443, 2000);
    assert.equal(resB.epoch, 1);
    assert.ok(hostMux.stats.unconfirmedReplaced >= 2);
    assert.equal(await echo(guestMuxB.localPort, 'PATH2_B'), 'INIT:PATH2_B');

    // Subcase C: Once confirmed (SWITCH_FINALIZE/DATA received), duplicate BIND_INIT MUST be rejected!
    const authRejectsBefore = hostMux.stats.authRejects;
    const dupGuest = new GuestTunnelMux({
      quicPort: guestAppPort,
      hostPublicKey: hostKeyPair.publicKey,
    });
    dupGuest.sessionId = Buffer.from(guestMuxB.sessionId);
    const dupPair = createPairedStreams();
    hostMux.acceptStream(dupPair.sideB);
    await assert.rejects(() => dupGuest.commitStream(dupPair.sideA, TRANSPORT_KIND.DIRECT, 300));
    assert.ok(
      hostMux.stats.authRejects > authRejectsBefore,
      'Confirmed session MUST reject duplicate BIND_INIT with same sessionId'
    );
    assert.equal(await echo(guestMuxB.localPort, 'STILL_OK_B'), 'INIT:STILL_OK_B');
  } finally {
    guestMuxA.close();
    guestMuxB.close();
    hostMux.close();
    hostSink.close();
    guestApp.close();
  }
});

test('M3.3 Late delayed STATE_SYNC from older failed switch attempt #2 is ignored after switch #3 becomes active', async () => {
  const hostSink = dgram.createSocket('udp4');
  const guestApp = dgram.createSocket('udp4');
  await Promise.all([
    new Promise((res) => hostSink.bind(0, '127.0.0.1', res)),
    new Promise((res) => guestApp.bind(0, '127.0.0.1', res)),
  ]);
  const hostPort = hostSink.address().port;
  const guestAppPort = guestApp.address().port;
  hostSink.on('message', (msg, rinfo) => {
    hostSink.send(Buffer.from(`LATE:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const hostKeyPair = HyperDHT.keyPair();
  const hostMux = new HostTunnelMux({ quicPort: hostPort, hostKeyPair, graceDrainMs: 500 });
  const guestMux = new GuestTunnelMux({
    quicPort: guestAppPort,
    hostPublicKey: hostKeyPair.publicKey,
    graceDrainMs: 500,
  });

  const echo = (txt) =>
    new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error(`echo timeout ${txt}`)), 2500);
      guestApp.once('message', (m) => { clearTimeout(t); res(m.toString('utf8')); });
      guestApp.send(Buffer.from(txt), guestMux.localPort, '127.0.0.1');
    });

  try {
    await guestMux.open();

    // 1. Establish initial epoch 1 on p1, intercepting any STATE_SYNC frames on p1 so we can delay them!
    const p1 = createPairedStreams();
    const rawP1Write = p1.sideA.write;
    const delayedStateSyncFrames = [];
    p1.sideA.write = (buf) => {
      if (buf.length >= 3 && buf[2] === FRAME_TYPE.STATE_SYNC) {
        delayedStateSyncFrames.push(Buffer.from(buf));
        return true; // Hold STATE_SYNC in flight!
      }
      return rawP1Write(buf);
    };
    hostMux.acceptStream(p1.sideB);
    await guestMux.commitStream(p1.sideA, TRANSPORT_KIND.TCP_443, 2000);
    assert.equal(await echo('EP1'), 'LATE:EP1');

    // 2. Switch attempt #2 (epoch 2) drops SWITCH_COMMIT_ACK -> Guest fails & emits STATE_SYNC (captured & delayed!)
    const p2 = createPairedStreams();
    const rawP2HostWrite = p2.sideB.write;
    p2.sideB.write = (buf) => {
      if (buf.length >= 3 && buf[2] === FRAME_TYPE.SWITCH_COMMIT_ACK) return true;
      return rawP2HostWrite(buf);
    };
    hostMux.acceptStream(p2.sideB);
    await assert.rejects(
      () => guestMux.commitStream(p2.sideA, TRANSPORT_KIND.RELAY_EXTERNAL, 180),
      /SWITCH_COMMIT_ACK timeout/
    );
    assert.equal(delayedStateSyncFrames.length, 1, 'Expected captured STATE_SYNC from failed attempt #2');

    // 3. Switch attempt #3 (epoch 3) commits cleanly BEFORE the delayed STATE_SYNC arrives!
    const p3 = createPairedStreams();
    hostMux.acceptStream(p3.sideB);
    const r3 = await guestMux.commitStream(p3.sideA, TRANSPORT_KIND.DIRECT, 2000);
    assert.equal(r3.epoch, 3);
    assert.equal(await echo('EP3_BEFORE_STALE_SYNC'), 'LATE:EP3_BEFORE_STALE_SYNC');

    // 4. Now deliver the delayed STATE_SYNC from attempt #2 over old stream p1 (still open during graceDrainMs)!
    rawP1Write(delayedStateSyncFrames[0]);
    await new Promise((r) => setTimeout(r, 80));

    const hostSession = hostMux.sessions.get(guestMux.sessionId.toString('hex'));
    assert.ok(hostMux.stats.staleSyncIgnored >= 1, 'Host MUST ignore late STATE_SYNC from older attempt #2');
    assert.equal(hostSession.activeEpoch, 3, 'Host activeEpoch MUST remain 3');
    assert.equal(hostSession.activeStream, p3.sideB, 'Host activeStream MUST remain p3');
    assert.equal(p3.sideB.destroyed, false, 'Working stream p3 MUST NOT be destroyed by late STATE_SYNC');

    // 5. Working stream p3 still delivers bidirectional traffic cleanly!
    assert.equal(await echo('EP3_AFTER_STALE_SYNC'), 'LATE:EP3_AFTER_STALE_SYNC');
  } finally {
    guestMux.close();
    hostMux.close();
    hostSink.close();
    guestApp.close();
  }
});

test('M3.3 RouteController reserves connect budget for TCP/TLS 443 when failing UDP candidates precede TCP', async () => {
  const k1 = '11'.repeat(32);
  const k2 = '22'.repeat(32);
  const udpTimeouts = [];
  let tcpAttempted = false;

  const ctrl = new RouteController({
    profile: {
      ...DEFAULTS,
      transportPolicy: 'force-relay',
      totalConnectBudgetMs: 5000,
      relayTimeoutMs: 3000,
      probeTimeoutMs: 500,
      retryCount: 1,
      externalRelays: [
        { name: 'r1', publicKey: k1, tcpEndpoint: '127.0.0.1:4431', priority: 1, enabled: true },
        { name: 'r2', publicKey: k2, tcpEndpoint: '127.0.0.1:4432', priority: 2, enabled: true },
      ],
    },
    probeRelay: async () => ({ ok: true, code: 'OK' }),
    connectRelayUdp: async (_cand, { timeoutMs }) => {
      udpTimeouts.push(timeoutMs);
      // Fail after 650ms (or timeoutMs) so UDP would exceed totalConnectBudgetMs without TCP reservation
      await new Promise((r) => setTimeout(r, Math.min(650, timeoutMs)));
      throw new Error('UDP_BLOCKED');
    },
    connectRelayTcp: async (cand, { timeoutMs }) => {
      tcpAttempted = true;
      assert.ok(timeoutMs >= 2000, `TCP phase must receive reserved budget (got ${timeoutMs}ms)`);
      return { id: `tcp:${cand.alias}`, destroy() {} };
    },
    commitRoute: async () => {},
  });

  try {
    const winner = await ctrl.connect();
    assert.equal(tcpAttempted, true, 'TCP fallback MUST run before totalConnectBudgetMs expires');
    assert.equal(winner.routeType, 'tcp_443');
    assert.ok(udpTimeouts.length >= 1, 'At least one UDP candidate must have been attempted');
    assert.ok(
      udpTimeouts[0] <= 2100,
      `UDP attempt timeout must be capped by tcpReserveMs (got ${udpTimeouts[0]}ms)`
    );
  } finally {
    ctrl.stop();
  }
});


