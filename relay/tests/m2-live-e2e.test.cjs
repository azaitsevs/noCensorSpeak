'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const crypto = require('node:crypto');

const requireOverlay = require('./overlay-require.cjs');
const HyperDHT = requireOverlay('hyperdht');
const blindRelay = requireOverlay('blind-relay');
const { BlindRelayGateServer, probeAndAuthenticateRelay } = require('../overlay/relay-auth.cjs');
const { createRelayAwareHost, createRelayAwareGuest } = require('../overlay/bridge-adapter.cjs');
const { TRANSPORT_KIND } = require('../overlay/session-framing.cjs');
const { ROUTE_STATUS } = require('../overlay/route-controller.cjs');
const { DEFAULTS } = require('../config/validate-profile.cjs');

function pickFreeUdpPort() {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket('udp4');
    sock.once('error', reject);
    sock.bind(0, '127.0.0.1', () => {
      const { port } = sock.address();
      sock.close(() => resolve(port));
    });
  });
}

async function createLocalTestnet() {
  const bootPort = await pickFreeUdpPort();
  const bootstrapper = HyperDHT.bootstrapper(bootPort, '127.0.0.1');
  await bootstrapper.ready();
  const bootstrap = [{ host: '127.0.0.1', port: bootstrapper.address().port }];

  const routers = [];
  for (let i = 0; i < 3; i++) {
    const n = new HyperDHT({ ephemeral: false, firewalled: false, bootstrap });
    await n.ready();
    routers.push(n);
  }

  return {
    bootstrap,
    async destroy() {
      await Promise.all(routers.map((r) => r.destroy()));
      await bootstrapper.destroy();
    },
  };
}

function bindUdpEndpoint() {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket('udp4');
    sock.once('error', reject);
    sock.bind(0, '127.0.0.1', () => {
      sock.off('error', reject);
      resolve({ sock, port: sock.address().port });
    });
  });
}

test('M2 Live E2E: Controller-driven Relay -> Direct live switch (single-owner), matched host/guest transport status, 100/100 voice + continuous game stream + measured gap + host socket cleanup', async () => {
  const net = await createLocalTestnet();
  const relayToken = 'LIVE_TEST_RELAY_TOKEN_SECRET_999';
  const collectedLogs = [];

  const relayDht = new HyperDHT({ ephemeral: false, firewalled: false, bootstrap: net.bootstrap });
  const hostDht = new HyperDHT({ ephemeral: true, firewalled: true, bootstrap: net.bootstrap });
  const guestDht = new HyperDHT({ ephemeral: true, firewalled: true, bootstrap: net.bootstrap });
  let relayGate = null;
  let relayServer = null;
  let host = null;
  let guest = null;
  let failoverGuest = null;
  let hostAppUdp = null;
  let guestAppUdp = null;

  try {
    await Promise.all([relayDht.ready(), hostDht.ready(), guestDht.ready()]);

    relayGate = new BlindRelayGateServer(relayDht, {
      authRequired: true,
      authTokens: [relayToken],
      leaseTtlMs: 30000,
      maxPairs: 16,
    });
    relayServer = relayDht.createServer((sock) => relayGate.acceptSocket(sock));
    await relayServer.listen();
    const relayPubKeyHex = Buffer.from(relayServer.publicKey).toString('hex');

    hostAppUdp = await bindUdpEndpoint();
    guestAppUdp = await bindUdpEndpoint();

    const observedHostSrcPorts = new Set();
    const hostReceivedVoice = new Set();
    const hostReceivedGameSeq = [];
    let joinCount = 0;

    hostAppUdp.sock.on('message', (msg, rinfo) => {
      observedHostSrcPorts.add(rinfo.port);
      const kind = msg[0];
      if (kind === 0x01) {
        joinCount++;
        hostAppUdp.sock.send(Buffer.from([0x02, joinCount]), rinfo.port, rinfo.address);
      } else if (kind === 0x10) {
        const seq = msg.readUInt32BE(1);
        hostReceivedVoice.add(seq);
        hostAppUdp.sock.send(msg, rinfo.port, rinfo.address);
      } else if (kind === 0x20) {
        const seq = msg.readUInt32BE(1);
        hostReceivedGameSeq.push(seq);
        hostAppUdp.sock.send(msg, rinfo.port, rinfo.address);
      }
    });

    const sharedRelayEntry = {
      name: 'stand-relay-1',
      publicKey: relayPubKeyHex,
      token: relayToken,
      priority: 10,
      enabled: true,
    };

    host = await createRelayAwareHost({
      dht: hostDht,
      quicPort: hostAppUdp.port,
      shareLocalAddress: false,
      sessionIdleTimeoutMs: 180,
      profile: { ...DEFAULTS, externalRelays: [sharedRelayEntry] },
    });

    // Phase 1: Block direct holepunching on host so RouteController MUST win via BlindRelayGateServer!
    host.server._neverPunch = true;

    const statuses = [];
    guest = await createRelayAwareGuest({
      dht: guestDht,
      hostPublicKey: host.publicKeyHex,
      quicPort: guestAppUdp.port,
      fastOpen: false,
      lan: false,
      ipcVersion: 2,
      profile: {
        ...DEFAULTS,
        transportPolicy: 'auto',
        relayStartDelayMs: 120,
        directTimeoutMs: 900,
        probeTimeoutMs: 2000,
        relayTimeoutMs: 6000,
        retryCount: 0,
        upgradeIntervalMs: 350,
        totalConnectBudgetMs: 15000,
        externalRelays: [sharedRelayEntry],
      },
      logFn: (line) => collectedLogs.push(line),
      onStatus: (rec) => statuses.push(rec.status),
    });

    const initialBridgePort = guest.localPort;
    const winner = await guest.connect();
    assert.equal(winner.status, ROUTE_STATUS.CONNECTED_RELAY_EXTERNAL);
    assert.equal(relayGate.stats.pairsActivated >= 1, true, 'BlindRelayGateServer must activate pair');

    // Verify Host and Guest active transport match controller status!
    const [hostSession] = Array.from(host.hostMux.sessions.values());
    assert.ok(hostSession, 'Host session must exist');
    assert.equal(hostSession.activeTransportKind, TRANSPORT_KIND.RELAY_EXTERNAL);
    assert.equal(guest.guestMux.activeTransportKind, TRANSPORT_KIND.RELAY_EXTERNAL);

    // Perform ONE Control::Join + measure bidirectional voice & continuous game stream across controller-driven switch!
    const guestEchoedVoice = new Set();
    const guestEchoedGame = [];
    const voiceArrivalTimes = [];
    let joinAckReceived = false;

    guestAppUdp.sock.on('message', (msg) => {
      if (msg[0] === 0x02) joinAckReceived = true;
      else if (msg[0] === 0x10) {
        guestEchoedVoice.add(msg.readUInt32BE(1));
        voiceArrivalTimes.push(Date.now());
      } else if (msg[0] === 0x20) {
        guestEchoedGame.push(msg.readUInt32BE(1));
      }
    });

    guestAppUdp.sock.send(Buffer.from([0x01, 0x01]), initialBridgePort, '127.0.0.1');
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(joinAckReceived, true, 'Initial Control::Join must succeed over blind-relay');
    assert.equal(joinCount, 1);

    const sendVoice = (seq) => {
      const pkt = Buffer.alloc(64);
      pkt[0] = 0x10;
      pkt.writeUInt32BE(seq, 1);
      guestAppUdp.sock.send(pkt, initialBridgePort, '127.0.0.1');
    };
    const sendGameFrame = (seq) => {
      const pkt = Buffer.alloc(128);
      pkt[0] = 0x20;
      pkt.writeUInt32BE(seq, 1);
      guestAppUdp.sock.send(pkt, initialBridgePort, '127.0.0.1');
    };

    // Phase 1 traffic over Relay (50 voice datagrams + 11 game frames)
    for (let i = 1; i <= 50; i++) {
      sendVoice(i);
      if (i % 5 === 0) sendGameFrame(i / 5);
      await new Promise((r) => setTimeout(r, 10));
    }
    sendGameFrame(11);

    const relayBytesPhase1 = relayGate.getStats().bytesRelayed;
    assert.ok(relayBytesPhase1 > 0, `Expected relayGate.bytesRelayed > 0, got ${relayBytesPhase1}`);

    // Phase 2: Lift direct block -> let RouteController AUTOMATICALLY upgrade via commitRoute!
    const upgradePromise = new Promise((resolve, reject) => {
      const t = setTimeout(
        () => reject(new Error(`Controller auto-upgrade timeout, statuses=${JSON.stringify(statuses)}`)),
        8000
      );
      const onStatus = (rec) => {
        if (rec.status === ROUTE_STATUS.CONNECTED_DIRECT) {
          clearTimeout(t);
          guest.controller.off('status', onStatus);
          resolve();
        }
      };
      guest.controller.on('status', onStatus);
    });

    host.server._neverPunch = false;

    // Keep sending voice & game traffic RIGHT THROUGH the live controller-driven upgrade!
    sendGameFrame(12);
    for (let i = 51; i <= 100; i++) {
      sendVoice(i);
      if (i % 5 === 0) sendGameFrame(i / 5 + 2);
      await new Promise((r) => setTimeout(r, 15));
    }

    await upgradePromise;
    await new Promise((r) => setTimeout(r, 350));

    // Compute measured max inter-packet voice gap across the live switch
    let maxVoiceGapMs = 0;
    for (let i = 1; i < voiceArrivalTimes.length; i++) {
      const gap = voiceArrivalTimes[i] - voiceArrivalTimes[i - 1];
      if (gap > maxVoiceGapMs) maxVoiceGapMs = gap;
    }

    assert.equal(guest.controller.status, ROUTE_STATUS.CONNECTED_DIRECT);
    assert.equal(guest.localPort, initialBridgePort, 'Guest local UDP port MUST NOT change');
    assert.equal(guest.guestMux.activeTransportKind, TRANSPORT_KIND.DIRECT);
    assert.equal(hostSession.activeTransportKind, TRANSPORT_KIND.DIRECT, 'Host activeTransportKind must match Direct');
    assert.equal(guest.guestMux.stats.switches, 1);
    assert.equal(host.hostMux.stats.switches, 1);
    assert.equal(hostReceivedVoice.size, 100, `Host must receive 100/100 voice datagrams (got ${hostReceivedVoice.size})`);
    assert.equal(guestEchoedVoice.size, 100, `Guest must receive 100/100 echoed voice datagrams (got ${guestEchoedVoice.size})`);
    assert.equal(joinCount, 1, 'Must NOT require re-Join across controller-driven Relay -> Direct upgrade');
    assert.equal(observedHostSrcPorts.size, 1, 'Host Quinn MUST observe 1 persistent loopback UDP port');
    assert.equal(hostReceivedGameSeq.length, 22, 'All 22 continuous game frames must arrive');
    assert.equal(guestEchoedGame.length, 22, 'All 22 continuous game echoes must arrive');
    assert.ok(maxVoiceGapMs < 1500, `Voice switch gap unexpectedly large: ${maxVoiceGapMs}ms`);

    // Close primary guest and verify HostTunnelMux evicts its loopback UDP socket back to baseline 0!
    guest.close();
    guest = null;
    await new Promise((r) => setTimeout(r, 450));
    assert.equal(host.hostMux.stats.activeUdpSockets, 0, 'Host loopback UDP sockets must return to 0 after guest leaves');

    // Step D: Verify failover from dead relay #1 -> live relay #2 while direct is blocked again
    host.server._neverPunch = true;
    const deadRelayKey = crypto.randomBytes(32).toString('hex');
    failoverGuest = await createRelayAwareGuest({
      dht: guestDht,
      hostPublicKey: host.publicKeyHex,
      quicPort: guestAppUdp.port,
      fastOpen: false,
      lan: false,
      profile: {
        ...DEFAULTS,
        transportPolicy: 'force-relay',
        probeTimeoutMs: 1200,
        relayTimeoutMs: 6000,
        retryCount: 0,
        externalRelays: [
          { name: 'dead-relay-1', publicKey: deadRelayKey, priority: 1, enabled: true },
          { name: 'live-relay-2', publicKey: relayPubKeyHex, token: relayToken, priority: 2, enabled: true },
        ],
      },
      logFn: (line) => collectedLogs.push(line),
    });
    const won = await failoverGuest.connect();
    assert.equal(won.status, ROUTE_STATUS.CONNECTED_RELAY_EXTERNAL);
    assert.equal(won.candidate, 'live-relay-2');
    failoverGuest.close();
    failoverGuest = null;

    // Step E: Log hygiene — ZERO keys, ZERO tokens in logs
    const fullLog = collectedLogs.join('\n');
    assert.equal(fullLog.includes(relayToken), false, 'Relay token must NEVER appear in logs');
    assert.equal(fullLog.includes(relayPubKeyHex), false, 'Relay publicKey must NEVER appear in logs');
    assert.equal(fullLog.includes(host.publicKeyHex), false, 'Host publicKey must NEVER appear in logs');
  } finally {
    if (failoverGuest) failoverGuest.close();
    if (guest) guest.close();
    if (host) await host.close();
    if (relayGate) relayGate.close();
    if (relayServer) await relayServer.close();
    if (hostAppUdp) hostAppUdp.sock.close();
    if (guestAppUdp) guestAppUdp.sock.close();
    await Promise.all([relayDht.destroy(), hostDht.destroy(), guestDht.destroy()]);
    await net.destroy();
  }
});

test('M2 Live E2E: Pre-Activation Gate rejects wrong token (ERR_RELAY_AUTH), replay token, expired lease, limit overflow (ERR_RELAY_LIMIT), unlisted allowlist key, parallel distinct keys, and empty externalRelays', async () => {
  const net = await createLocalTestnet();
  const validToken = 'VALID_GATE_TOKEN_ABC';

  const relayDht = new HyperDHT({ ephemeral: false, firewalled: false, bootstrap: net.bootstrap });
  const hostDht = new HyperDHT({ ephemeral: true, firewalled: false, bootstrap: net.bootstrap });
  const guestDht = new HyperDHT({ ephemeral: true, firewalled: false, bootstrap: net.bootstrap });
  let relayGate = null;
  let relayServer = null;
  let hostEmptyAllow = null;
  let directGuest = null;

  try {
    await Promise.all([relayDht.ready(), hostDht.ready(), guestDht.ready()]);

    relayGate = new BlindRelayGateServer(relayDht, {
      authRequired: true,
      authTokens: [validToken],
      maxPairs: 4,
      leaseTtlMs: 250,
    });
    relayServer = relayDht.createServer((sock) => relayGate.acceptSocket(sock));
    await relayServer.listen();
    const relayPubKeyBuf = Buffer.from(relayServer.publicKey);

    // 1. Wrong token -> ERR_RELAY_AUTH
    const badAuth = await probeAndAuthenticateRelay(guestDht, relayPubKeyBuf, {
      token: 'WRONG_TOKEN_XYZ',
      timeoutMs: 3000,
    });
    assert.equal(badAuth.ok, false);
    assert.equal(badAuth.code, ROUTE_STATUS.ERR_RELAY_AUTH);
    assert.equal(relayGate.stats.pairsActivated, 0);

    // 2. Lease expiry -> rejected synchronously BEFORE stream creation
    const shortAuth = await probeAndAuthenticateRelay(guestDht, relayPubKeyBuf, {
      token: validToken,
      timeoutMs: 3000,
    });
    assert.equal(shortAuth.ok, true);
    await new Promise((r) => setTimeout(r, 320));

    const expiredSock = guestDht.connect(relayPubKeyBuf);
    await new Promise((res, rej) => {
      expiredSock.once('open', res);
      expiredSock.once('error', rej);
    });
    const expiredClient = blindRelay.Client.from(expiredSock, { id: expiredSock.publicKey });
    const dummyStream = guestDht.createRawStream({ framed: true });
    const expiredReq = expiredClient.pair(true, blindRelay.token(), dummyStream);
    await new Promise((resolve) => {
      expiredReq.on('data', () => {});
      expiredReq.once('error', resolve);
      expiredReq.once('close', resolve);
      setTimeout(resolve, 1000);
    });
    dummyStream.destroy();
    expiredSock.destroy();
    assert.equal(relayGate.stats.preActivationRejected >= 1, true);
    assert.equal(relayGate.stats.pairsActivated, 0);

    // 3. One-time pairing token anti-replay check
    relayGate.leaseTtlMs = 15000;
    const reuseToken = blindRelay.token();
    const reuseTokenHash = crypto.createHash('sha256').update(reuseToken).digest('hex');
    relayGate._markTokenConsumed(reuseTokenHash);
    const okAuthAgain = await probeAndAuthenticateRelay(guestDht, relayPubKeyBuf, {
      token: validToken,
      timeoutMs: 3000,
    });
    assert.equal(okAuthAgain.ok, true);

    const replaySock = guestDht.connect(relayPubKeyBuf);
    await new Promise((res, rej) => {
      replaySock.once('open', res);
      replaySock.once('error', rej);
    });
    const replayClient = blindRelay.Client.from(replaySock, { id: replaySock.publicKey });
    const replayRaw = guestDht.createRawStream({ framed: true });
    const replayReq = replayClient.pair(true, reuseToken, replayRaw);
    await new Promise((resolve) => {
      replayReq.on('data', () => {});
      replayReq.once('error', resolve);
      replayReq.once('close', resolve);
      setTimeout(resolve, 1000);
    });
    replayRaw.destroy();
    replaySock.destroy();
    assert.equal(relayGate.stats.replayRejected >= 1, true);
    assert.equal(relayGate.stats.pairsActivated, 0);

    // 4. Host with empty allowlist rejects unlisted relayThrough offer
    let hostRejectedRelay = false;
    hostEmptyAllow = await createRelayAwareHost({
      dht: hostDht,
      quicPort: 59999,
      profile: { ...DEFAULTS, externalRelays: [] },
      onRelayRejected: () => {
        hostRejectedRelay = true;
      },
    });

    const rejectedStream = guestDht.connect(Buffer.from(hostEmptyAllow.publicKeyHex, 'hex'), {
      keyPair: HyperDHT.keyPair(),
      relayThrough: relayPubKeyBuf,
    });
    await new Promise((resolve) => {
      const t = setTimeout(resolve, 2500);
      rejectedStream.once('error', () => { clearTimeout(t); resolve(); });
      rejectedStream.once('close', () => { clearTimeout(t); resolve(); });
    });
    rejectedStream.destroy();
    assert.equal(hostRejectedRelay, true);

    // 5. Parallel attempts with DISTINCT attemptKeyPair
    const hostKeyBuf = Buffer.from(hostEmptyAllow.publicKeyHex, 'hex');
    const p1 = guestDht.connect(hostKeyBuf, { keyPair: HyperDHT.keyPair() });
    const p2 = guestDht.connect(hostKeyBuf, { keyPair: HyperDHT.keyPair() });
    await Promise.all([
      new Promise((res, rej) => { p1.once('open', res); p1.once('error', rej); }),
      new Promise((res, rej) => { p2.once('open', res); p2.once('error', rej); }),
    ]);
    p1.destroy();
    p2.destroy();

    // 6. Empty externalRelays works cleanly on direct path
    directGuest = await createRelayAwareGuest({
      dht: guestDht,
      hostPublicKey: hostEmptyAllow.publicKeyHex,
      quicPort: 59998,
      profile: { ...DEFAULTS, externalRelays: [] },
    });
    const directWon = await directGuest.connect();
    assert.equal(directWon.status, ROUTE_STATUS.CONNECTED_DIRECT);
    directGuest.close();
    directGuest = null;

    // 7. Limit enforcement -> ERR_RELAY_LIMIT
    relayGate.maxPairs = 0;
    const limitRes = await probeAndAuthenticateRelay(guestDht, relayPubKeyBuf, {
      token: validToken,
      timeoutMs: 3000,
    });
    assert.equal(limitRes.ok, false);
    assert.equal(limitRes.code, ROUTE_STATUS.ERR_RELAY_LIMIT);
  } finally {
    if (directGuest) directGuest.close();
    if (hostEmptyAllow) await hostEmptyAllow.close();
    if (relayGate) relayGate.close();
    if (relayServer) await relayServer.close();
    await Promise.all([relayDht.destroy(), hostDht.destroy(), guestDht.destroy()]);
    await net.destroy();
  }
});
