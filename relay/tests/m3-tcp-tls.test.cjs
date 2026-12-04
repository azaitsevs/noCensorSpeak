'use strict';

/**
 * M3 Live TCP/TLS 443 Tunnel (D3) & Relay Server (D4) Test Suite
 *
 * Covers:
 * 1. First host registration with independent server-side `rendezvousId` recomputation,
 *    Ed25519 challenge-response proof, 62B (<=96B) `guestTicket` issuance, and `ERR_HOST_CONFLICT`
 *    / `ERR_RELAY_AUTH` hijack rejections.
 * 2. Full clean-profile guest flow (`externalRelays: []`) from `PV5` invite with UDP completely
 *    disabled (`dht = null`), 2 relays in invite where ONLY relay #1 owns `guestTicket` (proving
 *    relay #0 NEVER receives the ticket!), failover to relay #1, 100/100 voice + 25/25 game stream.
 * 3. TLS cert verification BEFORE sending a single byte of local permanent token (`0 bytes leaked`),
 *    plus `ERR_RELAY_AUTH`, `ERR_RELAY_LIMIT`, and `TtlDatagramQueue` drop-oldest stale eviction.
 * 4. Controller-driven live upgrade `TCP/TLS 443 -> Direct HyperDHT` on the SAME loopback UDP port
 *    without re-Join (`joinCount === 1`, `observedHostSrcPorts.size === 1`).
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const dgram = require('node:dgram');
const tls = require('node:tls');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');

const requireOverlay = require('./overlay-require.cjs');
const HyperDHT = requireOverlay('hyperdht');
const { TcpRelayServer, issueGuestTicket } = require('../relay-server/tcp-relay.cjs');
const { startUnifiedRelayServer } = require('../relay-server/server.cjs');
const {
  ALPN_PROTOCOL,
  MAX_GUEST_TICKET_BYTES,
  MAX_TUNNEL_PAYLOAD_BYTES,
  TCP_FRAME,
  CRED_KIND,
  TtlDatagramQueue,
  TcpRelayDuplexStream,
  TcpRelayHostClient,
  connectTcpRelayGuest,
  computeRendezvousId,
} = require('../overlay/tcp-tunnel.cjs');
const { encodePv5String, decodePv5String } = require('../overlay/pv5.cjs');
const { createRelayAwareHost, createRelayAwareGuest } = require('../overlay/bridge-adapter.cjs');
const {
  TRANSPORT_KIND,
  FRAME_TYPE,
  encodeRebindFrame,
  encodeSwitchCommitFrame,
} = require('../overlay/session-framing.cjs');
const { ROUTE_STATUS } = require('../overlay/route-controller.cjs');
const { DEFAULTS } = require('../config/validate-profile.cjs');

function generateSelfSignedCert(cn = '127.0.0.1') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-tls-'));
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  try {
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
        '2',
        '-nodes',
        '-subj',
        `/CN=${cn}`,
        '-addext',
        `subjectAltName=${san}`,
      ],
      { stdio: 'ignore' }
    );
    const key = fs.readFileSync(keyPath);
    const cert = fs.readFileSync(certPath);
    const x509 = new crypto.X509Certificate(cert);
    const pinSha256 = crypto.createHash('sha256').update(x509.raw).digest('hex').toLowerCase();
    return { key, cert, pinSha256 };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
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

test('M3 TCP/TLS 443: Independent rendezvousId + Ed25519 host proof + ERR_HOST_CONFLICT hijack protection + <=96B guestTicket', async () => {
  const creds = generateSelfSignedCert('127.0.0.1');
  const hostToken = 'M3_HOST_TOKEN_SECRET_001';
  const server = new TcpRelayServer({
    tlsKey: creds.key,
    tlsCert: creds.cert,
    authRequired: true,
    authTokens: [hostToken],
    maxPairs: 16,
  });
  const addr = await server.listen(0, '127.0.0.1');
  const endpoint = `127.0.0.1:${addr.port}`;

  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);
  const realHostKeys = HyperDHT.keyPair();
  const attackerKeys = HyperDHT.keyPair();

  const realHost = new TcpRelayHostClient({
    endpoint,
    tlsPinSha256: creds.pinSha256,
    authToken: hostToken,
    roomId,
    certFingerprint,
    hostKeyPair: realHostKeys,
    wantGuestTicket: true,
  });

  try {
    const reg = await realHost.start(5000);
    assert.ok(Buffer.isBuffer(reg.guestTicket), 'Host must receive binary guestTicket');
    assert.ok(
      reg.guestTicket.length > 0 && reg.guestTicket.length <= MAX_GUEST_TICKET_BYTES,
      `guestTicket must be <= ${MAX_GUEST_TICKET_BYTES}B (got ${reg.guestTicket.length}B)`
    );
    assert.equal(server.stats.roomsRegistered, 1);

    // Hijacker 1: tries to register same (roomId, certFingerprint) with a DIFFERENT hostDhtPubKey -> ERR_HOST_CONFLICT!
    const hijacker = new TcpRelayHostClient({
      endpoint,
      tlsPinSha256: creds.pinSha256,
      authToken: hostToken,
      roomId,
      certFingerprint,
      hostKeyPair: attackerKeys,
      wantGuestTicket: false,
    });
    await assert.rejects(() => hijacker.start(5000), (err) => err && err.code === 'ERR_HOST_CONFLICT');
    hijacker.close();
    assert.equal(server.stats.hostConflicts, 1);

    // Hijacker 2: claims realHost's publicKey but signs with attacker's wrong secretKey -> ERR_RELAY_AUTH!
    const forgedKeyHost = new TcpRelayHostClient({
      endpoint,
      tlsPinSha256: creds.pinSha256,
      authToken: hostToken,
      roomId,
      certFingerprint,
      hostKeyPair: {
        publicKey: realHostKeys.publicKey,
        secretKey: attackerKeys.secretKey,
      },
      wantGuestTicket: false,
    });
    await assert.rejects(() => forgedKeyHost.start(5000), (err) => err && err.code === 'ERR_RELAY_AUTH');
    forgedKeyHost.close();
  } finally {
    realHost.close();
    await server.close();
  }
});

test('M3 TCP/TLS 443: Full clean-profile guest flow via PV5 with UDP COMPLETELY DISABLED + strict 2-relay guestTicket binding + 100/100 voice & continuous game stream', async () => {
  const credsA = generateSelfSignedCert('127.0.0.1');
  const credsB = generateSelfSignedCert('127.0.0.1');
  const ownerToken = 'OWNER_PERMANENT_TOKEN_MUST_NOT_LEAK';

  // Relay A (index 0 in PV5): does NOT own the guestTicket and requires auth -> MUST NEVER receive Relay B's guestTicket!
  const relayA = new TcpRelayServer({
    tlsKey: credsA.key,
    tlsCert: credsA.cert,
    authRequired: true,
    authTokens: ['OTHER_RELAY_TOKEN'],
  });
  const addrA = await relayA.listen(0, '127.0.0.1');
  const endpointA = `127.0.0.1:${addrA.port}`;

  // Relay B (index 1 in PV5): issuing relay where host registers!
  const relayB = new TcpRelayServer({
    tlsKey: credsB.key,
    tlsCert: credsB.cert,
    authRequired: true,
    authTokens: [ownerToken],
  });
  const addrB = await relayB.listen(0, '127.0.0.1');
  const endpointB = `127.0.0.1:${addrB.port}`;

  // Spy on Relay A's _onFrame to verify it NEVER receives CRED_KIND.GUEST_TICKET!
  let relayASawGuestTicket = false;
  const origOnFrameA = relayA._onFrame.bind(relayA);
  relayA._onFrame = (conn, type, body) => {
    if (type === 0x05 /* GUEST_HELLO */ && body.length > 50 && body[49] === CRED_KIND.GUEST_TICKET) {
      relayASawGuestTicket = true;
    }
    return origOnFrameA(conn, type, body);
  };

  const hostAppUdp = await bindUdpEndpoint();
  const guestAppUdp = await bindUdpEndpoint();
  const hostVoiceRx = new Set();
  const hostGameRx = [];
  let joinCount = 0;

  hostAppUdp.sock.on('message', (msg, rinfo) => {
    if (msg[0] === 0x01) {
      joinCount++;
      hostAppUdp.sock.send(Buffer.from([0x02, joinCount]), rinfo.port, '127.0.0.1');
    } else if (msg[0] === 0x10) {
      hostVoiceRx.add(msg.readUInt32BE(1));
      hostAppUdp.sock.send(msg, rinfo.port, '127.0.0.1');
    } else if (msg[0] === 0x20) {
      hostGameRx.push(msg.readUInt32BE(1));
      hostAppUdp.sock.send(msg, rinfo.port, '127.0.0.1');
    }
  });

  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);
  const joinSecret = crypto.randomBytes(32);
  const collectedLogs = [];
  let host = null;
  let guest = null;

  try {
    // Host starts with dht = null (UDP completely disabled!) and registers ONLY on Relay B
    host = await createRelayAwareHost({
      dht: null,
      quicPort: hostAppUdp.port,
      roomId,
      certFingerprint,
      tcpRelays: [
        {
          endpoint: endpointB,
          tlsPinSha256: credsB.pinSha256,
          authToken: ownerToken,
          wantGuestTicket: true,
        },
      ],
    });

    const ticketFromB = host.tcpRegistrations[0].guestTicket;
    assert.ok(ticketFromB && ticketFromB.length === 62 && ticketFromB.length <= MAX_GUEST_TICKET_BYTES);

    // Host builds PV5 invite with TWO relays: [Relay A (index 0), Relay B (index 1)]
    // and binds guestTicket strictly to guestTicketRelayIndex = 1!
    const pv5 = encodePv5String({
      localIpv4: '192.168.10.5',
      localPort: hostAppUdp.port,
      roomId,
      joinSecret,
      certFingerprint,
      hostDhtPublicKey: host.keyPair.publicKey,
      capabilities: {
        natType: 'blocked',
        ipv6: 'unsupported',
        udpPortReachable: 'unreachable',
        tcp443Reachable: 'reachable',
      },
      relays: [
        { tcpEndpoint: endpointA, tlsPinSha256: credsA.pinSha256 },
        { tcpEndpoint: endpointB, tlsPinSha256: credsB.pinSha256 },
      ],
      guestTicket: ticketFromB,
      guestTicketRelayIndex: 1,
    });
    // Owner permanent token MUST NEVER appear in PV5!
    assert.equal(pv5.includes(ownerToken), false);

    // Guest has a COMPLETELY CLEAN profile (externalRelays: []) and ZERO UDP (dht: null)!
    const decoded = decodePv5String(pv5);
    assert.equal(decoded.guestTicketRelayIndex, 1);

    const guestRvId = computeRendezvousId({
      roomId: decoded.roomId,
      certFingerprint: decoded.certFingerprint,
      hostDhtPubKey: decoded.hostDhtPublicKey,
    });

    guest = await createRelayAwareGuest({
      dht: null, // UDP completely disabled!
      hostPublicKey: decoded.hostDhtPublicKey,
      quicPort: guestAppUdp.port,
      profile: {
        ...DEFAULTS,
        transportPolicy: 'tcp-only',
        externalRelays: [],
        relayTimeoutMs: 6000,
        totalConnectBudgetMs: 15000,
      },
      inviteRelays: decoded.relays,
      inviteGuestTicket: decoded.guestTicket,
      inviteGuestTicketRelayIndex: decoded.guestTicketRelayIndex,
      rendezvousId: guestRvId,
      ipcVersion: 2,
      logFn: (line) => collectedLogs.push(line),
    });

    const winner = await guest.connect();
    assert.equal(winner.routeType, 'tcp_443');
    assert.equal(winner.status, ROUTE_STATUS.CONNECTED_RELAY_EXTERNAL);
    assert.equal(winner.candidate, 'invite-1');

    // Critical security proof: Relay A was tried first (and rejected with ERR_RELAY_AUTH),
    // yet NEVER received Relay B's guestTicket!
    assert.equal(relayA.stats.authRejected >= 1, true, 'Relay A must have rejected guest without ticket');
    assert.equal(relayASawGuestTicket, false, 'Relay B guestTicket MUST NEVER be sent to Relay A');
    assert.equal(relayB.stats.pairsActivated, 1, 'Relay B must activate pair using its guestTicket');

    // Run real JOIN + 100/100 voice datagrams + 25/25 continuous game frames with ZERO UDP!
    const guestVoiceEcho = new Set();
    const guestGameEcho = [];
    let joinOk = false;
    guestAppUdp.sock.on('message', (msg) => {
      if (msg[0] === 0x02) joinOk = true;
      else if (msg[0] === 0x10) guestVoiceEcho.add(msg.readUInt32BE(1));
      else if (msg[0] === 0x20) guestGameEcho.push(msg.readUInt32BE(1));
    });

    guestAppUdp.sock.send(Buffer.from([0x01, 0x01]), guest.localPort, '127.0.0.1');
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(joinOk, true);
    assert.equal(joinCount, 1);

    for (let i = 1; i <= 100; i++) {
      const vp = Buffer.alloc(64);
      vp[0] = 0x10;
      vp.writeUInt32BE(i, 1);
      guestAppUdp.sock.send(vp, guest.localPort, '127.0.0.1');
      if (i % 4 === 0) {
        const gp = Buffer.alloc(128);
        gp[0] = 0x20;
        gp.writeUInt32BE(i / 4, 1);
        guestAppUdp.sock.send(gp, guest.localPort, '127.0.0.1');
      }
      await new Promise((r) => setTimeout(r, 4));
    }

    await new Promise((r) => setTimeout(r, 300));
    assert.equal(hostVoiceRx.size, 100, `Expected 100/100 voice datagrams over TCP/TLS 443, got ${hostVoiceRx.size}`);
    assert.equal(guestVoiceEcho.size, 100, `Expected 100/100 echoed voice over TCP/TLS 443, got ${guestVoiceEcho.size}`);
    assert.equal(hostGameRx.length, 25);
    assert.equal(guestGameEcho.length, 25);
    assert.ok(relayB.stats.bytesRelayed > 0);
    assert.ok(relayB.stats.datagramsRelayed >= 200);

    // Log hygiene check
    const logs = collectedLogs.join('\n');
    assert.equal(logs.includes(ownerToken), false);
    assert.equal(logs.includes(ticketFromB.toString('base64url')), false);
  } finally {
    if (guest) guest.close();
    if (host) await host.close();
    hostAppUdp.sock.close();
    guestAppUdp.sock.close();
    await Promise.all([relayA.close(), relayB.close()]);
  }
});

test('M3 TCP/TLS 443: Wrong TLS pin aborts BEFORE sending 1 byte of local token + ERR_RELAY_AUTH / ERR_RELAY_LIMIT + TTL drop-oldest queue', async () => {
  const rogueCreds = generateSelfSignedCert('127.0.0.1');
  const trustedCreds = generateSelfSignedCert('127.0.0.1');
  const localSecretToken = 'LOCAL_PERMANENT_TOKEN_DO_NOT_LEAK_ON_BAD_TLS';

  // 1. Rogue TLS server measures exact application bytes received from client
  let bytesReceivedByRogue = 0;
  const rogueServer = tls.createServer(
    {
      key: rogueCreds.key,
      cert: rogueCreds.cert,
      ALPNProtocols: [ALPN_PROTOCOL],
      minVersion: 'TLSv1.3',
    },
    (sock) => {
      sock.on('data', (chunk) => {
        bytesReceivedByRogue += chunk.length;
      });
    }
  );
  await new Promise((res) => rogueServer.listen(0, '127.0.0.1', res));
  const rogueEndpoint = `127.0.0.1:${rogueServer.address().port}`;

  // 2. Trusted TCP relay server for auth & limit checks
  const trustedServer = new TcpRelayServer({
    tlsKey: trustedCreds.key,
    tlsCert: trustedCreds.cert,
    authRequired: true,
    authTokens: [localSecretToken],
    maxPairs: 1,
  });
  const trustedAddr = await trustedServer.listen(0, '127.0.0.1');
  const trustedEndpoint = `127.0.0.1:${trustedAddr.port}`;

  try {
    // Client expects trustedCreds.pinSha256, connects to rogueServer (different cert!)
    const profileWithPin = {
      ...DEFAULTS,
      externalRelays: [
        {
          name: 'pinned-relay',
          tcpEndpoint: rogueEndpoint,
          tlsPinSha256: trustedCreds.pinSha256,
          token: localSecretToken,
          priority: 1,
          enabled: true,
        },
      ],
    };

    await assert.rejects(
      () =>
        connectTcpRelayGuest({
          candidate: { tcpEndpoint: rogueEndpoint, tlsPinSha256: trustedCreds.pinSha256 },
          profile: profileWithPin,
          rendezvousId: crypto.randomBytes(32),
          sessionId: crypto.randomBytes(16),
          timeoutMs: 3000,
        }),
      (err) => err && err.code === 'ERR_RELAY_AUTH'
    );
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(
      bytesReceivedByRogue,
      0,
      `Client MUST NOT send a single byte of credentials when TLS pin fails (sent ${bytesReceivedByRogue}B)`
    );

    // Wrong token on trusted TLS server -> ERR_RELAY_AUTH
    await assert.rejects(
      () =>
        connectTcpRelayGuest({
          candidate: { tcpEndpoint: trustedEndpoint, tlsPinSha256: trustedCreds.pinSha256 },
          profile: {
            ...DEFAULTS,
            externalRelays: [
              {
                name: 'trusted',
                tcpEndpoint: trustedEndpoint,
                tlsPinSha256: trustedCreds.pinSha256,
                token: 'WRONG_LOCAL_TOKEN',
                priority: 1,
                enabled: true,
              },
            ],
          },
          rendezvousId: crypto.randomBytes(32),
          sessionId: crypto.randomBytes(16),
          timeoutMs: 3000,
        }),
      (err) => err && err.code === 'ERR_RELAY_AUTH'
    );

    // maxPairs = 0 -> ERR_RELAY_LIMIT
    trustedServer.maxPairs = 0;
    await assert.rejects(
      () =>
        connectTcpRelayGuest({
          candidate: { tcpEndpoint: trustedEndpoint, tlsPinSha256: trustedCreds.pinSha256 },
          profile: {
            ...DEFAULTS,
            externalRelays: [
              {
                name: 'trusted',
                tcpEndpoint: trustedEndpoint,
                tlsPinSha256: trustedCreds.pinSha256,
                token: localSecretToken,
                priority: 1,
                enabled: true,
              },
            ],
          },
          rendezvousId: crypto.randomBytes(32),
          sessionId: crypto.randomBytes(16),
          timeoutMs: 3000,
        }),
      (err) => err && err.code === 'ERR_RELAY_LIMIT'
    );

    // TTL queue drops stale packets older than voiceMaxLatencyMs (80ms) and caps queue at 64 KiB
    let fakeNow = 1000;
    const queue = new TtlDatagramQueue({
      voiceMaxLatencyMs: 80,
      maxQueueBytes: 1024,
      nowFn: () => fakeNow,
    });
    for (let i = 0; i < 10; i++) {
      queue.enqueue(Buffer.alloc(100, i), true);
    }
    // Advance clock past voiceMaxLatencyMs -> all 10 stale packets must be dropped!
    fakeNow = 1200;
    queue.enqueue(Buffer.alloc(100, 0xee), true);
    const written = [];
    const fakeSock = {
      destroyed: false,
      writableLength: 0,
      write(b) {
        written.push(b);
        return true;
      },
    };
    queue.flushToSocket(fakeSock);
    const metrics = queue.getMetrics();
    assert.equal(metrics.droppedStale, 10, 'All 10 stale voice packets > 80ms must be dropped');
    assert.equal(written.length, 1, 'Only the fresh packet must be flushed');
    assert.ok(metrics.maxQueueAgeMs <= 80, `Flushed queue age must stay <= 80ms (got ${metrics.maxQueueAgeMs})`);
  } finally {
    await new Promise((r) => rogueServer.close(r));
    await trustedServer.close();
  }
});

test('M3 TCP/TLS 443: Controller-driven live upgrade TCP/TLS 443 -> Direct HyperDHT on same UDP port without re-Join', async () => {
  const creds = generateSelfSignedCert('127.0.0.1');
  const token = 'UPGRADE_TCP_TO_DIRECT_TOKEN';
  const tcpServer = new TcpRelayServer({
    tlsKey: creds.key,
    tlsCert: creds.cert,
    authRequired: true,
    authTokens: [token],
  });
  const tcpAddr = await tcpServer.listen(0, '127.0.0.1');
  const tcpEndpoint = `127.0.0.1:${tcpAddr.port}`;

  // Minimal local HyperDHT testnet for Direct upgrade
  const bootUdp = await bindUdpEndpoint();
  const bootPort = bootUdp.port;
  bootUdp.sock.close();
  const bootstrapper = HyperDHT.bootstrapper(bootPort, '127.0.0.1');
  await bootstrapper.ready();
  const bootstrap = [{ host: '127.0.0.1', port: bootPort }];
  const routers = [];
  for (let i = 0; i < 3; i++) {
    const r = new HyperDHT({ ephemeral: false, firewalled: false, bootstrap });
    await r.ready();
    routers.push(r);
  }
  const hostDht = new HyperDHT({ ephemeral: true, firewalled: true, bootstrap });
  const guestDht = new HyperDHT({ ephemeral: true, firewalled: true, bootstrap });
  await Promise.all([hostDht.ready(), guestDht.ready()]);

  const hostAppUdp = await bindUdpEndpoint();
  const guestAppUdp = await bindUdpEndpoint();
  const observedHostPorts = new Set();
  const hostVoiceRx = new Set();
  let joinCount = 0;

  hostAppUdp.sock.on('message', (msg, rinfo) => {
    observedHostPorts.add(rinfo.port);
    if (msg[0] === 0x01) {
      joinCount++;
      hostAppUdp.sock.send(Buffer.from([0x02, joinCount]), rinfo.port, '127.0.0.1');
    } else if (msg[0] === 0x10) {
      hostVoiceRx.add(msg.readUInt32BE(1));
      hostAppUdp.sock.send(msg, rinfo.port, '127.0.0.1');
    }
  });

  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);
  let host = null;
  let guest = null;

  try {
    host = await createRelayAwareHost({
      dht: hostDht,
      quicPort: hostAppUdp.port,
      shareLocalAddress: false,
      roomId,
      certFingerprint,
      tcpRelays: [
        {
          endpoint: tcpEndpoint,
          tlsPinSha256: creds.pinSha256,
          authToken: token,
          wantGuestTicket: true,
        },
      ],
    });
    // Block direct initially -> guest MUST fall back to TCP/TLS 443!
    host.server._neverPunch = true;

    const guestTicket = host.tcpRegistrations[0].guestTicket;
    guest = await createRelayAwareGuest({
      dht: guestDht,
      hostPublicKey: host.keyPair.publicKey,
      quicPort: guestAppUdp.port,
      fastOpen: false,
      lan: false,
      profile: {
        ...DEFAULTS,
        transportPolicy: 'auto',
        relayStartDelayMs: 100,
        directTimeoutMs: 700,
        relayTimeoutMs: 5000,
        retryCount: 0,
        upgradeIntervalMs: 300,
        totalConnectBudgetMs: 12000,
        externalRelays: [],
      },
      inviteRelays: [{ tcpEndpoint, tlsPinSha256: creds.pinSha256 }],
      inviteGuestTicket: guestTicket,
      inviteGuestTicketRelayIndex: 0,
      rendezvousId: host.rendezvousId,
      ipcVersion: 2,
    });

    const initialPort = guest.localPort;
    const winner = await guest.connect();
    assert.equal(winner.routeType, 'tcp_443');
    assert.equal(guest.guestMux.activeTransportKind, TRANSPORT_KIND.TCP_443);

    const guestVoiceEcho = new Set();
    let joinOk = false;
    guestAppUdp.sock.on('message', (msg) => {
      if (msg[0] === 0x02) joinOk = true;
      else if (msg[0] === 0x10) guestVoiceEcho.add(msg.readUInt32BE(1));
    });

    guestAppUdp.sock.send(Buffer.from([0x01, 0x01]), initialPort, '127.0.0.1');
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(joinOk, true);

    for (let i = 1; i <= 50; i++) {
      const vp = Buffer.alloc(64);
      vp[0] = 0x10;
      vp.writeUInt32BE(i, 1);
      guestAppUdp.sock.send(vp, initialPort, '127.0.0.1');
      await new Promise((r) => setTimeout(r, 6));
    }

    // Now open Direct path -> RouteController upgrades TCP/TLS 443 -> Direct automatically!
    const upgraded = new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('TCP->Direct upgrade timeout')), 8000);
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

    for (let i = 51; i <= 100; i++) {
      const vp = Buffer.alloc(64);
      vp[0] = 0x10;
      vp.writeUInt32BE(i, 1);
      guestAppUdp.sock.send(vp, initialPort, '127.0.0.1');
      await new Promise((r) => setTimeout(r, 12));
    }

    await upgraded;
    await new Promise((r) => setTimeout(r, 300));

    assert.equal(guest.controller.status, ROUTE_STATUS.CONNECTED_DIRECT);
    assert.equal(guest.localPort, initialPort);
    assert.equal(joinCount, 1, 'Zero re-Join across TCP/TLS 443 -> Direct upgrade');
    assert.equal(observedHostPorts.size, 1, 'Single persistent loopback UDP port on host');
    assert.equal(hostVoiceRx.size, 100);
    assert.equal(guestVoiceEcho.size, 100);
  } finally {
    if (guest) guest.close();
    if (host) await host.close();
    hostAppUdp.sock.close();
    guestAppUdp.sock.close();
    await Promise.all([
      hostDht.destroy(),
      guestDht.destroy(),
      ...routers.map((r) => r.destroy()),
      bootstrapper.destroy(),
    ]);
    await tcpServer.close();
  }
});

test('M3.1 Auth & Single-Record TLS Policy: Permanent local token E2E succeeds + Invite pin NEVER overrides local CA+SNI policy (0 bytes leaked)', async () => {
  const trustedCreds = generateSelfSignedCert('127.0.0.1');
  const rogueCreds = generateSelfSignedCert('127.0.0.1');
  const localToken = 'PERMANENT_LOCAL_TOKEN_M31_AUTH';

  const trustedServer = new TcpRelayServer({
    tlsKey: trustedCreds.key,
    tlsCert: trustedCreds.cert,
    authRequired: true,
    authTokens: [localToken],
  });
  const trustedAddr = await trustedServer.listen(0, '127.0.0.1');
  const trustedEndpoint = `127.0.0.1:${trustedAddr.port}`;

  // Rogue TLS server that checks if client leaks even 1 byte when invite supplies rogue pin
  let rogueBytesReceived = 0;
  const rogueServer = tls.createServer(
    {
      key: rogueCreds.key,
      cert: rogueCreds.cert,
      ALPNProtocols: [ALPN_PROTOCOL],
      minVersion: 'TLSv1.3',
    },
    (sock) => {
      sock.on('data', (chunk) => {
        rogueBytesReceived += chunk.length;
      });
    }
  );
  await new Promise((res) => rogueServer.listen(0, '127.0.0.1', res));
  const rogueEndpoint = `127.0.0.1:${rogueServer.address().port}`;

  const hostAppUdp = await bindUdpEndpoint();
  const guestAppUdp = await bindUdpEndpoint();
  const rxCount = new Set();
  hostAppUdp.sock.on('message', (msg, rinfo) => {
    if (msg[0] === 0x10) {
      rxCount.add(msg.readUInt32BE(1));
      hostAppUdp.sock.send(msg, rinfo.port, '127.0.0.1');
    }
  });

  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);
  let host = null;
  let guest = null;

  try {
    // 1. Positive E2E with PERMANENT LOCAL TOKEN (NO guestTicket!)
    host = await createRelayAwareHost({
      dht: null,
      quicPort: hostAppUdp.port,
      roomId,
      certFingerprint,
      tcpRelays: [
        {
          endpoint: trustedEndpoint,
          tlsPinSha256: trustedCreds.pinSha256,
          authToken: localToken,
          wantGuestTicket: false, // NO guestTicket issued!
        },
      ],
    });

    guest = await createRelayAwareGuest({
      dht: null,
      hostPublicKey: host.keyPair.publicKey,
      quicPort: guestAppUdp.port,
      profile: {
        ...DEFAULTS,
        transportPolicy: 'tcp-only',
        externalRelays: [
          {
            name: 'my-trusted-tcp',
            tcpEndpoint: trustedEndpoint,
            tlsPinSha256: trustedCreds.pinSha256,
            token: localToken,
            priority: 1,
            enabled: true,
          },
        ],
      },
      inviteRelays: [{ tcpEndpoint: trustedEndpoint, tlsPinSha256: trustedCreds.pinSha256 }],
      inviteGuestTicket: null,
      rendezvousId: host.rendezvousId,
    });

    const won = await guest.connect();
    assert.equal(won.routeType, 'tcp_443');
    assert.equal(trustedServer.stats.pairsActivated, 1);

    const echoed = new Set();
    guestAppUdp.sock.on('message', (msg) => {
      if (msg[0] === 0x10) echoed.add(msg.readUInt32BE(1));
    });
    for (let i = 1; i <= 50; i++) {
      const p = Buffer.alloc(64);
      p[0] = 0x10;
      p.writeUInt32BE(i, 1);
      guestAppUdp.sock.send(p, guest.localPort, '127.0.0.1');
      await new Promise((r) => setTimeout(r, 3));
    }
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(rxCount.size, 50, 'Host must receive 50/50 datagrams using permanent local token');
    assert.equal(echoed.size, 50, 'Guest must receive 50/50 echoes using permanent local token');

    // 2. Negative CA+SNI policy override test:
    // Local profile trusts `rogueEndpoint` via CA+SNI ONLY (NO tlsPinSha256 on local entry),
    // while attacker's invite supplies `rogueCreds.pinSha256`.
    // Client MUST enforce local CA+SNI policy, reject self-signed rogue cert, and send 0 bytes!
    await assert.rejects(
      () =>
        connectTcpRelayGuest({
          candidate: {
            tcpEndpoint: rogueEndpoint,
            tlsPinSha256: rogueCreds.pinSha256, // Invite tries to override local CA+SNI with rogue pin!
          },
          profile: {
            ...DEFAULTS,
            externalRelays: [
              {
                name: 'ca-only-relay',
                tcpEndpoint: rogueEndpoint,
                // NO tlsPinSha256 -> CA+SNI policy!
                token: localToken,
                priority: 1,
                enabled: true,
              },
            ],
          },
          rendezvousId: crypto.randomBytes(32),
          sessionId: crypto.randomBytes(16),
          timeoutMs: 3000,
        }),
      (err) => err && err.code === 'ERR_RELAY_AUTH'
    );
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(
      rogueBytesReceived,
      0,
      `Invite tlsPinSha256 MUST NOT override local CA+SNI policy (leaked ${rogueBytesReceived}B)`
    );
  } finally {
    if (guest) guest.close();
    if (host) await host.close();
    hostAppUdp.sock.close();
    guestAppUdp.sock.close();
    await new Promise((r) => rogueServer.close(r));
    await trustedServer.close();
  }
});

test('M3.1 SSR2 Rogue Relay Protection: Tampered BIND_CHALLENGE_ACK fails ERR_HOST_IDENTITY_MISMATCH + Forged REBIND/SWITCH_COMMIT rejected without breaking live session', async () => {
  const creds = generateSelfSignedCert('127.0.0.1');
  const token = 'ROGUE_RELAY_MITM_TEST_TOKEN';
  const tcpServer = new TcpRelayServer({
    tlsKey: creds.key,
    tlsCert: creds.cert,
    authRequired: true,
    authTokens: [token],
  });
  const addr = await tcpServer.listen(0, '127.0.0.1');
  const endpoint = `127.0.0.1:${addr.port}`;

  const hostAppUdp = await bindUdpEndpoint();
  const guestAppUdp = await bindUdpEndpoint();
  hostAppUdp.sock.on('message', (msg, rinfo) => {
    hostAppUdp.sock.send(Buffer.from(`SAFE:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);
  let host = null;
  let mitmGuest = null;
  let legitGuest = null;

  try {
    host = await createRelayAwareHost({
      dht: null,
      quicPort: hostAppUdp.port,
      roomId,
      certFingerprint,
      tcpRelays: [{ endpoint, tlsPinSha256: creds.pinSha256, authToken: token, wantGuestTicket: true }],
    });

    const ticket = host.tcpRegistrations[0].guestTicket;

    // Part A: Rogue relay tampers 1 byte of hostSignature inside SSR2 BIND_CHALLENGE_ACK (carried in TCP_FRAME.CONTROL)
    let tamperActive = true;
    let tampered = false;
    const origOnFrame = tcpServer._onFrame.bind(tcpServer);
    tcpServer._onFrame = (conn, type, body) => {
      if (
        tamperActive &&
        !tampered &&
        type === TCP_FRAME.CONTROL &&
        body.length > 10 &&
        body[2] === FRAME_TYPE.BIND_CHALLENGE_ACK
      ) {
        tampered = true;
        const mutated = Buffer.from(body);
        mutated[mutated.length - 1] ^= 0xff; // Flip bit in Ed25519 signature!
        return origOnFrame(conn, type, mutated);
      }
      return origOnFrame(conn, type, body);
    };

    mitmGuest = await createRelayAwareGuest({
      dht: null,
      hostPublicKey: host.keyPair.publicKey,
      quicPort: guestAppUdp.port,
      profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [], relayTimeoutMs: 4000 },
      inviteRelays: [{ tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256 }],
      inviteGuestTicket: ticket,
      inviteGuestTicketRelayIndex: 0,
      rendezvousId: host.rendezvousId,
    });

    await assert.rejects(() => mitmGuest.connect());
    assert.equal(tampered, true, 'Rogue relay must have intercepted and tampered BIND_CHALLENGE_ACK');
    mitmGuest.close();
    mitmGuest = null;

    // Part B: Disable tamper -> legitimate guest connects -> rogue relay injects forged REBIND & SWITCH_COMMIT!
    tamperActive = false;
    legitGuest = await createRelayAwareGuest({
      dht: null,
      hostPublicKey: host.keyPair.publicKey,
      quicPort: guestAppUdp.port,
      profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
      inviteRelays: [{ tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256 }],
      inviteGuestTicket: ticket,
      inviteGuestTicketRelayIndex: 0,
      rendezvousId: host.rendezvousId,
    });
    const won = await legitGuest.connect();
    assert.equal(won.routeType, 'tcp_443');

    // Relay attempts to forge REBIND (epoch 99) and SWITCH_COMMIT with fake keys directly into host's active stream!
    const session = host.hostMux.sessions.get(legitGuest.guestMux.sessionId.toString('hex'));
    assert.ok(session && session.activeStream);
    const fakeKey = crypto.randomBytes(32);
    const forgedRebind = encodeRebindFrame({
      sessionId: session.sessionId,
      epoch: 99,
      transportKind: TRANSPORT_KIND.TCP_443,
      sessionBindKey: fakeKey,
      ctrlKey: fakeKey,
    });
    const forgedCommit = encodeSwitchCommitFrame({
      sessionId: session.sessionId,
      epoch: 99,
      ctrlKey: fakeKey,
    });
    // Inject forged REBIND on a separate stream to hostMux (simulating rogue relay opening fake rebind)
    const { PassThrough } = require('node:stream');
    const fakeStream = new PassThrough();
    host.hostMux.acceptStream(fakeStream);
    fakeStream.write(forgedRebind);
    fakeStream.write(forgedCommit);
    await new Promise((r) => setTimeout(r, 80));

    assert.ok(host.hostMux.stats.authRejects >= 1, 'Host MUST reject forged REBIND/SWITCH_COMMIT from rogue relay');
    assert.equal(session.activeEpoch, 1, 'Active session epoch MUST remain unchanged after forgery attempt');

    // Legitimate guest traffic continues unaffected!
    const echoed = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('Post-forgery echo timeout')), 3000);
      guestAppUdp.sock.once('message', (msg) => {
        clearTimeout(t);
        resolve(msg.toString('utf8'));
      });
      guestAppUdp.sock.send(Buffer.from('STILL_ALIVE'), legitGuest.localPort, '127.0.0.1');
    });
    assert.equal(echoed, 'SAFE:STILL_ALIVE');
  } finally {
    if (mitmGuest) mitmGuest.close();
    if (legitGuest) legitGuest.close();
    if (host) await host.close();
    hostAppUdp.sock.close();
    guestAppUdp.sock.close();
    await tcpServer.close();
  }
});

test('M3.1 Atomic 1500B/1503B Packet Boundaries + Overload + Dedicated Reliable TCP_FRAME.CONTROL Lane', async () => {
  const creds = generateSelfSignedCert('127.0.0.1');
  const token = 'BOUNDARY_AND_CONTROL_LANE_TOKEN';
  const tcpServer = new TcpRelayServer({
    tlsKey: creds.key,
    tlsCert: creds.cert,
    authRequired: true,
    authTokens: [token],
  });
  const addr = await tcpServer.listen(0, '127.0.0.1');
  const endpoint = `127.0.0.1:${addr.port}`;

  const hostAppUdp = await bindUdpEndpoint();
  const guestAppUdp = await bindUdpEndpoint();
  hostAppUdp.sock.on('message', (msg, rinfo) => {
    hostAppUdp.sock.send(msg, rinfo.port, '127.0.0.1');
  });

  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);
  let host = null;
  let guest = null;

  try {
    host = await createRelayAwareHost({
      dht: null,
      quicPort: hostAppUdp.port,
      roomId,
      certFingerprint,
      tcpRelays: [{ endpoint, tlsPinSha256: creds.pinSha256, authToken: token, wantGuestTicket: true }],
    });

    guest = await createRelayAwareGuest({
      dht: null,
      hostPublicKey: host.keyPair.publicKey,
      quicPort: guestAppUdp.port,
      profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
      inviteRelays: [{ tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256 }],
      inviteGuestTicket: host.tcpRegistrations[0].guestTicket,
      inviteGuestTicketRelayIndex: 0,
      rendezvousId: host.rendezvousId,
    });
    await guest.connect();

    // 1. Exact boundary test: 1B, 1499B, 1500B (1503B atomic SSR2 frame inside TCP_FRAME.DATA)
    for (const size of [1, 1499, 1500]) {
      const payload = crypto.randomBytes(size);
      const echoed = await new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(`Boundary ${size}B echo timeout`)), 3000);
        guestAppUdp.sock.once('message', (msg) => {
          clearTimeout(t);
          resolve(msg);
        });
        guestAppUdp.sock.send(payload, guest.localPort, '127.0.0.1');
      });
      assert.equal(echoed.length, size, `Datagram of size ${size}B must round-trip without splitting`);
      assert.equal(echoed.equals(payload), true, `Datagram of size ${size}B content mismatch`);
    }

    // 2. Oversize 1501B datagram is dropped cleanly by GuestTunnelMux without breaking framing!
    guestAppUdp.sock.send(crypto.randomBytes(1501), guest.localPort, '127.0.0.1');
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(guest.guestMux.stats.droppedOversize, 1);

    // 3. Dedicated reliable TCP_FRAME.CONTROL priority under DATA overload (>80 KiB queued)
    const sentFrames = [];
    let allowFlush = false;
    const mockSock = new (require('node:events'))();
    mockSock.destroyed = false;
    mockSock.writableLength = 100000; // Simulate TCP backpressure!
    mockSock.write = (buf) => {
      sentFrames.push(buf);
      return allowFlush;
    };
    mockSock.destroy = () => { mockSock.destroyed = true; };

    const duplex = new TcpRelayDuplexStream(mockSock, { voiceMaxLatencyMs: 100, maxQueueBytes: 64 * 1024 });
    // Flood >80 KiB of 1503B atomic DATA frames (will trigger drop-oldest in 64 KiB TTL queue!)
    for (let i = 0; i < 60; i++) {
      duplex.writeDatagram(Buffer.alloc(1503, i & 0xff));
    }
    // Enqueue 3 critical CONTROL frames DURING overload
    const ctrlA = Buffer.from('CTRL_FRAME_A');
    const ctrlB = Buffer.from('CTRL_FRAME_B');
    const ctrlC = Buffer.from('CTRL_FRAME_C');
    duplex.writeControl(ctrlA);
    duplex.writeControl(ctrlB);
    duplex.writeControl(ctrlC);

    // Release backpressure -> CONTROL frames MUST flush FIRST, 100% intact, with ZERO drops!
    allowFlush = true;
    mockSock.writableLength = 0;
    mockSock.emit('drain');

    assert.ok(sentFrames.length >= 3);
    assert.equal(sentFrames[0][2], TCP_FRAME.CONTROL, '1st flushed frame MUST be TCP_FRAME.CONTROL');
    assert.equal(sentFrames[1][2], TCP_FRAME.CONTROL, '2nd flushed frame MUST be TCP_FRAME.CONTROL');
    assert.equal(sentFrames[2][2], TCP_FRAME.CONTROL, '3rd flushed frame MUST be TCP_FRAME.CONTROL');
    assert.equal(sentFrames[0].subarray(3).equals(ctrlA), true);
    assert.equal(sentFrames[1].subarray(3).equals(ctrlB), true);
    assert.equal(sentFrames[2].subarray(3).equals(ctrlC), true);

    // Every flushed DATA frame must be an atomic whole 1503B frame (never split!)
    for (let i = 3; i < sentFrames.length; i++) {
      assert.equal(sentFrames[i][2], TCP_FRAME.DATA);
      assert.equal(sentFrames[i].length, 3 + 1503, 'DATA frames must NEVER be split across boundaries');
    }
    const qMetrics = duplex.getMetrics();
    assert.ok(qMetrics.droppedOverflow > 0, 'Overload must drop whole overflow DATA frames');
    assert.ok(tcpServer.stats.controlFramesRelayed > 0, 'Server must relay SSR2 control via TCP_FRAME.CONTROL');
    assert.equal(MAX_TUNNEL_PAYLOAD_BYTES, 1536);

    // Subsequent 1500B datagram on live tunnel still decodes with ZERO FrameDecoder corruption
    const afterPkt = crypto.randomBytes(1500);
    const afterEcho = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('Post-oversize 1500B timeout')), 3000);
      guestAppUdp.sock.once('message', (msg) => {
        clearTimeout(t);
        resolve(msg);
      });
      guestAppUdp.sock.send(afterPkt, guest.localPort, '127.0.0.1');
    });
    assert.equal(afterEcho.equals(afterPkt), true);
  } finally {
    if (guest) guest.close();
    if (host) await host.close();
    hostAppUdp.sock.close();
    guestAppUdp.sock.close();
    await tcpServer.close();
  }
});

test('M3.1 D4 Operational Hardening: Placeholder token rejected, persistent UDP identity, ERR_NO_ROUTE does not burn guestTicket, 2 simultaneous guests, standby outage auto-reconnect', async () => {
  // 1. Placeholder token rejection on startup
  await assert.rejects(
    () =>
      startUnifiedRelayServer({
        udpEnabled: false,
        tcpEnabled: false,
        authRequired: true,
        authTokens: ['REPLACE_WITH_LONG_RANDOM_TOKEN'],
      }),
    /placeholder/i
  );

  // 2. Persistent UDP identity key across restarts (mode 0600)
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-d4-id-'));
  const idFile = path.join(tmpDir, 'udp-identity.key');
  const bootUdp = await bindUdpEndpoint();
  const bootPort = bootUdp.port;
  bootUdp.sock.close();
  const bootstrapper = HyperDHT.bootstrapper(bootPort, '127.0.0.1');
  await bootstrapper.ready();
  const bootstrap = [{ host: '127.0.0.1', port: bootPort }];

  try {
    const inst1 = await startUnifiedRelayServer({
      udpEnabled: true,
      udpPort: 0,
      bootstrap,
      tcpEnabled: false,
      authRequired: true,
      authTokens: ['REAL_OPERATIONAL_TOKEN_XYZ_123456'],
      identityKeyFile: idFile,
    });
    const pub1 = inst1.udpPubKeyHex;
    await inst1.close();

    assert.ok(fs.existsSync(idFile));
    if (process.platform !== 'win32') {
      const mode = fs.statSync(idFile).mode & 0o777;
      assert.equal(mode, 0o600, `UDP identity key file must be 0600 (got ${mode.toString(8)})`);
    }

    const inst2 = await startUnifiedRelayServer({
      udpEnabled: true,
      udpPort: 0,
      bootstrap,
      tcpEnabled: false,
      authRequired: true,
      authTokens: ['REAL_OPERATIONAL_TOKEN_XYZ_123456'],
      identityKeyFile: idFile,
    });
    const pub2 = inst2.udpPubKeyHex;
    await inst2.close();
    assert.equal(pub1, pub2, 'UDP relay publicKey MUST remain identical across restarts');
  } finally {
    await bootstrapper.destroy();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 3. ERR_NO_ROUTE does not debit guestTicket + 2 simultaneous guests + standby outage auto-reconnect
  const creds = generateSelfSignedCert('127.0.0.1');
  const ownerToken = 'D4_POOL_AND_RECONNECT_TOKEN_789';
  const tcpServer = new TcpRelayServer({
    tlsKey: creds.key,
    tlsCert: creds.cert,
    authRequired: true,
    authTokens: [ownerToken],
    ticketMaxUses: 4,
  });
  const addr = await tcpServer.listen(0, '127.0.0.1');
  const endpoint = `127.0.0.1:${addr.port}`;

  const hostAppUdp = await bindUdpEndpoint();
  const guest1Udp = await bindUdpEndpoint();
  const guest2Udp = await bindUdpEndpoint();
  const guest3Udp = await bindUdpEndpoint();
  const hostObservedPorts = new Set();
  hostAppUdp.sock.on('message', (msg, rinfo) => {
    hostObservedPorts.add(rinfo.port);
    hostAppUdp.sock.send(Buffer.from(`G:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);
  let host = null;
  let g1 = null;
  let g2 = null;
  let g3 = null;

  try {
    host = await createRelayAwareHost({
      dht: null,
      quicPort: hostAppUdp.port,
      roomId,
      certFingerprint,
      tcpRelays: [
        {
          endpoint,
          tlsPinSha256: creds.pinSha256,
          authToken: ownerToken,
          wantGuestTicket: true,
          standbyPoolSize: 2,
          reconnectBaseMs: 50,
          reconnectMaxMs: 250,
        },
      ],
    });
    const ticket = host.tcpRegistrations[0].guestTicket;
    const hostTcpClient = host.tcpClients[0];
    // Wait for standby pool to finish pre-warming (standbyPoolSize = 2)
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(hostTcpClient._standbySockets.size, 2, 'Host must pre-warm standbyPoolSize=2 sockets');

    // 3a. Issue a single-use ticket (maxUses = 1) directly, temporarily empty standby, verify ERR_NO_ROUTE does NOT burn use!
    const { ticket: oneUseTicket } = issueGuestTicket({
      ticketSecret: tcpServer.ticketSecret,
      rendezvousId: host.rendezvousId,
      normalizedEndpoint: tcpServer.endpointAscii,
      maxUses: 1,
    });
    const room = tcpServer._rooms.get(host.rendezvousId.toString('hex'));
    const savedStandby = Array.from(room.standby);
    room.standby.clear();

    await assert.rejects(
      () =>
        connectTcpRelayGuest({
          candidate: { tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256, guestTicket: oneUseTicket },
          profile: DEFAULTS,
          rendezvousId: host.rendezvousId,
          sessionId: crypto.randomBytes(16),
          timeoutMs: 3000,
        }),
      (err) => err && err.code === 'ERR_NO_ROUTE'
    );

    // Restore standby -> SAME maxUses=1 ticket MUST still succeed!
    for (const s of savedStandby) room.standby.add(s);
    const okConn = await connectTcpRelayGuest({
      candidate: { tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256, guestTicket: oneUseTicket },
      profile: DEFAULTS,
      rendezvousId: host.rendezvousId,
      sessionId: crypto.randomBytes(16),
      timeoutMs: 3000,
    });
    okConn.destroy();
    await new Promise((r) => setTimeout(r, 150)); // Let host replenish standby pool to 2

    // 3b. Two guests connect SIMULTANEOUSLY via Promise.all using shared guestTicket!
    const makeGuest = (udpSock) =>
      createRelayAwareGuest({
        dht: null,
        hostPublicKey: host.keyPair.publicKey,
        quicPort: udpSock.port,
        profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
        inviteRelays: [{ tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256 }],
        inviteGuestTicket: ticket,
        inviteGuestTicketRelayIndex: 0,
        rendezvousId: host.rendezvousId,
      });

    [g1, g2] = await Promise.all([makeGuest(guest1Udp), makeGuest(guest2Udp)]);
    const [w1, w2] = await Promise.all([g1.connect(), g2.connect()]);
    assert.equal(w1.routeType, 'tcp_443');
    assert.equal(w2.routeType, 'tcp_443');

    const [e1, e2] = await Promise.all([
      new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error('g1 echo timeout')), 3000);
        guest1Udp.sock.once('message', (m) => { clearTimeout(t); res(m.toString('utf8')); });
        guest1Udp.sock.send(Buffer.from('GUEST_ONE'), g1.localPort, '127.0.0.1');
      }),
      new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error('g2 echo timeout')), 3000);
        guest2Udp.sock.once('message', (m) => { clearTimeout(t); res(m.toString('utf8')); });
        guest2Udp.sock.send(Buffer.from('GUEST_TWO'), g2.localPort, '127.0.0.1');
      }),
    ]);
    assert.equal(e1, 'G:GUEST_ONE');
    assert.equal(e2, 'G:GUEST_TWO');
    assert.ok(hostObservedPorts.size >= 2, 'Simultaneous guests must have isolated host loopback UDP ports');

    // 3c. Standby TCP outage recovery: wait for replenished standby, destroy ALL standby sockets -> auto-reconnect -> new guest3 works!
    await new Promise((r) => setTimeout(r, 150));
    assert.ok(hostTcpClient._standbySockets.size >= 1, 'Expected active standby sockets before outage');
    const restoredPromise = new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('standby-restored timeout')), 4000);
      hostTcpClient.once('standby-restored', () => { clearTimeout(t); res(); });
    });
    for (const sock of Array.from(hostTcpClient._standbySockets)) {
      sock.destroy();
    }
    await restoredPromise;

    g3 = await makeGuest(guest3Udp);
    const w3 = await g3.connect();
    assert.equal(w3.routeType, 'tcp_443');
    const e3 = await new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('g3 post-outage echo timeout')), 3000);
      guest3Udp.sock.once('message', (m) => { clearTimeout(t); res(m.toString('utf8')); });
      guest3Udp.sock.send(Buffer.from('AFTER_OUTAGE'), g3.localPort, '127.0.0.1');
    });
    assert.equal(e3, 'G:AFTER_OUTAGE');
  } finally {
    if (g1) g1.close();
    if (g2) g2.close();
    if (g3) g3.close();
    if (host) await host.close();
    hostAppUdp.sock.close();
    guest1Udp.sock.close();
    guest2Udp.sock.close();
    guest3Udp.sock.close();
    await tcpServer.close();
  }
});

test('M3.2 Strict TCP/TLS backpressure (drain gating, zero DATA corruption on resume) & bounded control queue ERR_CONTROL_OVERLOAD', async () => {
  const creds = generateSelfSignedCert('127.0.0.1');
  const ownerToken = 'BACKPRESSURE_OWNER_TOKEN_321';
  const tcpServer = new TcpRelayServer({
    tlsKey: creds.key,
    tlsCert: creds.cert,
    authRequired: true,
    authTokens: [ownerToken],
    maxControlQueueBytes: 2048,
    controlBackpressureTimeoutMs: 400,
  });
  const addr = await tcpServer.listen(0, '127.0.0.1');
  const endpoint = `127.0.0.1:${addr.port}`;

  const hostKeyPair = HyperDHT.keyPair();
  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);

  let hostClient = null;
  let hostPairedStream = null;
  let guestStream = null;

  try {
    const pairedPromise = new Promise((resolve) => {
      hostClient = new TcpRelayHostClient({
        endpoint,
        tlsPinSha256: creds.pinSha256,
        authToken: ownerToken,
        roomId,
        certFingerprint,
        hostKeyPair,
        wantGuestTicket: true,
        standbyPoolSize: 1,
        onPairedStream: (stream) => {
          hostPairedStream = stream;
          resolve(stream);
        },
      });
    });

    const reg = await hostClient.start(4000);
    const guestConn = await connectTcpRelayGuest({
      candidate: {
        tcpEndpoint: endpoint,
        tlsPinSha256: creds.pinSha256,
        guestTicket: reg.guestTicket,
      },
      profile: DEFAULTS,
      rendezvousId: reg.rendezvousId,
      sessionId: crypto.randomBytes(16),
      timeoutMs: 4000,
    });
    guestStream = guestConn.stream || guestConn;
    await pairedPromise;

    // 1. Simulate real TLS socket backpressure on guestStream -> verify ZERO writes while backpressured,
    //    resume cleanly on 'drain', and deliver intact DATA frames with zero framing corruption!
    let writesWhileBackpressured = 0;
    const origSocketWrite = guestStream.tlsSocket.write.bind(guestStream.tlsSocket);
    let forceBackpressure = true;
    guestStream.tlsSocket.write = (buf, cb) => {
      if (guestStream._backpressured) {
        writesWhileBackpressured++;
      }
      if (forceBackpressure) {
        origSocketWrite(buf, cb);
        return false; // Simulate saturated kernel TCP send buffer!
      }
      return origSocketWrite(buf, cb);
    };

    const received = [];
    hostPairedStream.on('data', (chunk) => received.push(Buffer.from(chunk)));

    const ctrlMsg = Buffer.from('CTRL_SAFE_UNDER_BP');
    const dataMsg = Buffer.alloc(1400, 0x5a);
    guestStream.writeControl(ctrlMsg); // triggers backpressure = true
    assert.equal(guestStream._backpressured, true, 'Stream must enter backpressured state');
    guestStream.writeControl(Buffer.from('CTRL_QUEUED_2'));
    guestStream.writeDatagram(dataMsg);
    assert.equal(writesWhileBackpressured, 0, 'MUST NOT call tlsSocket.write while backpressured!');
    assert.ok(guestStream.getMetrics().controlQueuedBytes > 0, 'Control frame must wait in bounded queue');

    // Release backpressure via 'drain'
    forceBackpressure = false;
    guestStream.tlsSocket.emit('drain');
    await new Promise((r) => setTimeout(r, 120));

    assert.equal(guestStream._backpressured, false, 'Stream must clear backpressure on drain');
    assert.equal(writesWhileBackpressured, 0, 'Zero unauthorized writes during backpressure window');
    const joined = Buffer.concat(received);
    assert.ok(joined.includes(ctrlMsg), 'First control payload must arrive intact');
    assert.ok(joined.includes(Buffer.from('CTRL_QUEUED_2')), 'Queued control payload must arrive intact');
    assert.ok(joined.includes(dataMsg), 'Queued 1400B DATA payload must arrive intact without corruption');

    // 2. Now overflow bounded control queue under sustained backpressure -> deterministic ERR_CONTROL_OVERLOAD close!
    forceBackpressure = true;
    const overloadErrPromise = new Promise((resolve) => {
      guestStream.once('error', (err) => resolve(err));
    });
    guestStream.maxControlQueueBytes = 1024;
    guestStream.writeControl(Buffer.alloc(300, 0x11)); // triggers backpressured = true
    for (let i = 0; i < 6; i++) {
      guestStream.writeControl(Buffer.alloc(300, 0x22));
    }
    const overloadErr = await overloadErrPromise;
    assert.equal(overloadErr.code, 'ERR_CONTROL_OVERLOAD');
    assert.equal(guestStream.destroyed, true, 'Overloaded control stream must close cleanly');
  } finally {
    if (guestStream && !guestStream.destroyed) guestStream.destroy();
    if (hostPairedStream && !hostPairedStream.destroyed) hostPairedStream.destroy();
    if (hostClient) hostClient.close();
    await tcpServer.close();
  }
});

test('M3.2 Relay restart persists TCP guestTicket signing key & ticketMaxUses counter (pre-restart PV5 ticket survives restart)', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-m32-tkt-'));
  const ticketSecretFile = path.join(tmpDir, 'tcp-ticket.key');
  const ticketStateFile = path.join(tmpDir, 'tcp-ticket-uses.json');
  const creds = generateSelfSignedCert('127.0.0.1');
  const certPath = path.join(tmpDir, 'cert.pem');
  const keyPath = path.join(tmpDir, 'key.pem');
  fs.writeFileSync(certPath, creds.cert);
  fs.writeFileSync(keyPath, creds.key);

  const ownerToken = 'PERSIST_TICKET_OWNER_TOKEN_987';
  const hostAppUdp = await bindUdpEndpoint();
  const g1Udp = await bindUdpEndpoint();
  const g2Udp = await bindUdpEndpoint();
  const g3Udp = await bindUdpEndpoint();
  hostAppUdp.sock.on('message', (msg, rinfo) => {
    hostAppUdp.sock.send(Buffer.from(`RST:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  let relay1 = null;
  let relay2 = null;
  let host = null;
  let g1 = null;
  let g2 = null;
  let g3 = null;

  try {
    const net = require('node:net');
    const fixedPort = await new Promise((resolve, reject) => {
      const s = net.createServer();
      s.once('error', reject);
      s.listen(0, '127.0.0.1', () => {
        const p = s.address().port;
        s.close(() => resolve(p));
      });
    });
    const endpoint = `127.0.0.1:${fixedPort}`;

    // 1. Start relay instance #1 on fixedPort with persisted ticket key + state file and ticketMaxUses = 2
    relay1 = await startUnifiedRelayServer({
      udpEnabled: false,
      tcpEnabled: true,
      tcpHost: '127.0.0.1',
      tcpPort: fixedPort,
      publicEndpoint: endpoint,
      tlsCertPath: certPath,
      tlsKeyPath: keyPath,
      authRequired: true,
      authTokens: [ownerToken],
      ticketSecretFile,
      ticketStateFile,
      ticketMaxUses: 2,
    });

    if (process.platform !== 'win32') {
      const mode = fs.statSync(ticketSecretFile).mode & 0o777;
      assert.equal(mode, 0o600, `TCP ticket signing key must be 0600 (got ${mode.toString(8)})`);
    }

    const roomId = crypto.randomBytes(16);
    const certFingerprint = crypto.randomBytes(32);

    host = await createRelayAwareHost({
      dht: null,
      quicPort: hostAppUdp.port,
      roomId,
      certFingerprint,
      tcpRelays: [
        {
          endpoint,
          tlsPinSha256: creds.pinSha256,
          authToken: ownerToken,
          wantGuestTicket: true,
          standbyPoolSize: 2,
          reconnectBaseMs: 50,
          reconnectMaxMs: 200,
        },
      ],
    });
    const preRestartTicket = host.tcpRegistrations[0].guestTicket;
    assert.ok(preRestartTicket && preRestartTicket.length === 62);

    const connectGuestWithTicket = async (udpEp, payload) => {
      const g = await createRelayAwareGuest({
        dht: null,
        hostPublicKey: host.keyPair.publicKey,
        quicPort: udpEp.port,
        profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
        inviteRelays: [{ tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256 }],
        inviteGuestTicket: preRestartTicket,
        inviteGuestTicketRelayIndex: 0,
        rendezvousId: host.rendezvousId,
      });
      await g.connect();
      const echo = await new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error(`echo timeout ${payload}`)), 3000);
        udpEp.sock.once('message', (m) => { clearTimeout(t); res(m.toString('utf8')); });
        udpEp.sock.send(Buffer.from(payload), g.localPort, '127.0.0.1');
      });
      return { g, echo };
    };

    // Use #1 before restart
    const res1 = await connectGuestWithTicket(g1Udp, 'BEFORE_RESTART');
    g1 = res1.g;
    assert.equal(res1.echo, 'RST:BEFORE_RESTART');
    g1.close();
    g1 = null;

    // 2. RESTART relay server process on SAME port with SAME persisted key + ticket state!
    const hostTcpClient = host.tcpClients[0];
    const restoredPromise = new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('standby-restored after restart timeout')), 5000);
      hostTcpClient.once('standby-restored', () => { clearTimeout(t); res(); });
    });

    await relay1.close();
    relay1 = null;

    relay2 = await startUnifiedRelayServer({
      udpEnabled: false,
      tcpEnabled: true,
      tcpHost: '127.0.0.1',
      tcpPort: fixedPort,
      publicEndpoint: endpoint,
      tlsCertPath: certPath,
      tlsKeyPath: keyPath,
      authRequired: true,
      authTokens: [ownerToken],
      ticketSecretFile,
      ticketStateFile,
      ticketMaxUses: 2,
    });

    // Wait for Host standby pool to auto-reconnect to restarted relay2
    await restoredPromise;

    // 3. Use #2 AFTER restart using the EXACT SAME pre-restart PV5 guestTicket -> MUST SUCCEED!
    const res2 = await connectGuestWithTicket(g2Udp, 'AFTER_RESTART');
    g2 = res2.g;
    assert.equal(res2.echo, 'RST:AFTER_RESTART');
    g2.close();
    g2 = null;

    // Wait briefly for host to replenish standby
    await new Promise((r) => setTimeout(r, 150));

    // 4. Use #3 AFTER restart -> MUST BE REJECTED (ERR_RELAY_LIMIT) because uses=2 persisted across restart!
    g3 = await createRelayAwareGuest({
      dht: null,
      hostPublicKey: host.keyPair.publicKey,
      quicPort: g3Udp.port,
      profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
      inviteRelays: [{ tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256 }],
      inviteGuestTicket: preRestartTicket,
      inviteGuestTicketRelayIndex: 0,
      rendezvousId: host.rendezvousId,
    });
    await assert.rejects(() => g3.connect(), /ERR_RELAY_LIMIT/);
  } finally {
    if (g1) g1.close();
    if (g2) g2.close();
    if (g3) g3.close();
    if (host) await host.close();
    if (relay1) await relay1.close();
    if (relay2) await relay2.close();
    hostAppUdp.sock.close();
    g1Udp.sock.close();
    g2Udp.sock.close();
    g3Udp.sock.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('M3.2 Live TCP/TLS 443 -> Direct upgrade survives lost SWITCH_COMMIT_ACK via STATE_SYNC/rollback and succeeds on retry', async () => {
  const creds = generateSelfSignedCert('127.0.0.1');
  const ownerToken = 'SWITCH_RECOVER_TOKEN_456';
  const tcpServer = new TcpRelayServer({
    tlsKey: creds.key,
    tlsCert: creds.cert,
    authRequired: true,
    authTokens: [ownerToken],
  });
  const addr = await tcpServer.listen(0, '127.0.0.1');
  const endpoint = `127.0.0.1:${addr.port}`;

  const hostAppUdp = await bindUdpEndpoint();
  const guestAppUdp = await bindUdpEndpoint();
  hostAppUdp.sock.on('message', (msg, rinfo) => {
    hostAppUdp.sock.send(Buffer.from(`REC:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);

  let host = null;
  let guest = null;

  try {
    host = await createRelayAwareHost({
      dht: null,
      quicPort: hostAppUdp.port,
      roomId,
      certFingerprint,
      tcpRelays: [
        {
          endpoint,
          tlsPinSha256: creds.pinSha256,
          authToken: ownerToken,
          wantGuestTicket: true,
        },
      ],
    });
    const ticket = host.tcpRegistrations[0].guestTicket;

    guest = await createRelayAwareGuest({
      dht: null,
      hostPublicKey: host.keyPair.publicKey,
      quicPort: guestAppUdp.port,
      profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
      inviteRelays: [{ tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256 }],
      inviteGuestTicket: ticket,
      inviteGuestTicketRelayIndex: 0,
      rendezvousId: host.rendezvousId,
    });
    const winner = await guest.connect();
    assert.equal(winner.routeType, 'tcp_443');
    const savedPort = guest.localPort;

    const echo = (txt) =>
      new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error(`echo timeout ${txt}`)), 2500);
        guestAppUdp.sock.once('message', (m) => { clearTimeout(t); res(m.toString('utf8')); });
        guestAppUdp.sock.send(Buffer.from(txt), guest.localPort, '127.0.0.1');
      });

    assert.equal(await echo('ON_TCP_1'), 'REC:ON_TCP_1');

    // Attempt switch to a Direct stream whose SWITCH_COMMIT_ACK is dropped in flight!
    const { PassThrough } = require('node:stream');
    const makePair = (dropCommitAck = false) => {
      const a2b = new PassThrough();
      const b2a = new PassThrough();
      const sideA = {
        write: (b) => a2b.write(b),
        on: (ev, fn) => { if (ev === 'data' || ev === 'close' || ev === 'error') b2a.on(ev, fn); return sideA; },
        off: (ev, fn) => { b2a.off(ev, fn); return sideA; },
        end: () => { a2b.end(); b2a.end(); },
        destroy: () => { a2b.destroy(); b2a.destroy(); },
        get destroyed() { return a2b.destroyed || b2a.destroyed; },
      };
      const sideB = {
        write: (b) => {
          if (dropCommitAck && b.length >= 3 && b[2] === FRAME_TYPE.SWITCH_COMMIT_ACK) {
            return true; // Drop SWITCH_COMMIT_ACK!
          }
          return b2a.write(b);
        },
        on: (ev, fn) => { if (ev === 'data' || ev === 'close' || ev === 'error') a2b.on(ev, fn); return sideB; },
        off: (ev, fn) => { a2b.off(ev, fn); return sideB; },
        end: () => { a2b.end(); b2a.end(); },
        destroy: () => { a2b.destroy(); b2a.destroy(); },
        get destroyed() { return a2b.destroyed || b2a.destroyed; },
      };
      return { sideA, sideB };
    };

    const brokenDirect = makePair(true);
    host.hostMux.acceptStream(brokenDirect.sideB);
    await assert.rejects(
      () => guest.guestMux.commitStream(brokenDirect.sideA, TRANSPORT_KIND.DIRECT, 200),
      /SWITCH_COMMIT_ACK timeout/
    );

    // Wait briefly for STATE_SYNC / rollback over the surviving live TCP/TLS 443 stream
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(guest.localPort, savedPort, 'Local loopback UDP port MUST remain unchanged');
    assert.equal(await echo('STILL_ALIVE_ON_TCP'), 'REC:STILL_ALIVE_ON_TCP');

    // Now perform clean Direct upgrade on next epoch -> succeeds without dropping session!
    const cleanDirect = makePair(false);
    host.hostMux.acceptStream(cleanDirect.sideB);
    const upgraded = await guest.guestMux.commitStream(cleanDirect.sideA, TRANSPORT_KIND.DIRECT, 2000);
    assert.equal(upgraded.epoch, 3);
    assert.equal(await echo('NOW_ON_DIRECT'), 'REC:NOW_ON_DIRECT');
  } finally {
    if (guest) guest.close();
    if (host) await host.close();
    hostAppUdp.sock.close();
    guestAppUdp.sock.close();
    await tcpServer.close();
  }
});

test('Ticket ledger loads active counts, prunes expired records and refuses malformed entries', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-ticket-records-'));
  const ticketStateFile = path.join(tmpDir, 'ticket-uses.json');
  const activeId = '0123456789abcdef';
  const expiredId = 'fedcba9876543210';
  const now = Math.floor(Date.now() / 1000);
  const active = { uses: 3, expiresAtSec: now + 300 };
  const expired = { uses: 7, expiresAtSec: now - 300 };
  const save = (data) => fs.writeFileSync(ticketStateFile, JSON.stringify(data), 'utf8');
  try {
    save({ [activeId]: active, [expiredId]: expired });
    const relay = new TcpRelayServer({ ticketStateFile });
    try {
      assert.deepEqual([...relay._ticketUses], [[activeId, active]]);
      assert.equal(relay._persistTicketUses(), true);
      assert.deepEqual(JSON.parse(fs.readFileSync(ticketStateFile, 'utf8')), { [activeId]: active });
    } finally {
      await relay.close();
    }

    const errors = [];
    save({ [activeId]: { ...active, uses: '3' } });
    assert.throws(
      () => new TcpRelayServer({ ticketStateFile, onStorageError: (error) => errors.push(error) }),
      /Invalid record in ticket state file/
    );
    assert.equal(errors[0].op, 'load');

    save({ [activeId]: active, [activeId.toUpperCase()]: { ...active, uses: 1 } });
    assert.throws(() => new TcpRelayServer({ ticketStateFile }), /Invalid record in ticket state file/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('M3.3 Fail-closed guestTicket persistence: corrupted ledger refuses startup, unwritable storage rejects guest without PAIRED and recovers cleanly', async () => {
  const creds = generateSelfSignedCert('127.0.0.1');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-m33-ticket-failclosed-'));
  const badStateFile = path.join(tmpDir, 'corrupt-ticket-uses.json');
  const ticketStateFile = path.join(tmpDir, 'ticket-uses.json');
  const ticketSecret = crypto.randomBytes(32);
  const ownerToken = 'FAILCLOSED_TICKET_TOKEN_777';

  // 1. Corrupted existing ticketStateFile MUST fail-closed on server construction
  fs.writeFileSync(badStateFile, '{not valid json', 'utf8');
  const loadErrors = [];
  assert.throws(() => {
    // eslint-disable-next-line no-new
    new TcpRelayServer({
      tlsKey: creds.key,
      tlsCert: creds.cert,
      authRequired: true,
      authTokens: [ownerToken],
      ticketSecret,
      ticketStateFile: badStateFile,
      onStorageError: (ev) => loadErrors.push(ev),
    });
  });
  assert.equal(loadErrors.length, 1);
  assert.equal(loadErrors[0].op, 'load');

  // 2. Runtime unwritable persistence target (directory placed at ticketStateFile path)
  const storageErrors = [];
  let tcpServer = new TcpRelayServer({
    tlsKey: creds.key,
    tlsCert: creds.cert,
    authRequired: true,
    authTokens: [ownerToken],
    ticketSecret,
    ticketStateFile,
    ticketMaxUses: 2,
  });
  tcpServer.on('storage-error', (ev) => storageErrors.push(ev));
  const addr = await tcpServer.listen(0, '127.0.0.1');
  const endpoint = `127.0.0.1:${addr.port}`;

  const hostAppUdp = await bindUdpEndpoint();
  const g1Udp = await bindUdpEndpoint();
  const g2Udp = await bindUdpEndpoint();
  const g3Udp = await bindUdpEndpoint();
  hostAppUdp.sock.on('message', (msg, rinfo) => {
    hostAppUdp.sock.send(Buffer.from(`FC:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);
  let host = null;
  let gFail = null;
  let g1 = null;
  let g2 = null;
  let g3 = null;
  let tcpServer2 = null;

  try {
    host = await createRelayAwareHost({
      dht: null,
      quicPort: hostAppUdp.port,
      roomId,
      certFingerprint,
      tcpRelays: [
        {
          endpoint,
          tlsPinSha256: creds.pinSha256,
          authToken: ownerToken,
          wantGuestTicket: true,
        },
      ],
    });
    const ticket = host.tcpRegistrations[0].guestTicket;
    assert.ok(ticket && ticket.length <= MAX_GUEST_TICKET_BYTES);

    // Block atomic rename to ticketStateFile by creating a directory at that exact path!
    fs.mkdirSync(ticketStateFile);

    gFail = await createRelayAwareGuest({
      dht: null,
      hostPublicKey: host.keyPair.publicKey,
      quicPort: g1Udp.port,
      profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
      inviteRelays: [{ tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256 }],
      inviteGuestTicket: ticket,
      inviteGuestTicketRelayIndex: 0,
      rendezvousId: host.rendezvousId,
    });
    await assert.rejects(() => gFail.connect(), /ERR_RELAY_LIMIT/);
    gFail.close();
    gFail = null;

    assert.ok(storageErrors.length >= 1, 'Operator must receive storage-error event');
    assert.equal(storageErrors[0].op, 'persist');
    assert.ok(tcpServer.stats.ticketStorageErrors >= 1);
    assert.equal(tcpServer.stats.pairsActivated, 0, 'Relay MUST NOT activate pair when ticket persist fails');
    assert.equal(tcpServer._ticketUses.size, 0, 'In-memory ticket counter MUST roll back on persist failure');

    // Restore storage by removing blocking directory -> next guest succeeds immediately!
    fs.rmdirSync(ticketStateFile);

    g1 = await createRelayAwareGuest({
      dht: null,
      hostPublicKey: host.keyPair.publicKey,
      quicPort: g1Udp.port,
      profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
      inviteRelays: [{ tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256 }],
      inviteGuestTicket: ticket,
      inviteGuestTicketRelayIndex: 0,
      rendezvousId: host.rendezvousId,
    });
    await g1.connect();
    const echo1 = await new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('echo1 timeout')), 3000);
      g1Udp.sock.once('message', (m) => { clearTimeout(t); res(m.toString('utf8')); });
      g1Udp.sock.send(Buffer.from('RECOVERED_1'), g1.localPort, '127.0.0.1');
    });
    assert.equal(echo1, 'FC:RECOVERED_1');
    g1.close();
    g1 = null;

    // Verify persisted state on disk has uses === 1 and survives server restart
    const persisted = JSON.parse(fs.readFileSync(ticketStateFile, 'utf8'));
    const persistedEntries = Object.values(persisted);
    assert.equal(persistedEntries.length, 1);
    assert.equal(persistedEntries[0].uses, 1);

    const fixedPort = addr.port;
    const hostTcpClient = host.tcpClients[0];
    const restoredPromise = new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('standby-restored timeout')), 5000);
      hostTcpClient.once('standby-restored', () => { clearTimeout(t); res(); });
    });
    await tcpServer.close();
    tcpServer = null;

    tcpServer2 = new TcpRelayServer({
      tlsKey: creds.key,
      tlsCert: creds.cert,
      endpointAscii: endpoint,
      authRequired: true,
      authTokens: [ownerToken],
      ticketSecret,
      ticketStateFile,
      ticketMaxUses: 2,
    });
    await tcpServer2.listen(fixedPort, '127.0.0.1');
    await restoredPromise;

    // Use #2 after restart succeeds
    g2 = await createRelayAwareGuest({
      dht: null,
      hostPublicKey: host.keyPair.publicKey,
      quicPort: g2Udp.port,
      profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
      inviteRelays: [{ tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256 }],
      inviteGuestTicket: ticket,
      inviteGuestTicketRelayIndex: 0,
      rendezvousId: host.rendezvousId,
    });
    await g2.connect();
    g2.close();
    g2 = null;
    await new Promise((r) => setTimeout(r, 120));

    // Use #3 rejected with ERR_RELAY_LIMIT because maxUses=2 persisted across restart
    g3 = await createRelayAwareGuest({
      dht: null,
      hostPublicKey: host.keyPair.publicKey,
      quicPort: g3Udp.port,
      profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
      inviteRelays: [{ tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256 }],
      inviteGuestTicket: ticket,
      inviteGuestTicketRelayIndex: 0,
      rendezvousId: host.rendezvousId,
    });
    await assert.rejects(() => g3.connect(), /ERR_RELAY_LIMIT/);
  } finally {
    if (gFail) gFail.close();
    if (g1) g1.close();
    if (g2) g2.close();
    if (g3) g3.close();
    if (host) await host.close();
    if (tcpServer) await tcpServer.close();
    if (tcpServer2) await tcpServer2.close();
    hostAppUdp.sock.close();
    g1Udp.sock.close();
    g2Udp.sock.close();
    g3Udp.sock.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});


