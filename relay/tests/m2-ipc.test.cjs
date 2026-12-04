'use strict';

/**
 * Real child-process IPC v1 & IPC v2 tests for `overlay/ipc-bridge.cjs`.
 *
 * Verifies:
 * 1. IPC v1 (default): stdout lines strictly <= 68 bytes, NO `V2`/`STATUS`/`METRICS`, stops cleanly on stdin EOF.
 * 2. IPC v2 (`--ipc-version 2`): open stdin NDJSON (`init`, `start_direct`, `start_relay`, `cancel_attempt`,
 *    `commit_attempt`, `metrics`, `shutdown`), stdout strictly <= 256 bytes, zero secrets in stdout/stderr,
 *    actual loopback datagram delivery across child-process host & guest tunnels.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const crypto = require('node:crypto');
const dgram = require('node:dgram');
const { spawn, execFileSync } = require('node:child_process');
const requireOverlay = require('./overlay-require.cjs');
const HyperDHT = requireOverlay('hyperdht');
const { BlindRelayGateServer } = require('../overlay/relay-auth.cjs');
const { TcpRelayServer } = require('../relay-server/tcp-relay.cjs');
const { computeRendezvousId } = require('../overlay/tcp-tunnel.cjs');
const { DEFAULTS } = require('../config/validate-profile.cjs');

const ROOT = path.resolve(__dirname, '..');
const IPC_SCRIPT = path.join(ROOT, 'overlay/ipc-bridge.cjs');
const LEGACY_024_SCRIPT = path.join(ROOT, 'tests/fixtures/legacy-bridge-024.cjs');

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

function bindUdpSocket() {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket('udp4');
    sock.once('error', reject);
    sock.bind(0, '127.0.0.1', () => {
      sock.off('error', reject);
      resolve({ sock, port: sock.address().port });
    });
  });
}

function spawnScript(scriptPath, args, nodeArgs = []) {
  const child = spawn(process.execPath, [...nodeArgs, scriptPath, ...args], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const lines = [];
  const stderrChunks = [];
  const waiters = [];
  let buf = '';

  child.stdout.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let nl;
    while ((nl = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      lines.push(line);
      for (let i = waiters.length - 1; i >= 0; i--) {
        if (waiters[i].pred(line)) {
          const w = waiters.splice(i, 1)[0];
          clearTimeout(w.timer);
          w.resolve(line);
        }
      }
    }
  });
  child.stderr.on('data', (c) => stderrChunks.push(c.toString('utf8')));

  const waitForLine = (pred, timeoutMs = 10000) => {
    const existing = lines.find(pred);
    if (existing !== undefined) return Promise.resolve(existing);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error(`Timeout waiting for IPC line. Seen: ${JSON.stringify(lines)}`)),
        timeoutMs
      );
      waiters.push({ pred, resolve, timer });
    });
  };

  const waitForExit = (timeoutMs = 5000) =>
    new Promise((resolve, reject) => {
      if (child.exitCode !== null) return resolve(child.exitCode);
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error('Child process did not exit cleanly'));
      }, timeoutMs);
      child.once('exit', (code) => {
        clearTimeout(timer);
        resolve(code);
      });
    });

  return { child, lines, stderrChunks, waitForLine, waitForExit };
}

function spawnBridge(args, nodeArgs) {
  return spawnScript(IPC_SCRIPT, args, nodeArgs);
}

test('Real child-process IPC v1 (<=68B stdout, no STATUS/METRICS, stdin EOF exit) & IPC v2 (open stdin NDJSON, <=256B, zero secrets)', async () => {
  const bootPort = await pickFreeUdpPort();
  const bootstrapper = HyperDHT.bootstrapper(bootPort, '127.0.0.1');
  await bootstrapper.ready();
  const bootstrap = [{ host: '127.0.0.1', port: bootPort }];
  const routers = [];
  for (let i = 0; i < 3; i++) {
    const r = new HyperDHT({ ephemeral: false, firewalled: false, bootstrap });
    await r.ready();
    routers.push(r);
  }

  const hostUdp = await bindUdpSocket();
  const guestUdp = await bindUdpSocket();
  hostUdp.sock.on('message', (msg, rinfo) => {
    hostUdp.sock.send(Buffer.from(`ECHO:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const bootstrapArg = `127.0.0.1:${bootPort}`;
  let hostProc = null;
  let guestV1Proc = null;
  let guestV2Proc = null;

  try {
    // 1. IPC v1 Host child process
    hostProc = spawnBridge(['host', String(hostUdp.port), '--bootstrap', bootstrapArg]);
    const keyLine = await hostProc.waitForLine((l) => l.startsWith('KEY '));
    await hostProc.waitForLine((l) => l === 'READY');
    const hostKeyHex = keyLine.slice(4);
    assert.equal(hostKeyHex.length, 64);

    // Every IPC v1 host line must be <= 68 bytes and free of V2/STATUS/METRICS
    for (const line of hostProc.lines) {
      assert.ok(Buffer.byteLength(line, 'utf8') <= 68, `IPC v1 host line exceeded 68B: ${line}`);
      assert.equal(line.includes('STATUS'), false);
      assert.equal(line.includes('METRICS'), false);
      assert.equal(line.includes('V2 '), false);
    }

    // 2. IPC v1 Guest child process (strict src/network/overlay.rs:417: NO READY after PORT!)
    guestV1Proc = spawnBridge(['guest', String(guestUdp.port), hostKeyHex, '--bootstrap', bootstrapArg]);
    const portV1Line = await guestV1Proc.waitForLine((l) => l.startsWith('PORT '));
    const bridgePortV1 = Number(portV1Line.slice(5));
    assert.ok(bridgePortV1 > 0);
    await new Promise((r) => setTimeout(r, 120));

    assert.equal(
      guestV1Proc.lines.includes('READY'),
      false,
      'IPC v1 guest MUST NOT emit READY after PORT <u16> (strict overlay.rs:417 contract)'
    );
    for (const line of guestV1Proc.lines) {
      assert.ok(Buffer.byteLength(line, 'utf8') <= 68, `IPC v1 guest line exceeded 68B: ${line}`);
      assert.equal(line.includes('STATUS'), false);
      assert.equal(line.includes('METRICS'), false);
      assert.equal(line.includes('V2 '), false);
    }

    // Verify actual datagram flows across IPC v1 child processes
    const echoV1 = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('IPC v1 datagram timeout')), 4000);
      guestUdp.sock.once('message', (msg) => {
        clearTimeout(t);
        resolve(msg.toString('utf8'));
      });
      guestUdp.sock.send(Buffer.from('HELLO_IPC_V1'), bridgePortV1, '127.0.0.1');
    });
    assert.equal(echoV1, 'ECHO:HELLO_IPC_V1');

    // Close stdin EOF -> guest v1 MUST exit cleanly with code 0
    guestV1Proc.child.stdin.end();
    const exitV1 = await guestV1Proc.waitForExit();
    assert.equal(exitV1, 0, 'IPC v1 guest must exit 0 on stdin EOF');
    guestV1Proc = null;

    // 3. IPC v2 Guest child process (open stdin NDJSON commands, <=256B stdout, secret redaction)
    const secretToken = 'IPC_V2_SUPER_SECRET_TOKEN_7777';
    guestV2Proc = spawnBridge([
      'guest',
      String(guestUdp.port),
      hostKeyHex,
      '--ipc-version',
      '2',
    ]);

    guestV2Proc.child.stdin.write(
      JSON.stringify({
        v: 2,
        cmd: 'init',
        profile: {
          version: 1,
          transportPolicy: 'auto',
          dhtBootstrap: [bootstrapArg],
          participantRelay: 'off',
          externalRelays: [
            {
              name: 'dummy-relay',
              publicKey: 'aa'.repeat(32),
              token: secretToken,
              priority: 1,
              enabled: true,
            },
          ],
          relayStartDelayMs: 3500,
          directTimeoutMs: 10000,
          relayTimeoutMs: 8000,
          retryCount: 1,
          upgradeIntervalMs: 30000,
          voiceMaxLatencyMs: 150,
        },
      }) + '\n'
    );

    const portV2Line = await guestV2Proc.waitForLine((l) => l.startsWith('PORT '));
    await guestV2Proc.waitForLine((l) => l === 'READY');
    const bridgePortV2 = Number(portV2Line.slice(5));

    // Start direct (d1) and a relay attempt (r1), then cancel r1 and commit d1
    guestV2Proc.child.stdin.write(JSON.stringify({ v: 2, cmd: 'start_direct', attemptId: 'd1' }) + '\n');
    guestV2Proc.child.stdin.write(
      JSON.stringify({ v: 2, cmd: 'start_relay', attemptId: 'r1', candidateIndex: 0, transport: 'udp_blind_relay' }) + '\n'
    );
    guestV2Proc.child.stdin.write(JSON.stringify({ v: 2, cmd: 'cancel_attempt', attemptId: 'r1' }) + '\n');

    await guestV2Proc.waitForLine((l) => l.includes('V2 EVENT CANCELLED id=r1'));
    await guestV2Proc.waitForLine((l) => l.includes('V2 EVENT TRANSPORT_READY id=d1'));

    guestV2Proc.child.stdin.write(JSON.stringify({ v: 2, cmd: 'commit_attempt', attemptId: 'd1' }) + '\n');
    await guestV2Proc.waitForLine((l) => l.includes('V2 EVENT COMMIT_OK id=d1'));

    guestV2Proc.child.stdin.write(JSON.stringify({ v: 2, cmd: 'metrics' }) + '\n');
    await guestV2Proc.waitForLine((l) => l.startsWith('V2 METRICS '));

    // Verify actual datagram flows across IPC v2 child process tunnel
    const echoV2 = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('IPC v2 datagram timeout')), 4000);
      guestUdp.sock.once('message', (msg) => {
        clearTimeout(t);
        resolve(msg.toString('utf8'));
      });
      guestUdp.sock.send(Buffer.from('HELLO_IPC_V2'), bridgePortV2, '127.0.0.1');
    });
    assert.equal(echoV2, 'ECHO:HELLO_IPC_V2');

    // Clean shutdown command
    guestV2Proc.child.stdin.write(JSON.stringify({ v: 2, cmd: 'shutdown' }) + '\n');
    const exitV2 = await guestV2Proc.waitForExit();
    assert.equal(exitV2, 0, 'IPC v2 guest must exit 0 on shutdown command');

    for (const line of guestV2Proc.lines) {
      assert.ok(Buffer.byteLength(line, 'utf8') <= 256, `IPC v2 line exceeded 256B: ${line}`);
      assert.equal(line.includes(secretToken), false, 'Secret token must NEVER appear in IPC v2 stdout');
    }
    const stderrAll = guestV2Proc.stderrChunks.join('');
    assert.equal(stderrAll.includes(secretToken), false, 'Secret token must NEVER appear in stderr');
    guestV2Proc = null;

    // Cleanly stop host via stdin EOF
    hostProc.child.stdin.end();
    const exitHost = await hostProc.waitForExit();
    assert.equal(exitHost, 0, 'IPC v1 host must exit 0 on stdin EOF');
    hostProc = null;
  } finally {
    if (guestV1Proc) guestV1Proc.child.kill('SIGKILL');
    if (guestV2Proc) guestV2Proc.child.kill('SIGKILL');
    if (hostProc) hostProc.child.kill('SIGKILL');
    hostUdp.sock.close();
    guestUdp.sock.close();
    await Promise.all(routers.map((r) => r.destroy()));
    await bootstrapper.destroy();
  }
});

function generateSelfSignedCert(cn = '127.0.0.1') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-ipc-tls-'));
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  try {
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
        `subjectAltName=IP:${cn}`,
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

test('IPC v2 force-relay disables UDP and supports clean TCP/TLS guests, metrics and deadlines', async () => {
  const creds = generateSelfSignedCert('127.0.0.1');
  const ownerToken = 'IPC_V2_HOST_OWNER_TOKEN_SECRET_999';
  const tcpServer = new TcpRelayServer({
    tlsKey: creds.key,
    tlsCert: creds.cert,
    authRequired: true,
    authTokens: [ownerToken],
  });
  const addr = await tcpServer.listen(0, '127.0.0.1');
  const tcpEndpoint = `127.0.0.1:${addr.port}`;

  const hostUdp = await bindUdpSocket();
  const guestUdp = await bindUdpSocket();
  hostUdp.sock.on('message', (msg, rinfo) => {
    hostUdp.sock.send(Buffer.from(`TCP_IPC:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);

  let hostV2 = null;
  let guestV2 = null;
  let budgetGuest = null;

  try {
    hostV2 = spawnBridge(['host', String(hostUdp.port), '--ipc-version', '2']);
    hostV2.child.stdin.write(
      JSON.stringify({
        v: 2,
        cmd: 'init',
        profile: { ...DEFAULTS, transportPolicy: 'force-relay' },
        roomIdHex: roomId.toString('hex'),
        certFingerprintHex: certFingerprint.toString('hex'),
        tcpRelays: [
          {
            endpoint: tcpEndpoint,
            tlsPinSha256: creds.pinSha256,
            authToken: ownerToken,
            wantGuestTicket: true,
          },
        ],
      }) + '\n'
    );

    const keyLine = await hostV2.waitForLine((l) => l.startsWith('KEY '));
    const tcpRegLine = await hostV2.waitForLine((l) => l.startsWith('V2 TCP_REG '));
    await hostV2.waitForLine((l) => l === 'READY');
    assert.ok(hostV2.lines.includes('V2 EVENT HOST_READY id=host code=udp_unavailable ms=0'));

    const hostKeyHex = keyLine.slice(4);
    assert.equal(hostKeyHex.length, 64);

    // Parse guestTicket from V2 TCP_REG
    const tktMatch = tcpRegLine.match(/tkt=([A-Za-z0-9_-]+)/);
    assert.ok(tktMatch && tktMatch[1] !== 'none', `Expected guestTicket in ${tcpRegLine}`);
    const guestTicketB64 = tktMatch[1];
    assert.equal(Buffer.from(guestTicketB64, 'base64url').length, 62);

    // Permanent owner token MUST NEVER leak to host stdout/stderr!
    assert.equal(hostV2.lines.join('\n').includes(ownerToken), false);
    assert.equal(hostV2.stderrChunks.join('').includes(ownerToken), false);

    guestV2 = spawnBridge(['guest', String(guestUdp.port), hostKeyHex, '--ipc-version', '2']);
    guestV2.child.stdin.write(
      JSON.stringify({
        v: 2,
        cmd: 'init',
        budgetMs: 12000,
        profile: { ...DEFAULTS, transportPolicy: 'force-relay' },
        inviteRelays: [{ tcpEndpoint, tlsPinSha256: creds.pinSha256, guestTicket: guestTicketB64 }],
        roomIdHex: roomId.toString('hex'),
        certFingerprintHex: certFingerprint.toString('hex'),
      }) + '\n'
    );

    const portLine = await guestV2.waitForLine((l) => l.startsWith('PORT '));
    await guestV2.waitForLine((l) => l === 'READY');
    const bridgePort = Number(portLine.slice(5));

    guestV2.child.stdin.write(JSON.stringify({ cmd: 'start_direct', attemptId: 'no-udp', timeoutMs: 400 }) + '\n');
    await guestV2.waitForLine((line) => line.includes('ATTEMPT_FAIL id=no-udp'));

    guestV2.child.stdin.write(
      JSON.stringify({ v: 2, cmd: 'start_relay', attemptId: 'tcp1', candidateIndex: 0, transport: 'tcp_443' }) + '\n'
    );
    await guestV2.waitForLine((l) => l.includes('V2 EVENT TRANSPORT_READY id=tcp1'));

    guestV2.child.stdin.write(JSON.stringify({ v: 2, cmd: 'commit_attempt', attemptId: 'tcp1' }) + '\n');
    await guestV2.waitForLine((l) => l.includes('V2 EVENT COMMIT_OK id=tcp1'));

    // Verify datagram echo over TCP/TLS 443 through IPC v2 host & guest processes!
    const echoed = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('IPC v2 TCP/TLS echo timeout')), 4000);
      guestUdp.sock.once('message', (msg) => {
        clearTimeout(t);
        resolve(msg.toString('utf8'));
      });
      guestUdp.sock.send(Buffer.from('NO_UDP_HELLO'), bridgePort, '127.0.0.1');
    });
    assert.equal(echoed, 'TCP_IPC:NO_UDP_HELLO');

    // Verify live V2 METRICS reports active epoch=1 and kind=4 (TCP_443)
    guestV2.child.stdin.write(JSON.stringify({ v: 2, cmd: 'metrics' }) + '\n');
    const metricsLine = await guestV2.waitForLine((l) => l.startsWith('V2 METRICS '));
    assert.ok(metricsLine.includes('epoch=1'), `Expected epoch=1 in ${metricsLine}`);
    assert.ok(metricsLine.includes('kind=4'), `Expected kind=4 (TCP_443) in ${metricsLine}`);
    assert.equal(guestV2.lines.join('\n').includes(guestTicketB64), false);

    // 3. Verify budgetMs enforcement (expired budget rejects new attempt with ERR_BUDGET_EXCEEDED)
    budgetGuest = spawnBridge(['guest', String(guestUdp.port), hostKeyHex, '--ipc-version', '2', '--no-udp']);
    budgetGuest.child.stdin.write(
      JSON.stringify({
        v: 2,
        cmd: 'init',
        budgetMs: 80,
        profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
        inviteRelays: [{ tcpEndpoint, tlsPinSha256: creds.pinSha256 }],
        roomIdHex: roomId.toString('hex'),
        certFingerprintHex: certFingerprint.toString('hex'),
      }) + '\n'
    );
    await budgetGuest.waitForLine((l) => l === 'READY');
    await new Promise((r) => setTimeout(r, 120));
    budgetGuest.child.stdin.write(
      JSON.stringify({ v: 2, cmd: 'start_relay', attemptId: 'late1', candidateIndex: 0, transport: 'tcp_443' }) + '\n'
    );
    await budgetGuest.waitForLine((l) => l.includes('V2 EVENT ATTEMPT_FAIL id=late1 code=ERR_BUDGET_EXCEEDED'));

    budgetGuest.child.stdin.write(JSON.stringify({ v: 2, cmd: 'shutdown' }) + '\n');
    assert.equal(await budgetGuest.waitForExit(), 0);
    budgetGuest = null;

    guestV2.child.stdin.write(JSON.stringify({ v: 2, cmd: 'shutdown' }) + '\n');
    assert.equal(await guestV2.waitForExit(), 0);
    guestV2 = null;

    hostV2.child.stdin.write(JSON.stringify({ v: 2, cmd: 'shutdown' }) + '\n');
    assert.equal(await hostV2.waitForExit(), 0);
    hostV2 = null;
  } finally {
    if (budgetGuest) budgetGuest.child.kill('SIGKILL');
    if (guestV2) guestV2.child.kill('SIGKILL');
    if (hostV2) hostV2.child.kill('SIGKILL');
    hostUdp.sock.close();
    guestUdp.sock.close();
    await tcpServer.close();
  }
});

test('M3.2 PV4 mixed-version matrix: 0.2.4 <-> 0.2.4, 0.2.4 Host <-> M3.2 Guest, M3.2 Host <-> 0.2.4 Guest, M3.2 <-> M3.2 (including 1-byte packets)', async () => {
  const bootPort = await pickFreeUdpPort();
  const bootstrapper = HyperDHT.bootstrapper(bootPort, '127.0.0.1');
  await bootstrapper.ready();
  const bootstrap = [{ host: '127.0.0.1', port: bootPort }];
  const routers = [];
  for (let i = 0; i < 3; i++) {
    const r = new HyperDHT({ ephemeral: false, firewalled: false, bootstrap });
    await r.ready();
    routers.push(r);
  }
  const bootstrapArg = `127.0.0.1:${bootPort}`;

  const combos = [
    { name: '0.2.4 Host <-> 0.2.4 Guest', hostScript: LEGACY_024_SCRIPT, guestScript: LEGACY_024_SCRIPT },
    { name: '0.2.4 Host <-> M3.2 Guest v1', hostScript: LEGACY_024_SCRIPT, guestScript: IPC_SCRIPT },
    { name: 'M3.2 Host <-> 0.2.4 Guest', hostScript: IPC_SCRIPT, guestScript: LEGACY_024_SCRIPT },
    { name: 'M3.2 Host <-> M3.2 Guest v1', hostScript: IPC_SCRIPT, guestScript: IPC_SCRIPT },
  ];

  try {
    for (const combo of combos) {
      const hostUdp = await bindUdpSocket();
      const guestUdp = await bindUdpSocket();
      hostUdp.sock.on('message', (msg, rinfo) => {
        hostUdp.sock.send(Buffer.concat([Buffer.from('OK:'), msg]), rinfo.port, '127.0.0.1');
      });

      let hostProc = null;
      let guestProc = null;
      try {
        hostProc = spawnScript(combo.hostScript, ['host', String(hostUdp.port), '--bootstrap', bootstrapArg]);
        const keyLine = await hostProc.waitForLine((l) => l.startsWith('KEY '));
        await hostProc.waitForLine((l) => l === 'READY');
        const hostKeyHex = keyLine.slice(4);

        guestProc = spawnScript(combo.guestScript, [
          'guest',
          String(guestUdp.port),
          hostKeyHex,
          '--bootstrap',
          bootstrapArg,
        ]);
        const portLine = await guestProc.waitForLine((l) => l.startsWith('PORT '));
        const bridgePort = Number(portLine.slice(5));
        assert.ok(bridgePort > 0, `${combo.name}: expected valid bridgePort`);

        // Verify 1-byte packet first (regression guard: M3.1 stalled waiting for >=7 bytes!)
        const echo1B = await new Promise((resolve, reject) => {
          const t = setTimeout(() => reject(new Error(`${combo.name}: 1-byte packet timeout`)), 4000);
          guestUdp.sock.once('message', (m) => {
            clearTimeout(t);
            resolve(m.toString('utf8'));
          });
          guestUdp.sock.send(Buffer.from('Z'), bridgePort, '127.0.0.1');
        });
        assert.equal(echo1B, 'OK:Z', `${combo.name}: 1-byte echo mismatch`);

        // Verify standard payload packet
        const echoPayload = await new Promise((resolve, reject) => {
          const t = setTimeout(() => reject(new Error(`${combo.name}: payload timeout`)), 4000);
          guestUdp.sock.once('message', (m) => {
            clearTimeout(t);
            resolve(m.toString('utf8'));
          });
          guestUdp.sock.send(Buffer.from(`PV4_MIX_${combo.name}`), bridgePort, '127.0.0.1');
        });
        assert.equal(echoPayload, `OK:PV4_MIX_${combo.name}`, `${combo.name}: echo mismatch`);

        guestProc.child.stdin.end();
        assert.equal(await guestProc.waitForExit(), 0, `${combo.name}: guest must exit 0`);
        guestProc = null;

        hostProc.child.stdin.end();
        assert.equal(await hostProc.waitForExit(), 0, `${combo.name}: host must exit 0`);
        hostProc = null;
      } finally {
        if (guestProc) guestProc.child.kill('SIGKILL');
        if (hostProc) hostProc.child.kill('SIGKILL');
        hostUdp.sock.close();
        guestUdp.sock.close();
      }
    }
  } finally {
    await Promise.all(routers.map((r) => r.destroy()));
    await bootstrapper.destroy();
  }
});

test('M3.2 Host IPC v2 auto-mode with blackholed UDP bootstrap finishes TCP/TLS registration well under 12s Rust wait', async () => {
  const creds = generateSelfSignedCert('127.0.0.1');
  const ownerToken = 'AUTO_MODE_BLACKHOLE_TOKEN_555';
  const tcpServer = new TcpRelayServer({
    tlsKey: creds.key,
    tlsCert: creds.cert,
    authRequired: true,
    authTokens: [ownerToken],
  });
  const addr = await tcpServer.listen(0, '127.0.0.1');
  const tcpEndpoint = `127.0.0.1:${addr.port}`;

  // Blackhole UDP socket that accepts packets and NEVER responds (simulates blocked UDP bootstrap)
  const blackholeUdp = await bindUdpSocket();
  const hostUdp = await bindUdpSocket();
  const guestUdp = await bindUdpSocket();
  hostUdp.sock.on('message', (msg, rinfo) => {
    hostUdp.sock.send(Buffer.from(`BH:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);

  let hostProc = null;
  let guestProc = null;

  try {
    const t0 = Date.now();
    // Auto mode (UDP NOT disabled!), pointing at unresponsive blackhole bootstrapper + live TCP relay
    hostProc = spawnBridge([
      'host',
      String(hostUdp.port),
      '--ipc-version',
      '2',
    ]);
    hostProc.child.stdin.write(
      JSON.stringify({
        v: 2,
        cmd: 'init',
        disableUdp: false,
        profile: { ...DEFAULTS, dhtBootstrap: [`127.0.0.1:${blackholeUdp.port}`] },
        roomIdHex: roomId.toString('hex'),
        certFingerprintHex: certFingerprint.toString('hex'),
        tcpRelays: [
          {
            endpoint: tcpEndpoint,
            tlsPinSha256: creds.pinSha256,
            authToken: ownerToken,
            wantGuestTicket: true,
          },
        ],
      }) + '\n'
    );

    const keyLine = await hostProc.waitForLine((l) => l.startsWith('KEY '), 10000);
    const tcpRegLine = await hostProc.waitForLine((l) => l.startsWith('V2 TCP_REG '), 10000);
    await hostProc.waitForLine((l) => l === 'READY', 10000);
    const startupMs = Date.now() - t0;

    assert.ok(
      startupMs < 7500,
      `Host auto-mode startup under UDP blackhole must finish well under 12s Rust limit (took ${startupMs}ms)`
    );

    const hostKeyHex = keyLine.slice(4);
    const tktMatch = tcpRegLine.match(/tkt=([A-Za-z0-9_-]+)/);
    assert.ok(tktMatch && tktMatch[1] !== 'none');
    const rendezvousId = computeRendezvousId({
      roomId,
      certFingerprint,
      hostDhtPubKey: Buffer.from(hostKeyHex, 'hex'),
    });

    // Verify Guest connects immediately over TCP/TLS 443 and exchanges datagrams
    guestProc = spawnBridge(['guest', String(guestUdp.port), hostKeyHex, '--ipc-version', '2', '--no-udp']);
    guestProc.child.stdin.write(
      JSON.stringify({
        v: 2,
        cmd: 'init',
        budgetMs: 10000,
        profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
        inviteRelays: [{ tcpEndpoint, tlsPinSha256: creds.pinSha256 }],
        inviteGuestTicket: tktMatch[1],
        inviteGuestTicketRelayIndex: 0,
        rendezvousIdHex: rendezvousId.toString('hex'),
      }) + '\n'
    );
    const portLine = await guestProc.waitForLine((l) => l.startsWith('PORT '));
    await guestProc.waitForLine((l) => l === 'READY');
    const bridgePort = Number(portLine.slice(5));

    guestProc.child.stdin.write(
      JSON.stringify({ v: 2, cmd: 'start_relay', attemptId: 't1', candidateIndex: 0, transport: 'tcp_443' }) + '\n'
    );
    await guestProc.waitForLine((l) => l.includes('V2 EVENT TRANSPORT_READY id=t1'));
    guestProc.child.stdin.write(JSON.stringify({ v: 2, cmd: 'commit_attempt', attemptId: 't1' }) + '\n');
    await guestProc.waitForLine((l) => l.includes('V2 EVENT COMMIT_OK id=t1'));

    const echoed = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('Blackhole fallback echo timeout')), 4000);
      guestUdp.sock.once('message', (m) => {
        clearTimeout(t);
        resolve(m.toString('utf8'));
      });
      guestUdp.sock.send(Buffer.from('UDP_BLACKHOLE_OK'), bridgePort, '127.0.0.1');
    });
    assert.equal(echoed, 'BH:UDP_BLACKHOLE_OK');

    guestProc.child.stdin.write(JSON.stringify({ v: 2, cmd: 'shutdown' }) + '\n');
    assert.equal(await guestProc.waitForExit(), 0);
    guestProc = null;

    hostProc.child.stdin.write(JSON.stringify({ v: 2, cmd: 'shutdown' }) + '\n');
    assert.equal(await hostProc.waitForExit(), 0);
    hostProc = null;
  } finally {
    if (guestProc) guestProc.child.kill('SIGKILL');
    if (hostProc) hostProc.child.kill('SIGKILL');
    blackholeUdp.sock.close();
    hostUdp.sock.close();
    guestUdp.sock.close();
    await tcpServer.close();
  }
});

test('M3.3 IPC v2 rejects invalid profile explicitly (no silent default fallback) and accepts Rust null-serialized profile', async () => {
  const hostUdp = await bindUdpSocket();
  const guestUdp = await bindUdpSocket();
  const dummyKeyHex = 'aa'.repeat(32);

  let badHost = null;
  let badGuest = null;
  let rustNullGuest = null;

  try {
    // 1. Host v2 with invalid profile -> explicit ERR_INVALID_PROFILE + exit(1)
    badHost = spawnBridge(['host', String(hostUdp.port), '--ipc-version', '2', '--no-udp']);
    badHost.child.stdin.write(
      JSON.stringify({ v: 2, cmd: 'init', profile: { version: 99, externalRelays: [] } }) + '\n'
    );
    await badHost.waitForLine((l) => l.includes('V2 EVENT INIT_ERROR id=init code=ERR_INVALID_PROFILE'));
    await badHost.waitForLine((l) => l === 'ERROR INVALID_PROFILE');
    assert.equal(await badHost.waitForExit(), 1, 'Host IPC v2 MUST exit 1 on invalid profile');
    assert.equal(badHost.lines.includes('READY'), false, 'Host MUST NOT silently fall back and emit READY');
    badHost = null;

    // 2. Guest v2 with invalid profile -> explicit ERR_INVALID_PROFILE + exit(1)
    badGuest = spawnBridge(['guest', String(guestUdp.port), dummyKeyHex, '--ipc-version', '2', '--no-udp']);
    badGuest.child.stdin.write(
      JSON.stringify({
        v: 2,
        cmd: 'init',
        profile: {
          version: 1,
          externalRelays: [{ name: 'missing-both', priority: 1, enabled: true }],
        },
      }) + '\n'
    );
    await badGuest.waitForLine((l) => l.includes('V2 EVENT INIT_ERROR id=init code=ERR_INVALID_PROFILE'));
    await badGuest.waitForLine((l) => l === 'ERROR INVALID_PROFILE');
    assert.equal(await badGuest.waitForExit(), 1, 'Guest IPC v2 MUST exit 1 on invalid profile');
    assert.equal(badGuest.lines.includes('READY'), false, 'Guest MUST NOT silently fall back and emit READY');
    badGuest = null;

    // 3. Guest v2 with Rust-serialized profile containing explicit null optional fields -> READY!
    rustNullGuest = spawnBridge(['guest', String(guestUdp.port), dummyKeyHex, '--ipc-version', '2', '--no-udp']);
    rustNullGuest.child.stdin.write(
      JSON.stringify({
        v: 2,
        cmd: 'init',
        profile: {
          ...DEFAULTS,
          transportPolicy: 'tcp-only',
          dhtBootstrap: Array(500).fill('bootstrap.example.com:49737'),
          probeTimeoutMs: null,
          totalConnectBudgetMs: null,
          externalRelays: [
            {
              name: 'rust-ca-relay',
              publicKey: null,
              tcpEndpoint: 'relay.example.com:443',
              token: null,
              tlsPinSha256: null,
              priority: 1,
              enabled: true,
            },
          ],
        },
      }) + '\n'
    );
    await rustNullGuest.waitForLine((l) => l.startsWith('PORT '));
    await rustNullGuest.waitForLine((l) => l === 'READY');
    rustNullGuest.child.stdin.write(JSON.stringify({ v: 2, cmd: 'shutdown' }) + '\n');
    assert.equal(await rustNullGuest.waitForExit(), 0);
    rustNullGuest = null;

    for (const args of [['host', String(hostUdp.port)], ['guest', String(guestUdp.port), dummyKeyHex]]) {
      const oversized = spawnBridge([...args, '--ipc-version', '2', '--no-udp']);
      try {
        oversized.child.stdin.write(JSON.stringify({ cmd: 'init', extra: 'x'.repeat(64 * 1024) }) + '\n');
        await oversized.waitForLine((line) => line.includes('code=ERR_INIT_TOO_LARGE'));
        assert.equal(await oversized.waitForExit(), 1);
        assert.equal(oversized.lines.includes('READY'), false);
      } finally {
        if (oversized.child.exitCode === null) oversized.child.kill();
      }
    }
  } finally {
    if (badHost) badHost.child.kill('SIGKILL');
    if (badGuest) badGuest.child.kill('SIGKILL');
    if (rustNullGuest) rustNullGuest.child.kill('SIGKILL');
    hostUdp.sock.close();
    guestUdp.sock.close();
  }
});

test('IPC v2 caps a stalled UDP dial at the shared phase deadline and leaves time for live TCP/TLS', async () => {
  const bootstrapPort = await pickFreeUdpPort();
  const bootstrapper = HyperDHT.bootstrapper(bootstrapPort, '127.0.0.1');
  const bootstrap = [`127.0.0.1:${bootstrapPort}`];
  await bootstrapper.ready();
  const relayDht = new HyperDHT({ ephemeral: false, firewalled: false, bootstrap });
  // Valid credentials can coincide with IPC grammar without changing its meaning.
  const ownerToken = 'READY';
  const relayGate = new BlindRelayGateServer(relayDht, { authTokens: [ownerToken] });
  const udpRelay = relayDht.createServer((stream) => setTimeout(() => relayGate.acceptSocket(stream), 500));
  const creds = generateSelfSignedCert();
  const tcpServer = new TcpRelayServer({ tlsKey: creds.key, tlsCert: creds.cert, authTokens: [ownerToken] });
  const hostUdp = await bindUdpSocket();
  const guestUdp = await bindUdpSocket();
  hostUdp.sock.on('message', (message, sender) => hostUdp.sock.send(message, sender.port, sender.address));
  let host;
  let guest;
  try {
    await udpRelay.listen();
    const publicKey = Buffer.from(udpRelay.publicKey).toString('hex');
    const addr = await tcpServer.listen(0, '127.0.0.1');
    const endpoint = `127.0.0.1:${addr.port}`;
    const roomIdHex = crypto.randomBytes(16).toString('hex');
    const certFingerprintHex = crypto.randomBytes(32).toString('hex');

    host = spawnBridge(['host', String(hostUdp.port), '--ipc-version', '2', '--no-udp']);
    host.child.stdin.write(JSON.stringify({
      cmd: 'init', roomIdHex, certFingerprintHex,
      tcpRelays: [{ endpoint, tlsPinSha256: creds.pinSha256, authToken: ownerToken }],
    }) + '\n');
    const hostKey = (await host.waitForLine((line) => line.startsWith('KEY '))).slice(4);
    const registration = await host.waitForLine((line) => line.startsWith('V2 TCP_REG '));
    const guestTicket = registration.match(/ tkt=([A-Za-z0-9_-]+)$/)[1];
    await host.waitForLine((line) => line === 'V2 EVENT HOST_READY id=host code=udp_unavailable ms=0');

    const fault = path.join(ROOT, 'tests/fixtures/stall-relay-dial.cjs');
    guest = spawnBridge(['guest', String(guestUdp.port), hostKey, '--ipc-version', '2'], ['--require', fault]);
    guest.child.stdin.write(JSON.stringify({
      cmd: 'init', roomIdHex, certFingerprintHex, budgetMs: 2200,
      inviteRelays: [{ publicKey }, { tcpEndpoint: endpoint, tlsPinSha256: creds.pinSha256, guestTicket }],
      profile: {
        ...DEFAULTS, dhtBootstrap: bootstrap,
        externalRelays: [{ name: 'udp', publicKey, token: ownerToken, priority: 1, enabled: true }],
      },
    }) + '\n');
    const guestPort = Number((await guest.waitForLine((line) => line.startsWith('PORT '))).slice(5));
    await guest.waitForLine((line) => line === 'READY');

    guest.child.stdin.write(JSON.stringify({
      cmd: 'start_relay', attemptId: 'udp', candidateIndex: 0, transport: 'udp_blind_relay',
      probeTimeoutMs: 1100, relayTimeoutMs: 1100, phaseTimeoutMs: 1100,
    }) + '\n');
    const started = await guest.waitForLine((line) => line.startsWith('V2 STATUS RELAY_CONNECTING route=udp_blind_relay'));
    const failed = await guest.waitForLine((line) => line.includes('ATTEMPT_FAIL id=udp'));
    const startMs = Number(started.match(/elapsed_ms=(\d+)/)[1]);
    const failureMs = Number(failed.match(/ ms=(\d+)/)[1]);
    assert.equal(relayGate._leases.size, 1, 'The real UDP authentication probe should have succeeded');
    assert.match(guest.stderrChunks.join(''), /UDP_DIAL_STARTED/);
    assert.ok(failureMs - startMs < 1450, 'Probe time must count against the same deadline as the stalled dial');

    guest.child.stdin.write(JSON.stringify({
      cmd: 'start_relay', attemptId: 'tcp', candidateIndex: 1, transport: 'tcp_443',
      relayTimeoutMs: 1000, phaseTimeoutMs: 1000,
    }) + '\n');
    await guest.waitForLine((line) => line.includes('TRANSPORT_READY id=tcp'));
    guest.child.stdin.write(JSON.stringify({ cmd: 'commit_attempt', attemptId: 'tcp', timeoutMs: 1000 }) + '\n');
    await guest.waitForLine((line) => line.includes('COMMIT_OK id=tcp'));
    const echoed = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('TCP fallback did not carry UDP data')), 2000);
      guestUdp.sock.once('message', (message) => {
        clearTimeout(timer);
        resolve(message.toString());
      });
      guestUdp.sock.send(Buffer.from('TCP_FALLBACK'), guestPort, '127.0.0.1');
    });
    assert.equal(echoed, 'TCP_FALLBACK');
  } finally {
    for (const proc of [guest, host]) {
      if (!proc) continue;
      proc.child.stdin.end();
      await proc.waitForExit();
    }
    hostUdp.sock.close();
    guestUdp.sock.close();
    relayGate.close();
    await udpRelay.close();
    await relayDht.destroy();
    await bootstrapper.destroy();
    await tcpServer.close();
  }
});

test('M3.3 IPC v2 forwards active-stream-closed as V2 EVENT TRANSPORT_LOST and recovers on the same loopback PORT', async () => {
  const creds = generateSelfSignedCert('127.0.0.1');
  const ownerToken = 'TRANSPORT_LOST_RECOVERY_TOKEN_999';
  const tcpServer = new TcpRelayServer({
    tlsKey: creds.key,
    tlsCert: creds.cert,
    authRequired: true,
    authTokens: [ownerToken],
    ticketMaxUses: 8,
  });
  const addr = await tcpServer.listen(0, '127.0.0.1');
  const tcpEndpoint = `127.0.0.1:${addr.port}`;

  const hostUdp = await bindUdpSocket();
  const guestUdp = await bindUdpSocket();
  hostUdp.sock.on('message', (msg, rinfo) => {
    hostUdp.sock.send(Buffer.from(`RECOV:${msg.toString('utf8')}`), rinfo.port, '127.0.0.1');
  });

  const roomId = crypto.randomBytes(16);
  const certFingerprint = crypto.randomBytes(32);

  let hostV2 = null;
  let guestV2 = null;

  try {
    hostV2 = spawnBridge(['host', String(hostUdp.port), '--ipc-version', '2', '--no-udp']);
    hostV2.child.stdin.write(
      JSON.stringify({
        v: 2,
        cmd: 'init',
        disableUdp: true,
        roomIdHex: roomId.toString('hex'),
        certFingerprintHex: certFingerprint.toString('hex'),
        tcpRelays: [
          {
            endpoint: tcpEndpoint,
            tlsPinSha256: creds.pinSha256,
            authToken: ownerToken,
            wantGuestTicket: true,
          },
        ],
      }) + '\n'
    );
    const keyLine = await hostV2.waitForLine((l) => l.startsWith('KEY '));
    const tcpRegLine = await hostV2.waitForLine((l) => l.startsWith('V2 TCP_REG '));
    await hostV2.waitForLine((l) => l === 'READY');

    const hostKeyHex = keyLine.slice(4);
    const tktMatch = tcpRegLine.match(/tkt=([A-Za-z0-9_-]+)/);
    assert.ok(tktMatch && tktMatch[1] !== 'none');
    const rendezvousId = computeRendezvousId({
      roomId,
      certFingerprint,
      hostDhtPubKey: Buffer.from(hostKeyHex, 'hex'),
    });

    guestV2 = spawnBridge(['guest', String(guestUdp.port), hostKeyHex, '--ipc-version', '2', '--no-udp']);
    guestV2.child.stdin.write(
      JSON.stringify({
        v: 2,
        cmd: 'init',
        budgetMs: 8000,
        profile: { ...DEFAULTS, transportPolicy: 'tcp-only', externalRelays: [] },
        inviteRelays: [{ tcpEndpoint, tlsPinSha256: creds.pinSha256 }],
        inviteGuestTicket: tktMatch[1],
        inviteGuestTicketRelayIndex: 0,
        rendezvousIdHex: rendezvousId.toString('hex'),
      }) + '\n'
    );
    const portLine = await guestV2.waitForLine((l) => l.startsWith('PORT '));
    await guestV2.waitForLine((l) => l === 'READY');
    const bridgePort = Number(portLine.slice(5));

    const echo = (txt) =>
      new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(`echo timeout ${txt}`)), 4000);
        guestUdp.sock.once('message', (m) => { clearTimeout(t); resolve(m.toString('utf8')); });
        guestUdp.sock.send(Buffer.from(txt), bridgePort, '127.0.0.1');
      });

    // 1. Connect initial attempt t1 over TCP/TLS 443
    guestV2.child.stdin.write(
      JSON.stringify({ v: 2, cmd: 'start_relay', attemptId: 't1', candidateIndex: 0, transport: 'tcp_443' }) + '\n'
    );
    await guestV2.waitForLine((l) => l.includes('V2 EVENT TRANSPORT_READY id=t1'));
    guestV2.child.stdin.write(JSON.stringify({ v: 2, cmd: 'commit_attempt', attemptId: 't1' }) + '\n');
    await guestV2.waitForLine((l) => l.includes('V2 EVENT COMMIT_OK id=t1'));
    assert.equal(await echo('BEFORE_DROP'), 'RECOV:BEFORE_DROP');

    // 2. Forcibly drop active paired TCP sockets on relay server (simulating active path loss!)
    assert.equal(tcpServer._activePairs.size, 1);
    for (const pair of Array.from(tcpServer._activePairs)) {
      pair.guestConn.sock.destroy();
      pair.hostConn.sock.destroy();
    }

    // 3. Guest IPC v2 MUST report V2 EVENT TRANSPORT_LOST id=t1 so Rust leaves Connected status!
    const lostLine = await guestV2.waitForLine((l) =>
      l.startsWith('V2 EVENT TRANSPORT_LOST id=t1 ')
    );
    assert.ok(lostLine.includes('epoch=1'), `Expected epoch=1 in ${lostLine}`);
    assert.ok(lostLine.includes('kind=4'), `Expected kind=4 (TCP_443) in ${lostLine}`);

    // 4. Parent initiates recovery attempt t2 on the SAME guest process & SAME loopback PORT!
    guestV2.child.stdin.write(
      JSON.stringify({ v: 2, cmd: 'start_relay', attemptId: 't2', candidateIndex: 0, transport: 'tcp_443' }) + '\n'
    );
    await guestV2.waitForLine((l) => l.includes('V2 EVENT TRANSPORT_READY id=t2'));
    guestV2.child.stdin.write(JSON.stringify({ v: 2, cmd: 'commit_attempt', attemptId: 't2' }) + '\n');
    await guestV2.waitForLine((l) => l.includes('V2 EVENT COMMIT_OK id=t2'));

    // 5. Traffic resumes cleanly on the exact same bridgePort!
    assert.equal(await echo('AFTER_RECOVERY'), 'RECOV:AFTER_RECOVERY');

    guestV2.child.stdin.write(JSON.stringify({ v: 2, cmd: 'shutdown' }) + '\n');
    assert.equal(await guestV2.waitForExit(), 0);
    guestV2 = null;

    hostV2.child.stdin.write(JSON.stringify({ v: 2, cmd: 'shutdown' }) + '\n');
    assert.equal(await hostV2.waitForExit(), 0);
    hostV2 = null;
  } finally {
    if (guestV2) guestV2.child.kill('SIGKILL');
    if (hostV2) hostV2.child.kill('SIGKILL');
    hostUdp.sock.close();
    guestUdp.sock.close();
    await tcpServer.close();
  }
});


