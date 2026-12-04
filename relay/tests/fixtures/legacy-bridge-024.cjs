#!/usr/bin/env node
'use strict';

/**
 * Fixture for the PV4 wire protocol used by the legacy 0.2.4 overlay bridge.
 * - Host mode (`host <quicPort> [--bootstrap host:port]`):
 *   - Accepts HyperDHT Noise streams, immediately sends 2-byte zero-length greeting `0x00 0x00`
 *     (`Buffer.alloc(2)`), then proxies raw `[u16 BE len][payload]` datagrams to `127.0.0.1:<quicPort>`
 *     (skipping any 0-length frames).
 *   - Emits `KEY <64hex>` and `READY`, exits 0 on stdin EOF.
 * - Guest mode (`guest <quicPort> <hostPubKeyHex> [--bootstrap host:port]`):
 *   - Connects via HyperDHT `fastOpen: true`, emits `SEARCHING` / `PUNCHING`.
 *   - Strictly WAITS for the host's `0x00 0x00` greeting (2-byte len=0 frame) BEFORE emitting `PORT <u16>`!
 *   - Proxies raw `[u16 BE len][payload]` datagrams between `127.0.0.1:<localPort>` and the stream.
 *   - Exits 0 on stdin EOF.
 */

const dgram = require('node:dgram');
const requireOverlay = require('../overlay-require.cjs');
const HyperDHT = requireOverlay('hyperdht');

function parseArgs(argv) {
  const positional = [];
  let bootstrap = null;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--bootstrap' && i + 1 < argv.length) {
      bootstrap = argv[++i]
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((p) => {
          const idx = p.lastIndexOf(':');
          return { host: p.slice(0, idx), port: Number(p.slice(idx + 1)) };
        });
    } else {
      positional.push(argv[i]);
    }
  }
  return {
    mode: positional[0] || '',
    quicPort: Number(positional[1] || 0),
    hostKeyHex: positional[2] || '',
    bootstrap,
  };
}

function encodeFrame(payload) {
  const out = Buffer.allocUnsafe(2 + payload.length);
  out.writeUInt16BE(payload.length, 0);
  payload.copy(out, 2);
  return out;
}

function createLegacyDecoder(onDatagram, onGreeting) {
  let buf = Buffer.alloc(0);
  return (chunk) => {
    buf = buf.length === 0 ? Buffer.from(chunk) : Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const len = buf.readUInt16BE(0);
      if (len === 0) {
        buf = buf.subarray(2);
        if (onGreeting) onGreeting();
        continue;
      }
      if (buf.length < 2 + len) return;
      const dgramBuf = buf.subarray(2, 2 + len);
      buf = buf.subarray(2 + len);
      onDatagram(dgramBuf);
    }
  };
}

async function runHost(opts) {
  const dht = new HyperDHT(opts.bootstrap ? { ephemeral: true, bootstrap: opts.bootstrap } : {});
  await dht.ready();
  const keyPair = HyperDHT.keyPair();
  const sockets = new Set();

  const server = dht.createServer({ shareLocalAddress: true }, (stream) => {
    const udp = dgram.createSocket('udp4');
    sockets.add(udp);
    let closed = false;
    const cleanup = () => {
      if (closed) return;
      closed = true;
      sockets.delete(udp);
      try { udp.close(); } catch {}
      if (!stream.destroyed) stream.destroy();
    };

    udp.on('message', (msg) => {
      if (!stream.destroyed && msg.length > 0 && msg.length <= 1500) {
        stream.write(encodeFrame(msg));
      }
    });
    udp.on('error', cleanup);
    udp.bind(0, '127.0.0.1', () => {
      // Exact legacy 0.2.4 host greeting: 2-byte zero-length frame!
      if (!stream.destroyed) {
        stream.write(Buffer.from([0x00, 0x00]));
      }
    });

    const push = createLegacyDecoder((dgramBuf) => {
      if (!closed) udp.send(dgramBuf, opts.quicPort, '127.0.0.1');
    });
    stream.on('data', push);
    stream.on('error', cleanup);
    stream.on('close', cleanup);
  });

  await server.listen(keyPair);
  process.stdout.write(`KEY ${Buffer.from(keyPair.publicKey).toString('hex')}\n`);
  process.stdout.write('READY\n');

  process.stdin.resume();
  process.stdin.once('end', async () => {
    for (const s of sockets) {
      try { s.close(); } catch {}
    }
    try { await server.close(); } catch {}
    try { await dht.destroy(); } catch {}
    process.exit(0);
  });
}

async function runGuest(opts) {
  const hostKeyBuf = Buffer.from(opts.hostKeyHex, 'hex');
  const dht = new HyperDHT(opts.bootstrap ? { ephemeral: true, bootstrap: opts.bootstrap } : {});
  await dht.ready();

  const udp = dgram.createSocket('udp4');
  await new Promise((res, rej) => {
    udp.once('error', rej);
    udp.bind(0, '127.0.0.1', () => {
      udp.off('error', rej);
      res();
    });
  });
  const localPort = udp.address().port;

  let closed = false;
  let greetingReceived = false;
  let peerUdpAddr = null;

  process.stdout.write('SEARCHING\n');
  process.stdout.write('PUNCHING\n');

  const stream = dht.connect(hostKeyBuf, {
    keyPair: HyperDHT.keyPair(),
    fastOpen: true,
    lan: true,
  });

  const cleanup = async () => {
    if (closed) return;
    closed = true;
    if (!stream.destroyed) stream.destroy();
    try { udp.close(); } catch {}
    try { await dht.destroy(); } catch {}
  };

  const timer = setTimeout(async () => {
    if (!greetingReceived && !closed) {
      process.stdout.write('ERROR DIRECT\n');
      await cleanup();
      process.exit(1);
    }
  }, 10000);

  const push = createLegacyDecoder(
    (dgramBuf) => {
      if (closed) return;
      const targetPort = opts.quicPort || (peerUdpAddr && peerUdpAddr.port);
      const targetHost = (peerUdpAddr && peerUdpAddr.address) || '127.0.0.1';
      if (targetPort) udp.send(dgramBuf, targetPort, targetHost);
    },
    () => {
      // Exact legacy 0.2.4 guest behavior: ONLY emit PORT after receiving 0x00 0x00 greeting!
      if (!greetingReceived && !closed) {
        greetingReceived = true;
        clearTimeout(timer);
        process.stdout.write(`PORT ${localPort}\n`);
      }
    }
  );

  stream.on('data', push);
  stream.once('error', async () => {
    clearTimeout(timer);
    if (!closed) {
      process.stdout.write('ERROR DIRECT\n');
      await cleanup();
      process.exit(1);
    }
  });

  udp.on('message', (msg, rinfo) => {
    peerUdpAddr = { address: rinfo.address, port: rinfo.port };
    if (!stream.destroyed && msg.length > 0 && msg.length <= 1500) {
      stream.write(encodeFrame(msg));
    }
  });

  process.stdin.resume();
  process.stdin.once('end', async () => {
    clearTimeout(timer);
    await cleanup();
    process.exit(0);
  });
}

(async () => {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.mode === 'host') {
    await runHost(opts);
  } else if (opts.mode === 'guest') {
    await runGuest(opts);
  } else {
    process.stderr.write('Usage: legacy-bridge-024.cjs <host|guest> ...\n');
    process.exit(2);
  }
})();
