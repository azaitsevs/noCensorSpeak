'use strict';

const dgram = require('node:dgram');

const LOOPBACK = '127.0.0.1';
const MAX_PACKET = 1500;
const MAX_PEERS = 16;
const MAX_UDP_SENDS = 32;
const JOIN_TIMEOUT = 24_000;
const OPEN_TIMEOUT = 9_000;
const IDLE_TIMEOUT = 30_000;
const ANNOUNCEMENT_TIMEOUT = 12_000;
const LOOKUP_TIMEOUT = 7000;
const LOOKUP_INTERVAL = 5000;

let dht;
let cleanup = () => {};
let stopping = false;

function report(line) {
  if (!stopping) process.stdout.write(line + '\n');
}

function stop(code) {
  if (stopping) return;
  stopping = true;
  // Closing an announcer normally withdraws the key. An unresponsive DHT
  // must not keep this process alive after the application's pipe closes.
  setTimeout(() => process.exit(code), 900);
  cleanup();
  Promise.resolve(dht?.destroy()).then(() => process.exit(code), () => process.exit(code));
}

function fail(reason) {
  report('ERROR ' + reason);
  stop(1);
}

process.stdin.on('end', () => stop(0));
process.stdin.on('error', () => stop(0));
process.stdout.on('error', () => stop(1));
process.on('uncaughtException', () => fail('START'));
process.on('unhandledRejection', () => fail('START'));
process.stdin.resume();

// HyperDHT can negotiate a separate payload relay if the other peer offers
// one. This transport only accepts direct streams. DHT rendezvous and hole
// punching requests still go through the normal HyperDHT discovery nodes.
function directHandshake(NoiseWrap, keyPair, remoteKey, authenticated) {
  const handshake = new NoiseWrap(keyPair, remoteKey);
  const recv = handshake.recv.bind(handshake);
  handshake.recv = (data) => {
    const payload = recv(data);
    if (payload.relayThrough) throw new Error('Payload relay is disabled');
    // A valid Noise reply proves that the peer answered. QUIC still needs
    // to verify the room's pinned certificate and request admission.
    if (remoteKey && !payload.error) authenticated?.();
    return payload;
  };
  return handshake;
}

function boundedNoiseStream(NoiseSecretStream) {
  // The vendored Noise stream accepts a 24-bit record length. Limit it
  // before the decoder can allocate a record based on the wire header.
  const MAX_NOISE_RECORD = MAX_PACKET + 2 + 32;
  return class BridgeNoiseStream extends NoiseSecretStream {
    constructor(initiator, rawStream, opts) {
      super(initiator, rawStream, { ...opts, enableSend: false });
      this.recordHeader = Buffer.allocUnsafe(3);
      this.recordHeaderBytes = 0;
      this.recordRemaining = 0;
    }

    _onrawdata(data) {
      let offset = 0;
      while (offset < data.length && !this.destroying) {
        if (this.recordRemaining === 0) {
          const size = Math.min(3 - this.recordHeaderBytes, data.length - offset);
          data.copy(this.recordHeader, this.recordHeaderBytes, offset, offset + size);
          this.recordHeaderBytes += size;
          offset += size;
          if (this.recordHeaderBytes < 3) return;

          this.recordHeaderBytes = 0;
          this.recordRemaining = this.recordHeader.readUIntLE(0, 3);
          if (this.recordRemaining === 0 || this.recordRemaining > MAX_NOISE_RECORD) {
            this.destroy(new Error('Invalid Noise record size'));
            return;
          }
          super._onrawdata(this.recordHeader);
        }

        const size = Math.min(this.recordRemaining, data.length - offset);
        if (size === 0) return;
        super._onrawdata(data.subarray(offset, offset + size));
        this.recordRemaining -= size;
        offset += size;
      }
    }
  };
}

function tunnel(stream, quicPort, host, onReady, onClose) {
  const socket = dgram.createSocket('udp4');
  const header = Buffer.allocUnsafe(2);
  let headerBytes = 0;
  let packet;
  let packetBytes = 0;
  let pendingSends = 0;
  let blocked = false;
  let opened = false;
  let bound = false;
  let greeting = host;
  let active = false;
  let closed = false;
  let activity = Date.now();

  const idle = setInterval(() => {
    if (Date.now() - activity > (active ? IDLE_TIMEOUT : OPEN_TIMEOUT)) close();
  }, 1000);

  function close() {
    if (closed) return;
    closed = true;
    clearInterval(idle);
    stream.destroy();
    // The socket can still be binding if the stream closed during setup.
    try { socket.close(); } catch {}
    onClose();
  }

  function write(frame) {
    blocked = !stream.write(frame);
  }

  function activate() {
    if (closed || !opened || !bound || !greeting || active) return;
    active = true;
    activity = Date.now();
    // One zero-length frame confirms that the host's dedicated loopback
    // socket exists before the guest attempts its QUIC handshake.
    if (host) write(Buffer.alloc(2));
    onReady(socket.address().port);
  }

  stream.on('error', close);
  stream.once('close', close);
  stream.once('end', close);
  stream.on('drain', () => { blocked = false; });
  stream.on('data', (data) => {
    let offset = 0;
    while (offset < data.length && !closed) {
      if (!packet) {
        const size = Math.min(2 - headerBytes, data.length - offset);
        data.copy(header, headerBytes, offset, offset + size);
        headerBytes += size;
        offset += size;
        if (headerBytes < 2) return;

        headerBytes = 0;
        const length = header.readUInt16BE();
        if (!greeting && length === 0) {
          greeting = true;
          activate();
          continue;
        }
        if (!active || length === 0 || length > MAX_PACKET) {
          close();
          return;
        }
        packet = Buffer.allocUnsafe(length);
      }

      const size = Math.min(packet.length - packetBytes, data.length - offset);
      data.copy(packet, packetBytes, offset, offset + size);
      packetBytes += size;
      offset += size;
      if (packetBytes !== packet.length) continue;

      activity = Date.now();
      if (pendingSends < MAX_UDP_SENDS) {
        pendingSends++;
        socket.send(packet, (error) => {
          pendingSends--;
          if (error) close();
        });
      }
      packet = undefined;
      packetBytes = 0;
    }
  });
  socket.on('error', close);
  socket.on('message', (message) => {
    if (!active || closed || message.length === 0 || message.length > MAX_PACKET) return;
    activity = Date.now();
    // With a full Noise queue, drop UDP packets and let QUIC recover.
    if (blocked) return;
    const frame = Buffer.allocUnsafe(message.length + 2);
    frame.writeUInt16BE(message.length);
    message.copy(frame, 2);
    write(frame);
  });
  socket.bind(0, LOOPBACK, () => {
    if (closed) return;
    socket.connect(quicPort, LOOPBACK, () => {
      bound = true;
      activate();
    });
  });
  stream.opened.then((result) => {
    if (!result) {
      close();
      return;
    }
    opened = true;
    activate();
  });

  return close;
}

async function hostRoom(quicPort, streamOptions) {
  const keyPair = dht.constructor.keyPair();
  const peers = new Set();
  const pending = new Map();
  let lookup;
  let nextLookup;
  let lastStatus;
  const firstStatus = setTimeout(() => status('UNAVAILABLE'), ANNOUNCEMENT_TIMEOUT);
  const status = (current) => {
    clearTimeout(firstStatus);
    if (lastStatus === current) return;
    lastStatus = current;
    report(current);
  };

  const server = dht.createServer({
    ...streamOptions,
    firewall(remoteKey) {
      const now = Date.now();
      for (const [key, expires] of pending) {
        if (expires <= now) pending.delete(key);
      }
      const key = remoteKey.toString('hex');
      if (stopping || peers.size + pending.size >= MAX_PEERS || pending.has(key)) return true;
      pending.set(key, now + OPEN_TIMEOUT);
      return false;
    },
  }, (stream) => {
    pending.delete(stream.remotePublicKey.toString('hex'));
    if (stopping || peers.size >= MAX_PEERS) {
      stream.on('error', () => {});
      stream.destroy();
      return;
    }
    const close = tunnel(stream, quicPort, true, () => {}, () => peers.delete(close));
    peers.add(close);
  });
  cleanup = () => {
    clearTimeout(firstStatus);
    clearTimeout(nextLookup);
    lookup?.destroy();
    for (const close of peers) close();
    pending.clear();
  };

  dht.on('network-update', () => {
    if (!dht.online) status('UNAVAILABLE');
  });
  // Send the key before the network bind and first announcement so the
  // local room can open even when public discovery is still starting.
  report('KEY ' + keyPair.publicKey.toString('hex'));
  await server.listen(keyPair);
  if (stopping) return;
  const update = async () => {
    let found = false;
    if (dht.online) {
      lookup = dht.findPeer(keyPair.publicKey);
      const timeout = setTimeout(() => lookup?.destroy(), LOOKUP_TIMEOUT);
      try {
        for await (const { peer } of lookup) {
          if (keyPair.publicKey.equals(peer.publicKey)) {
            found = true;
            break;
          }
        }
      } catch {
        // DHT may be unreachable or the lookup was canceled.
      } finally {
        clearTimeout(timeout);
        lookup = undefined;
      }
    }
    if (stopping) return;
    status(found && dht.online ? 'READY' : 'UNAVAILABLE');
    nextLookup = setTimeout(update, LOOKUP_INTERVAL);
  };
  await update();
}

function joinRoom(quicPort, key, streamOptions) {
  let cancelPeer;
  let retry;
  let active = false;
  let peerAnswered = false;
  const deadline = setTimeout(() => fail(peerAnswered ? 'DIRECT' : 'SEARCH'), JOIN_TIMEOUT);
  cleanup = () => {
    clearTimeout(deadline);
    clearTimeout(retry);
    cancelPeer?.();
  };

  const connect = () => {
    if (stopping) return;
    const stream = dht.connect(key, {
      ...streamOptions,
      createHandshake(local, remote) {
        return streamOptions.createHandshake(local, remote, () => {
          if (peerAnswered) return;
          peerAnswered = true;
          report('PUNCHING');
        });
      },
      keyPair: dht.constructor.keyPair(),
    });
    cancelPeer = tunnel(stream, quicPort, false, (port) => {
      active = true;
      clearTimeout(deadline);
      report('PORT ' + port);
    }, () => {
      cancelPeer = undefined;
      if (stopping) return;
      if (active) fail('CLOSED');
      else retry = setTimeout(connect, 500);
    });
  };
  report('SEARCHING');
  connect();
}

function validPort(text) {
  return /^\d{1,5}$/.test(text) && +text > 0 && +text <= 65535;
}

async function main([mode, port, ...args]) {
  if (mode === '--test-bootstrap' && port === undefined) {
    const testnet = await require('hyperdht/testnet')(3);
    if (stopping) {
      await testnet.destroy();
      return;
    }
    cleanup = () => { void testnet.destroy(); };
    report('PORT ' + testnet.bootstrap[0].port);
    return;
  }
  if (!validPort(port) || (mode !== 'host' && mode !== 'guest')) return fail('START');

  let key;
  if (mode === 'guest') {
    const text = args.shift();
    if (!/^[a-f\d]{64}$/.test(text)) return fail('START');
    key = Buffer.from(text, 'hex');
  }
  const dhtOptions = { ephemeral: true, maxSize: 512 };
  if (args.length > 0) {
    const testBootstrap = /^--test-bootstrap=(\d{1,5})$/.exec(args[0]);
    if (args.length !== 1 || !testBootstrap || !validPort(testBootstrap[1])) return fail('START');
    dhtOptions.host = LOOPBACK;
    dhtOptions.bootstrap = [{ host: LOOPBACK, port: +testBootstrap[1] }];
  }

  const HyperDHT = require('hyperdht');
  const NoiseWrap = require('hyperdht/lib/noise-wrap');
  const Noise = boundedNoiseStream(require('@hyperswarm/secret-stream'));
  dht = new HyperDHT(dhtOptions);
  const streamOptions = {
    createHandshake: (local, remote, authenticated) => directHandshake(NoiseWrap, local, remote, authenticated),
    createSecretStream: (initiator, rawStream, opts) => new Noise(initiator, rawStream, opts),
  };

  if (mode === 'host') await hostRoom(+port, streamOptions);
  else joinRoom(+port, key, streamOptions);
}

main(process.argv.slice(2)).catch(() => fail('START'));
