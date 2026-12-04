'use strict';

const crypto = require('node:crypto');
const net = require('node:net');
const tls = require('node:tls');
const EventEmitter = require('node:events');
const { Duplex } = require('node:stream');
const {
  normalizeEndpoint,
  normalizeHexKey,
  findTrustedLocalTcpEntry,
  resolveBoundTcpToken,
} = require('./allowlist.cjs');

const ALPN_PROTOCOL = 'nocensorspeak-relay/1';
const PROTOCOL_VERSION = 1;
const MAX_DATAGRAM_BYTES = 1500;
const MAX_TUNNEL_PAYLOAD_BYTES = 1536; // Atomic SSR2 DATA frame (3B header + 1500B QUIC = 1503B <= 1536B)
const MAX_FRAME_BODY_BYTES = 2048;
const MAX_GUEST_TICKET_BYTES = 96;
const DEFAULT_MAX_QUEUE_BYTES = 64 * 1024;
const DEFAULT_SOCKET_BACKPRESSURE_BYTES = 16 * 1024;
const DEFAULT_MAX_CONTROL_QUEUE_BYTES = 16 * 1024;
const DEFAULT_CONTROL_BACKPRESSURE_TIMEOUT_MS = 10000;

const TCP_FRAME = Object.freeze({
  HOST_HELLO: 0x01,
  HOST_CHALLENGE: 0x02,
  HOST_PROVE: 0x03,
  HOST_OK: 0x04,
  GUEST_HELLO: 0x05,
  PAIRED: 0x06,
  ERROR: 0x07,
  PING: 0x08,
  PONG: 0x09,
  CLOSE: 0x0a,
  DATA: 0x10,
  CONTROL: 0x11,
});

const CRED_KIND = Object.freeze({
  NONE: 0,
  LOCAL_TOKEN: 1,
  GUEST_TICKET: 2,
});

const TCP_ERROR_CODE = Object.freeze({
  ERR_RELAY_AUTH: 1,
  ERR_RELAY_LIMIT: 2,
  ERR_NO_ROUTE: 3,
  ERR_PROTOCOL: 4,
  ERR_HOST_CONFLICT: 5,
});

const TCP_ERROR_NAME = Object.freeze({
  1: 'ERR_RELAY_AUTH',
  2: 'ERR_RELAY_LIMIT',
  3: 'ERR_NO_ROUTE',
  4: 'ERR_PROTOCOL',
  5: 'ERR_HOST_CONFLICT',
});

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/**
 * Deterministic HKDF-SHA256 rendezvousId from PUBLIC room parameters only.
 * joinSecret is NEVER included and NEVER sent to the relay.
 */
function computeRendezvousId({ roomId, certFingerprint, hostDhtPubKey }) {
  const r = Buffer.from(roomId);
  const c = Buffer.from(certFingerprint);
  const k = Buffer.from(hostDhtPubKey);
  if (r.length !== 16) throw new Error('roomId must be 16 bytes');
  if (c.length !== 32) throw new Error('certFingerprint must be 32 bytes');
  if (k.length !== 32) throw new Error('hostDhtPubKey must be 32 bytes');
  const ikm = Buffer.concat([r, c, k]);
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      ikm,
      Buffer.from('nocensorspeak-tcp-relay-salt-v1', 'utf8'),
      Buffer.from('nocensorspeak-tcp-relay-rendezvous-v1', 'utf8'),
      32
    )
  );
}

function buildHostProveMessage({ rendezvousId, nonce, endpointAscii }) {
  const ep = normalizeEndpoint(endpointAscii);
  if (!ep) throw new Error('Invalid endpointAscii');
  return Buffer.concat([
    Buffer.from('nocensorspeak-tcp-host-v1', 'utf8'),
    Buffer.from(rendezvousId),
    Buffer.from(nonce),
    Buffer.from(ep, 'utf8'),
  ]);
}

function signHostProve({ hostDhtSecretKey, rendezvousId, nonce, endpointAscii }) {
  const sec = Buffer.from(hostDhtSecretKey);
  if (sec.length !== 32 && sec.length !== 64) {
    throw new Error('hostDhtSecretKey must be 32-byte seed or 64-byte sodium Ed25519 key');
  }
  const seed = sec.subarray(0, 32);
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const msg = buildHostProveMessage({ rendezvousId, nonce, endpointAscii });
  return crypto.sign(null, msg, privKey);
}

function verifyHostProve({ hostDhtPubKey, rendezvousId, nonce, endpointAscii, signature }) {
  const pub = Buffer.from(hostDhtPubKey);
  const sig = Buffer.from(signature);
  if (pub.length !== 32 || sig.length !== 64) return false;
  try {
    const pubKey = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, pub]),
      format: 'der',
      type: 'spki',
    });
    const msg = buildHostProveMessage({ rendezvousId, nonce, endpointAscii });
    return crypto.verify(null, msg, pubKey, sig);
  } catch {
    return false;
  }
}

function encodeTcpFrame(type, body = Buffer.alloc(0)) {
  const frameLen = 1 + body.length;
  if (frameLen > MAX_FRAME_BODY_BYTES + 1) {
    throw new Error('TCP relay frame exceeds max length');
  }
  const out = Buffer.allocUnsafe(2 + frameLen);
  out.writeUInt16BE(frameLen, 0);
  out[2] = type;
  if (body.length > 0) body.copy(out, 3);
  return out;
}

class TcpFrameDecoder {
  constructor(onFrame, onError) {
    this._buf = Buffer.alloc(0);
    this._onFrame = onFrame;
    this._onError = onError;
  }

  push(chunk) {
    this._buf = this._buf.length === 0 ? chunk : Buffer.concat([this._buf, chunk]);
    while (this._buf.length >= 2) {
      const frameLen = this._buf.readUInt16BE(0);
      if (frameLen < 1 || frameLen > MAX_FRAME_BODY_BYTES + 1) {
        this._onError(new Error(`Invalid TCP frame length ${frameLen}`));
        return;
      }
      if (this._buf.length < 2 + frameLen) return;
      const type = this._buf[2];
      const body = this._buf.subarray(3, 2 + frameLen);
      this._buf = this._buf.subarray(2 + frameLen);
      this._onFrame(type, body);
    }
  }
}

// --- Frame codecs (§6.2) ---

function encodeHostHello({ roomId, certFingerprint, hostDhtPubKey, authToken = '' }) {
  const tokBuf = Buffer.from(authToken || '', 'utf8');
  if (tokBuf.length > 512) throw new Error('authToken too long');
  const head = Buffer.alloc(1 + 16 + 32 + 32 + 2);
  let off = 0;
  head[off++] = PROTOCOL_VERSION;
  Buffer.from(roomId).copy(head, off); off += 16;
  Buffer.from(certFingerprint).copy(head, off); off += 32;
  Buffer.from(hostDhtPubKey).copy(head, off); off += 32;
  head.writeUInt16BE(tokBuf.length, off);
  return encodeTcpFrame(TCP_FRAME.HOST_HELLO, Buffer.concat([head, tokBuf]));
}

function decodeHostHello(body) {
  if (body.length < 1 + 16 + 32 + 32 + 2) throw new Error('Truncated HOST_HELLO');
  let off = 0;
  const version = body[off++];
  if (version !== PROTOCOL_VERSION) throw new Error('Unsupported HOST_HELLO version');
  const roomId = Buffer.from(body.subarray(off, off + 16)); off += 16;
  const certFingerprint = Buffer.from(body.subarray(off, off + 32)); off += 32;
  const hostDhtPubKey = Buffer.from(body.subarray(off, off + 32)); off += 32;
  const tokLen = body.readUInt16BE(off); off += 2;
  if (tokLen > 512 || off + tokLen !== body.length) throw new Error('Invalid HOST_HELLO token len');
  const authToken = body.subarray(off, off + tokLen).toString('utf8');
  return { version, roomId, certFingerprint, hostDhtPubKey, authToken };
}

function encodeHostChallenge({ nonce }) {
  const n = Buffer.from(nonce);
  if (n.length !== 32) throw new Error('nonce must be 32 bytes');
  return encodeTcpFrame(TCP_FRAME.HOST_CHALLENGE, n);
}

function decodeHostChallenge(body) {
  if (body.length !== 32) throw new Error('Invalid HOST_CHALLENGE');
  return { nonce: Buffer.from(body) };
}

function encodeHostProve({ signature, wantGuestTicket = false }) {
  const sig = Buffer.from(signature);
  if (sig.length !== 64) throw new Error('signature must be 64 bytes');
  return encodeTcpFrame(
    TCP_FRAME.HOST_PROVE,
    Buffer.concat([sig, Buffer.from([wantGuestTicket ? 1 : 0])])
  );
}

function decodeHostProve(body) {
  if (body.length !== 65) throw new Error('Invalid HOST_PROVE');
  return {
    signature: Buffer.from(body.subarray(0, 64)),
    wantGuestTicket: body[64] !== 0,
  };
}

function encodeHostOk({ maxDatagramBytes = MAX_DATAGRAM_BYTES, keepaliveMs = 15000, guestTicket = null }) {
  const tkt = guestTicket ? Buffer.from(guestTicket) : Buffer.alloc(0);
  if (tkt.length > MAX_GUEST_TICKET_BYTES) {
    throw new Error(`guestTicket exceeds ${MAX_GUEST_TICKET_BYTES} bytes`);
  }
  const head = Buffer.alloc(6);
  head.writeUInt16BE(maxDatagramBytes, 0);
  head.writeUInt16BE(keepaliveMs, 2);
  head.writeUInt16BE(tkt.length, 4);
  return encodeTcpFrame(TCP_FRAME.HOST_OK, Buffer.concat([head, tkt]));
}

function decodeHostOk(body) {
  if (body.length < 6) throw new Error('Truncated HOST_OK');
  const maxDatagramBytes = body.readUInt16BE(0);
  const keepaliveMs = body.readUInt16BE(2);
  const tktLen = body.readUInt16BE(4);
  if (tktLen > MAX_GUEST_TICKET_BYTES || 6 + tktLen !== body.length) {
    throw new Error('Invalid HOST_OK guestTicket length');
  }
  const guestTicket = tktLen > 0 ? Buffer.from(body.subarray(6, 6 + tktLen)) : null;
  return { maxDatagramBytes, keepaliveMs, guestTicket };
}

function encodeGuestHello({ rendezvousId, sessionId, credKind = CRED_KIND.NONE, cred = null }) {
  const rv = Buffer.from(rendezvousId);
  const sid = Buffer.from(sessionId);
  if (rv.length !== 32 || sid.length !== 16) throw new Error('Invalid GUEST_HELLO ids');
  const credBuf = cred ? Buffer.from(cred) : Buffer.alloc(0);
  if (credKind === CRED_KIND.GUEST_TICKET && credBuf.length > MAX_GUEST_TICKET_BYTES) {
    throw new Error(`guestTicket exceeds ${MAX_GUEST_TICKET_BYTES} bytes`);
  }
  if (credBuf.length > 512) throw new Error('cred too long');
  const head = Buffer.alloc(1 + 32 + 16 + 1 + 2);
  let off = 0;
  head[off++] = PROTOCOL_VERSION;
  rv.copy(head, off); off += 32;
  sid.copy(head, off); off += 16;
  head[off++] = credKind;
  head.writeUInt16BE(credBuf.length, off);
  return encodeTcpFrame(TCP_FRAME.GUEST_HELLO, Buffer.concat([head, credBuf]));
}

function decodeGuestHello(body) {
  if (body.length < 1 + 32 + 16 + 1 + 2) throw new Error('Truncated GUEST_HELLO');
  let off = 0;
  const version = body[off++];
  if (version !== PROTOCOL_VERSION) throw new Error('Unsupported GUEST_HELLO version');
  const rendezvousId = Buffer.from(body.subarray(off, off + 32)); off += 32;
  const sessionId = Buffer.from(body.subarray(off, off + 16)); off += 16;
  const credKind = body[off++];
  const credLen = body.readUInt16BE(off); off += 2;
  if (credLen > 512 || off + credLen !== body.length) throw new Error('Invalid GUEST_HELLO credLen');
  const cred = credLen > 0 ? Buffer.from(body.subarray(off, off + credLen)) : Buffer.alloc(0);
  return { version, rendezvousId, sessionId, credKind, cred };
}

function encodePaired({ sessionId }) {
  const sid = Buffer.from(sessionId);
  if (sid.length !== 16) throw new Error('sessionId must be 16 bytes');
  return encodeTcpFrame(TCP_FRAME.PAIRED, sid);
}

function decodePaired(body) {
  if (body.length !== 16) throw new Error('Invalid PAIRED frame');
  return { sessionId: Buffer.from(body) };
}

function encodeErrorFrame({ code, retryAfterMs = 0 }) {
  const body = Buffer.alloc(5);
  body[0] = code;
  body.writeUInt32BE(retryAfterMs >>> 0, 1);
  return encodeTcpFrame(TCP_FRAME.ERROR, body);
}

function decodeErrorFrame(body) {
  if (body.length !== 5) throw new Error('Invalid ERROR frame');
  const code = body[0];
  return {
    code,
    codeName: TCP_ERROR_NAME[code] || 'ERR_PROTOCOL',
    retryAfterMs: body.readUInt32BE(1),
  };
}

function encodePingPong(type, timestampMs = Date.now()) {
  const body = Buffer.alloc(8);
  body.writeBigUInt64BE(BigInt(timestampMs), 0);
  return encodeTcpFrame(type, body);
}

function decodePingPong(body) {
  if (body.length !== 8) throw new Error('Invalid PING/PONG frame');
  return { timestampMs: Number(body.readBigUInt64BE(0)) };
}

/**
 * Parses "host:port" or "[ipv6]:port" into { host, port, normalized }.
 */
function parseTcpEndpoint(endpoint) {
  const normalized = normalizeEndpoint(endpoint);
  if (!normalized) throw new Error('Invalid tcpEndpoint');
  let host;
  let portStr;
  if (normalized.startsWith('[')) {
    const close = normalized.indexOf(']');
    if (close === -1 || normalized[close + 1] !== ':') throw new Error('Invalid IPv6 tcpEndpoint');
    host = normalized.slice(1, close);
    portStr = normalized.slice(close + 2);
  } else {
    const idx = normalized.lastIndexOf(':');
    if (idx <= 0) throw new Error('tcpEndpoint must include :port');
    host = normalized.slice(0, idx);
    portStr = normalized.slice(idx + 1);
  }
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Invalid tcpEndpoint port');
  }
  return { host, port, normalized };
}

/**
 * Verifies peer TLS certificate strictly BEFORE any credentials are written on the wire:
 * - If expectedPinSha256 is set: compares SHA-256 of DER peer cert using timingSafeEqual.
 * - Otherwise: requires CA + hostname verification (`socket.authorized === true`).
 */
function verifyTlsPeerBeforeAuth(tlsSocket, expectedPinSha256) {
  const pin = normalizeHexKey(expectedPinSha256);
  const cert = tlsSocket.getPeerCertificate(true);
  if (!cert || !cert.raw) {
    return { ok: false, reason: 'missing_peer_certificate' };
  }
  const actualPin = crypto.createHash('sha256').update(cert.raw).digest('hex');
  if (pin) {
    const a = Buffer.from(actualPin, 'hex');
    const b = Buffer.from(pin, 'hex');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return { ok: true, method: 'pin', actualPin };
    }
    return { ok: false, reason: 'tls_pin_mismatch', actualPin };
  }
  if (tlsSocket.authorized) {
    return { ok: true, method: 'ca', actualPin };
  }
  return { ok: false, reason: tlsSocket.authorizationError || 'tls_ca_untrusted', actualPin };
}

/**
 * Application-layer TTL outbound queue for DATA frames.
 * Guarantees no packet older than `voiceMaxLatencyMs` is pushed into the TLS socket
 * and prevents bufferbloat (<= maxQueueBytes, drop-oldest).
 */
class TtlDatagramQueue {
  constructor({
    voiceMaxLatencyMs = 150,
    maxQueueBytes = DEFAULT_MAX_QUEUE_BYTES,
    backpressureThresholdBytes = DEFAULT_SOCKET_BACKPRESSURE_BYTES,
    nowFn = () => Date.now(),
  } = {}) {
    this.voiceMaxLatencyMs = voiceMaxLatencyMs;
    this.maxQueueBytes = maxQueueBytes;
    this.backpressureThresholdBytes = backpressureThresholdBytes;
    this._now = nowFn;
    this._queue = [];
    this._queueBytes = 0;
    this._ageSamples = [];
    this.stats = {
      enqueued: 0,
      flushed: 0,
      droppedStale: 0,
      droppedOverflow: 0,
      maxQueueAgeMs: 0,
    };
  }

  enqueue(frameBuf, isVoiceDatagram = true) {
    const now = this._now();
    this._pruneExpired(now);

    if (isVoiceDatagram) {
      while (this._queueBytes + frameBuf.length > this.maxQueueBytes && this._queue.length > 0) {
        const dropped = this._queue.shift();
        this._queueBytes -= dropped.buf.length;
        this.stats.droppedOverflow++;
      }
    }

    this._queue.push({ buf: frameBuf, enqueuedAt: now, isVoiceDatagram });
    this._queueBytes += frameBuf.length;
    this.stats.enqueued++;
  }

  _pruneExpired(now) {
    while (this._queue.length > 0) {
      const head = this._queue[0];
      const age = now - head.enqueuedAt;
      if (head.isVoiceDatagram && age > this.voiceMaxLatencyMs) {
        this._queue.shift();
        this._queueBytes -= head.buf.length;
        this.stats.droppedStale++;
      } else {
        break;
      }
    }
  }

  flushToSocket(socket) {
    this.backpressured = false;
    if (!socket || socket.destroyed) return 0;
    const now = this._now();
    this._pruneExpired(now);
    let sent = 0;

    while (this._queue.length > 0) {
      if (socket.writableLength >= this.backpressureThresholdBytes) {
        this.backpressured = true;
        break;
      }
      const item = this._queue.shift();
      this._queueBytes -= item.buf.length;
      const age = Math.max(0, now - item.enqueuedAt);
      if (item.isVoiceDatagram && age > this.voiceMaxLatencyMs) {
        this.stats.droppedStale++;
        continue;
      }
      if (age > this.stats.maxQueueAgeMs) this.stats.maxQueueAgeMs = age;
      this._ageSamples.push(age);
      if (this._ageSamples.length > 256) this._ageSamples.shift();

      const ok = socket.write(item.buf);
      this.stats.flushed++;
      sent++;
      if (!ok) {
        this.backpressured = true;
        break;
      }
    }
    return sent;
  }

  getMetrics() {
    const sorted = [...this._ageSamples].sort((a, b) => a - b);
    const p95 =
      sorted.length > 0 ? sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))] : 0;
    return {
      ...this.stats,
      queuedPackets: this._queue.length,
      queuedBytes: this._queueBytes,
      p95QueueAgeMs: p95,
    };
  }
}

/**
 * Wraps a paired TLS relay socket as a Node Duplex carrying atomic SSR2 frames:
 * - Control frames (`writeControl`) travel over dedicated reliable `TCP_FRAME.CONTROL` (0x11),
 *   queued FIFO and flushed strictly BEFORE data frames (NEVER TTL-dropped or drop-oldest evicted!).
 * - QUIC datagrams (`writeDatagram` / `_write`) travel as ONE atomic `TCP_FRAME.DATA` (0x10)
 *   up to `MAX_TUNNEL_PAYLOAD_BYTES` (1536B — accommodates 3B SSR2 header + 1500B QUIC without
 *   EVER splitting across frames!), protected by TTL + bounded drop-oldest queue.
 */
class TcpRelayDuplexStream extends Duplex {
  constructor(
    tlsSocket,
    {
      voiceMaxLatencyMs = 150,
      keepaliveMs = 15000,
      maxControlQueueBytes = DEFAULT_MAX_CONTROL_QUEUE_BYTES,
      controlBackpressureTimeoutMs = DEFAULT_CONTROL_BACKPRESSURE_TIMEOUT_MS,
    } = {}
  ) {
    super();
    this.tlsSocket = tlsSocket;
    this.queue = new TtlDatagramQueue({ voiceMaxLatencyMs });
    this.maxControlQueueBytes = maxControlQueueBytes;
    this.controlBackpressureTimeoutMs = controlBackpressureTimeoutMs;
    this._controlQueue = [];
    this._controlQueueBytes = 0;
    this._backpressured = false;
    this._controlBackpressureTimer = null;
    this.backpressureEvents = 0;
    this.rttMs = 0;
    this.droppedOversize = 0;
    this.controlFramesSent = 0;
    this._closed = false;

    tlsSocket.on('drain', () => {
      this._backpressured = false;
      this._flushAll();
    });
    tlsSocket.on('close', () => {
      if (!this._closed) {
        this._closed = true;
        this._clearControlBackpressureTimer();
        this.push(null);
        this.destroy();
      }
    });
    tlsSocket.on('error', (err) => {
      if (!this._closed) {
        this._closed = true;
        this._clearControlBackpressureTimer();
        this.destroy(err);
      }
    });

    this._pingTimer = setInterval(() => {
      if (this._closed || this.tlsSocket.destroyed || this._backpressured) return;
      try {
        const ok = this.tlsSocket.write(encodePingPong(TCP_FRAME.PING, Date.now()));
        if (!ok) {
          this._backpressured = true;
          this.backpressureEvents++;
        }
      } catch {
        // ignore
      }
    }, keepaliveMs);
    this._pingTimer.unref();
  }

  _armControlBackpressureTimer() {
    if (this._controlBackpressureTimer || this._closed) return;
    this._controlBackpressureTimer = setTimeout(() => {
      this._controlBackpressureTimer = null;
      if (!this._closed && this._controlQueue.length > 0) {
        this._failControlOverload('control_backpressure_timeout');
      }
    }, this.controlBackpressureTimeoutMs);
    this._controlBackpressureTimer.unref();
  }

  _clearControlBackpressureTimer() {
    if (this._controlBackpressureTimer) {
      clearTimeout(this._controlBackpressureTimer);
      this._controlBackpressureTimer = null;
    }
  }

  _failControlOverload(reason) {
    if (this._closed) return;
    const err = new Error(`ERR_CONTROL_OVERLOAD:${reason}`);
    err.code = 'ERR_CONTROL_OVERLOAD';
    this.destroy(err);
  }

  _flushAll() {
    if (this._closed || !this.tlsSocket || this.tlsSocket.destroyed || this._backpressured) return;
    // Always flush reliable CONTROL frames strictly BEFORE DATA frames, obeying drain strictly!
    while (this._controlQueue.length > 0) {
      const ctrlFrame = this._controlQueue.shift();
      this._controlQueueBytes = Math.max(0, this._controlQueueBytes - ctrlFrame.length);
      const ok = this.tlsSocket.write(ctrlFrame);
      this.controlFramesSent++;
      if (!ok) {
        this._backpressured = true;
        this.backpressureEvents++;
        if (this._controlQueue.length > 0) {
          this._armControlBackpressureTimer();
        }
        return; // Strictly wait for 'drain' before writing another byte!
      }
    }
    this._clearControlBackpressureTimer();
    this.queue.flushToSocket(this.tlsSocket);
    if (this.queue.backpressured) {
      this._backpressured = true;
      this.backpressureEvents++;
    }
  }

  writeControl(frameBuf) {
    if (this._closed || this.tlsSocket.destroyed) return false;
    const buf = Buffer.isBuffer(frameBuf) ? frameBuf : Buffer.from(frameBuf);
    if (buf.length < 1 || buf.length > MAX_TUNNEL_PAYLOAD_BYTES) {
      this.droppedOversize++;
      return false;
    }
    const encoded = encodeTcpFrame(TCP_FRAME.CONTROL, buf);
    if (this._controlQueueBytes + encoded.length > this.maxControlQueueBytes) {
      this._failControlOverload('control_queue_limit_exceeded');
      return false;
    }
    this._controlQueue.push(encoded);
    this._controlQueueBytes += encoded.length;
    if (this._backpressured) {
      this._armControlBackpressureTimer();
      return true;
    }
    this._flushAll();
    return true;
  }

  writeDatagram(frameBuf) {
    if (this._closed || this.tlsSocket.destroyed) return false;
    const buf = Buffer.isBuffer(frameBuf) ? frameBuf : Buffer.from(frameBuf);
    if (buf.length < 1 || buf.length > MAX_TUNNEL_PAYLOAD_BYTES) {
      this.droppedOversize++;
      return false;
    }
    this.queue.enqueue(encodeTcpFrame(TCP_FRAME.DATA, buf), true);
    if (!this._backpressured) {
      this._flushAll();
    }
    return true;
  }

  getMetrics() {
    return {
      ...this.queue.getMetrics(),
      rttMs: this.rttMs,
      controlQueued: this._controlQueue.length,
      controlQueuedBytes: this._controlQueueBytes,
      backpressured: this._backpressured,
      backpressureEvents: this.backpressureEvents,
      controlFramesSent: this.controlFramesSent,
      droppedOversize: this.droppedOversize,
    };
  }

  handleIncomingFrame(type, body) {
    if (this._closed) return;
    if (type === TCP_FRAME.DATA || type === TCP_FRAME.CONTROL) {
      this.push(Buffer.from(body));
    } else if (type === TCP_FRAME.PING) {
      if (!this._backpressured) {
        try {
          const { timestampMs } = decodePingPong(body);
          const ok = this.tlsSocket.write(encodePingPong(TCP_FRAME.PONG, timestampMs));
          if (!ok) {
            this._backpressured = true;
            this.backpressureEvents++;
          }
        } catch {
          // ignore
        }
      }
    } else if (type === TCP_FRAME.PONG) {
      try {
        const { timestampMs } = decodePingPong(body);
        this.rttMs = Math.max(0, Date.now() - timestampMs);
      } catch {
        // ignore
      }
    } else if (type === TCP_FRAME.CLOSE) {
      this._closed = true;
      this._clearControlBackpressureTimer();
      this.push(null);
      this.end();
    }
  }

  _read() {}

  _write(chunk, _enc, cb) {
    if (this._closed || this.tlsSocket.destroyed) {
      return cb(new Error('TCP relay stream closed'));
    }
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    // NEVER split a datagram across multiple DATA frames (preserves atomic SSR2 frame boundaries!)
    if (buf.length < 1 || buf.length > MAX_TUNNEL_PAYLOAD_BYTES) {
      this.droppedOversize++;
      return cb(null);
    }
    this.queue.enqueue(encodeTcpFrame(TCP_FRAME.DATA, buf), true);
    if (!this._backpressured) {
      this._flushAll();
    }
    cb(null);
  }

  _destroy(err, cb) {
    this._closed = true;
    clearInterval(this._pingTimer);
    this._clearControlBackpressureTimer();
    this._controlQueue.length = 0;
    this._controlQueueBytes = 0;
    if (this.tlsSocket && !this.tlsSocket.destroyed) {
      try {
        this.tlsSocket.write(encodeTcpFrame(TCP_FRAME.CLOSE, Buffer.from([0])));
      } catch {
        // ignore
      }
      this.tlsSocket.destroy();
    }
    cb(err);
  }
}

function connectVerifiedTls({ endpoint, tlsPinSha256 = null, ca = undefined, timeoutMs = 8000, signal = null }) {
  const { host, port, normalized } = parseTcpEndpoint(endpoint);
  const pin = normalizeHexKey(tlsPinSha256);

  return new Promise((resolve, reject) => {
    if (signal && signal.aborted) {
      return reject(new Error('ABORTED'));
    }
    let settled = false;
    const finishErr = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (sock && !sock.destroyed) sock.destroy();
      reject(err);
    };

    const sock = tls.connect({
      host,
      port,
      ...(net.isIP(host) ? {} : { servername: host }),
      ALPNProtocols: [ALPN_PROTOCOL],
      minVersion: 'TLSv1.3',
      rejectUnauthorized: !pin, // When pin is set, verify strictly via SHA-256 pin before sending ANY bytes!
      ca,
    });

    const onAbort = () => finishErr(new Error('ABORTED'));
    if (signal) signal.addEventListener('abort', onAbort, { once: true });

    const timer = setTimeout(() => {
      finishErr(new Error('TLS_CONNECT_TIMEOUT'));
    }, timeoutMs);

    const TLS_AUTH_ERR_CODES = new Set([
      'DEPTH_ZERO_SELF_SIGNED_CERT',
      'SELF_SIGNED_CERT_IN_CHAIN',
      'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
      'UNABLE_TO_GET_ISSUER_CERT',
      'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
      'ERR_TLS_CERT_ALTNAME_INVALID',
      'CERT_HAS_EXPIRED',
      'CERT_NOT_YET_VALID',
      'CERT_UNTRUSTED',
      'CERT_REJECTED',
    ]);

    sock.once('error', (err) => {
      if (err && TLS_AUTH_ERR_CODES.has(err.code)) {
        const authErr = new Error(`TLS_VERIFY_FAILED:${err.code}`);
        authErr.code = 'ERR_RELAY_AUTH';
        authErr.tlsCode = err.code;
        return finishErr(authErr);
      }
      finishErr(err);
    });
    sock.once('secureConnect', () => {
      sock.setNoDelay(true);
      sock.setKeepAlive(true, 15000);

      // CRITICAL SECURITY GATE: verify certificate pin OR CA+SNI BEFORE sending ANY credentials!
      const check = verifyTlsPeerBeforeAuth(sock, pin);
      if (!check.ok) {
        const err = new Error(`TLS_VERIFY_FAILED:${check.reason}`);
        err.code = 'ERR_RELAY_AUTH';
        return finishErr(err);
      }

      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve({ socket: sock, normalizedEndpoint: normalized, tlsCheck: check });
    });
  });
}

/**
 * Host-side TCP/TLS 443 relay client.
 * Registers room WITHOUT requiring UDP/HyperDHT, authenticates with Ed25519 signature over
 * server challenge nonce, retrieves optional guestTicket (<= 96B), and maintains standby TLS
 * connections so multiple simultaneous guests are isolated.
 */
class TcpRelayHostClient extends EventEmitter {
  constructor({
    endpoint,
    tlsPinSha256 = null,
    ca = undefined,
    authToken = '',
    roomId,
    certFingerprint,
    hostKeyPair,
    wantGuestTicket = true,
    voiceMaxLatencyMs = 150,
    standbyPoolSize = 2,
    reconnectBaseMs = 200,
    reconnectMaxMs = 5000,
    onPairedStream,
  }) {
    super();
    this.endpoint = endpoint;
    this.tlsPinSha256 = tlsPinSha256;
    this.ca = ca;
    this.authToken = authToken;
    this.roomId = Buffer.from(roomId);
    this.certFingerprint = Buffer.from(certFingerprint);
    this.hostKeyPair = hostKeyPair;
    this.wantGuestTicket = wantGuestTicket;
    this.voiceMaxLatencyMs = voiceMaxLatencyMs;
    this.standbyPoolSize = Math.max(1, standbyPoolSize);
    this.reconnectBaseMs = reconnectBaseMs;
    this.reconnectMaxMs = reconnectMaxMs;
    this.onPairedStream = onPairedStream;
    this.rendezvousId = computeRendezvousId({
      roomId: this.roomId,
      certFingerprint: this.certFingerprint,
      hostDhtPubKey: this.hostKeyPair.publicKey,
    });
    this.guestTicket = null;
    this.started = false;
    this.closed = false;
    this._standbySockets = new Set();
    this._pairedStreams = new Set();
    this._pendingStandbyOpens = 0;
    this._reconnectAttempts = 0;
    this._reconnectTimer = null;
  }

  async start(timeoutMs = 10000) {
    const first = await this._openStandbyConnection(timeoutMs, this.wantGuestTicket);
    this.guestTicket = first.guestTicket;
    this.started = true;
    this._reconnectAttempts = 0;
    // Pre-warm remaining standby slots so simultaneous guests pair without racing!
    this._ensureStandbyPool();
    return {
      rendezvousId: this.rendezvousId,
      guestTicket: this.guestTicket,
      normalizedEndpoint: first.normalizedEndpoint,
    };
  }

  _ensureStandbyPool() {
    if (this.closed || !this.started) return;
    while (this._standbySockets.size + this._pendingStandbyOpens < this.standbyPoolSize) {
      this._pendingStandbyOpens++;
      this._openStandbyConnection(10000, false)
        .then(() => {
          this._pendingStandbyOpens = Math.max(0, this._pendingStandbyOpens - 1);
          const wasOutage = this._reconnectAttempts > 0;
          this._reconnectAttempts = 0;
          if (wasOutage) {
            this.emit('standby-restored', { standbyCount: this._standbySockets.size });
          }
          if (!this.closed) this._ensureStandbyPool();
        })
        .catch(() => {
          this._pendingStandbyOpens = Math.max(0, this._pendingStandbyOpens - 1);
          if (!this.closed) this._scheduleStandbyReconnect();
        });
    }
  }

  _scheduleStandbyReconnect() {
    if (this.closed || !this.started || this._reconnectTimer) return;
    const delay = Math.min(
      this.reconnectMaxMs,
      this.reconnectBaseMs * Math.pow(2, Math.min(this._reconnectAttempts, 6))
    );
    this._reconnectAttempts++;
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      this._ensureStandbyPool();
    }, delay);
    this._reconnectTimer.unref();
  }

  async _openStandbyConnection(timeoutMs = 10000, requestTicket = false) {
    if (this.closed) throw new Error('TcpRelayHostClient closed');
    const deadlineAt = Date.now() + timeoutMs;
    const { socket, normalizedEndpoint } = await connectVerifiedTls({
      endpoint: this.endpoint,
      tlsPinSha256: this.tlsPinSha256,
      ca: this.ca,
      timeoutMs,
    });
    this._standbySockets.add(socket);

    const remainingMs = Math.max(200, deadlineAt - Date.now());
    return new Promise((resolve, reject) => {
      let registered = false;
      let pairedDuplex = null;

      const timer = setTimeout(() => {
        if (!registered) {
          this._standbySockets.delete(socket);
          socket.destroy();
          reject(new Error('HOST_REGISTER_TIMEOUT'));
        }
      }, remainingMs);

      const handleStandbyDrop = () => {
        const wasStandby = this._standbySockets.delete(socket);
        if (wasStandby && registered && !pairedDuplex && !this.closed && this.started) {
          this._scheduleStandbyReconnect();
        }
      };

      const decoder = new TcpFrameDecoder(
        (type, body) => {
          if (pairedDuplex) {
            pairedDuplex.handleIncomingFrame(type, body);
            return;
          }

          if (type === TCP_FRAME.HOST_CHALLENGE) {
            try {
              const { nonce } = decodeHostChallenge(body);
              const signature = signHostProve({
                hostDhtSecretKey: this.hostKeyPair.secretKey,
                rendezvousId: this.rendezvousId,
                nonce,
                endpointAscii: normalizedEndpoint,
              });
              socket.write(encodeHostProve({ signature, wantGuestTicket: requestTicket }));
            } catch (err) {
              clearTimeout(timer);
              this._standbySockets.delete(socket);
              socket.destroy();
              reject(err);
            }
            return;
          }

          if (type === TCP_FRAME.HOST_OK) {
            try {
              const ok = decodeHostOk(body);
              registered = true;
              clearTimeout(timer);
              resolve({ ...ok, normalizedEndpoint });
            } catch (err) {
              clearTimeout(timer);
              this._standbySockets.delete(socket);
              socket.destroy();
              reject(err);
            }
            return;
          }

          if (type === TCP_FRAME.PAIRED) {
            let paired;
            try {
              paired = decodePaired(body);
            } catch {
              socket.destroy();
              return;
            }
            this._standbySockets.delete(socket);
            pairedDuplex = new TcpRelayDuplexStream(socket, {
              voiceMaxLatencyMs: this.voiceMaxLatencyMs,
            });
            this._pairedStreams.add(pairedDuplex);
            pairedDuplex.once('close', () => this._pairedStreams.delete(pairedDuplex));

            if (typeof this.onPairedStream === 'function') {
              this.onPairedStream(pairedDuplex, paired.sessionId);
            }
            this.emit('paired', { stream: pairedDuplex, sessionId: paired.sessionId });

            // Immediately replenish standby pool for next guest!
            if (!this.closed) {
              this._ensureStandbyPool();
            }
            return;
          }

          if (type === TCP_FRAME.ERROR) {
            const errInfo = decodeErrorFrame(body);
            const err = new Error(errInfo.codeName);
            err.code = errInfo.codeName;
            err.retryAfterMs = errInfo.retryAfterMs;
            clearTimeout(timer);
            this._standbySockets.delete(socket);
            socket.destroy();
            if (!registered) reject(err);
            return;
          }

          if (type === TCP_FRAME.PING) {
            try {
              const { timestampMs } = decodePingPong(body);
              socket.write(encodePingPong(TCP_FRAME.PONG, timestampMs));
            } catch {
              // ignore
            }
          }
        },
        (err) => {
          clearTimeout(timer);
          handleStandbyDrop();
          socket.destroy();
          if (!registered) reject(err);
        }
      );

      socket.on('data', (chunk) => decoder.push(chunk));
      socket.on('error', (err) => {
        clearTimeout(timer);
        handleStandbyDrop();
        if (!registered) reject(err);
      });
      socket.on('close', () => {
        clearTimeout(timer);
        handleStandbyDrop();
        if (!registered) reject(new Error('TCP_HOST_SOCKET_CLOSED'));
      });

      // Safe to send HOST_HELLO now because TLS cert was ALREADY verified before resolving!
      socket.write(
        encodeHostHello({
          roomId: this.roomId,
          certFingerprint: this.certFingerprint,
          hostDhtPubKey: this.hostKeyPair.publicKey,
          authToken: this.authToken,
        })
      );
    });
  }

  close() {
    this.closed = true;
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    for (const sock of this._standbySockets) {
      if (!sock.destroyed) sock.destroy();
    }
    this._standbySockets.clear();
    for (const s of this._pairedStreams) {
      if (!s.destroyed) s.destroy();
    }
    this._pairedStreams.clear();
  }
}

/**
 * Connects a guest to a TCP/TLS 443 relay and returns a ready TcpRelayDuplexStream.
 * Security invariants enforced strictly:
 * 1. TLS certificate is verified via pin or CA+SNI BEFORE sending any credentials.
 * 2. Local permanent token is sent ONLY if `resolveBoundTcpToken` approves exact trusted endpoint + TLS.
 * 3. `guestTicket` is sent ONLY if bound directly to this candidate relay.
 */
async function connectTcpRelayGuest({
  candidate,
  profile,
  rendezvousId,
  sessionId,
  ca = undefined,
  timeoutMs = 10000,
  signal = null,
}) {
  if (!candidate || !candidate.tcpEndpoint) {
    throw new Error('Missing tcpEndpoint on candidate');
  }

  // CRITICAL SECURITY POLICY:
  // 1. If candidate carries a room-bound guestTicket, verify TLS via candidate's pin (or CA+SNI)
  //    and send ONLY guestTicket (NEVER a local permanent token).
  // 2. Otherwise, look up the SINGLE matching trusted local entry via findTrustedLocalTcpEntry().
  //    BOTH TLS policy (localEntry.tlsPinSha256 vs CA+SNI when null) AND permission to send the
  //    local permanent token MUST come from that exact same local entry! An invite's tlsPinSha256
  //    is NEVER allowed to override a local entry's CA+SNI policy!
  const hasGuestTicket = Boolean(candidate.guestTicket);
  const localEntry = !hasGuestTicket
    ? findTrustedLocalTcpEntry(profile, {
        tcpEndpoint: candidate.tcpEndpoint,
        publicKey: candidate.publicKey || null,
      })
    : null;

  const expectedPin = hasGuestTicket
    ? normalizeHexKey(candidate.tlsPinSha256)
    : localEntry
    ? localEntry.tlsPinSha256 // null => strictly require CA+SNI, NEVER overridden by invite pin!
    : normalizeHexKey(candidate.tlsPinSha256);

  const deadlineAt = Date.now() + timeoutMs;
  const { socket, normalizedEndpoint } = await connectVerifiedTls({
    endpoint: candidate.tcpEndpoint,
    tlsPinSha256: expectedPin,
    ca,
    timeoutMs,
    signal,
  });

  // TLS is now strictly verified under the single authoritative policy! Resolve credential:
  let credKind = CRED_KIND.NONE;
  let cred = null;

  try {
    if (hasGuestTicket) {
      credKind = CRED_KIND.GUEST_TICKET;
      cred = Buffer.isBuffer(candidate.guestTicket)
        ? candidate.guestTicket
        : candidate.guestTicket instanceof Uint8Array
        ? Buffer.from(candidate.guestTicket)
        : Buffer.from(candidate.guestTicket, 'utf8');
    } else if (localEntry) {
      const bound = resolveBoundTcpToken(profile, {
        tcpEndpoint: normalizedEndpoint,
        publicKey: candidate.publicKey || null,
        tlsVerified: true,
      });
      if (bound && bound.token) {
        credKind = CRED_KIND.LOCAL_TOKEN;
        cred = Buffer.from(bound.token, 'utf8');
      }
    }
  } catch (err) {
    socket.destroy();
    throw err;
  }

  const remainingPairMs = deadlineAt - Date.now();
  if (remainingPairMs <= 0) {
    socket.destroy();
    throw new Error('GUEST_PAIR_TIMEOUT');
  }

  return new Promise((resolve, reject) => {
    let paired = false;
    let duplex = null;

    const cleanup = (err) => {
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (!paired) {
        socket.destroy();
        reject(err);
      }
    };

    const onAbort = () => cleanup(new Error('ABORTED'));
    if (signal) signal.addEventListener('abort', onAbort, { once: true });

    const timer = setTimeout(() => {
      cleanup(new Error('GUEST_PAIR_TIMEOUT'));
    }, remainingPairMs);

    const decoder = new TcpFrameDecoder(
      (type, body) => {
        if (duplex) {
          duplex.handleIncomingFrame(type, body);
          return;
        }
        if (type === TCP_FRAME.PAIRED) {
          try {
            const p = decodePaired(body);
            if (!p.sessionId.equals(sessionId)) {
              return cleanup(new Error('PAIRED sessionId mismatch'));
            }
            paired = true;
            clearTimeout(timer);
            if (signal) signal.removeEventListener('abort', onAbort);
            duplex = new TcpRelayDuplexStream(socket, {
              voiceMaxLatencyMs: (profile && profile.voiceMaxLatencyMs) || 150,
            });
            resolve({
              stream: duplex,
              normalizedEndpoint,
              credKindUsed: credKind,
              destroy() {
                if (!duplex.destroyed) duplex.destroy();
              },
            });
          } catch (err) {
            cleanup(err);
          }
          return;
        }
        if (type === TCP_FRAME.ERROR) {
          const errInfo = decodeErrorFrame(body);
          const err = new Error(errInfo.codeName);
          err.code = errInfo.codeName;
          err.retryAfterMs = errInfo.retryAfterMs;
          cleanup(err);
        }
      },
      (err) => cleanup(err)
    );

    socket.on('data', (chunk) => decoder.push(chunk));
    socket.on('error', (err) => cleanup(err));
    socket.on('close', () => cleanup(new Error('TCP_GUEST_SOCKET_CLOSED')));

    socket.write(
      encodeGuestHello({
        rendezvousId,
        sessionId,
        credKind,
        cred,
      })
    );
  });
}

module.exports = {
  ALPN_PROTOCOL,
  PROTOCOL_VERSION,
  MAX_DATAGRAM_BYTES,
  MAX_TUNNEL_PAYLOAD_BYTES,
  MAX_GUEST_TICKET_BYTES,
  DEFAULT_MAX_CONTROL_QUEUE_BYTES,
  DEFAULT_CONTROL_BACKPRESSURE_TIMEOUT_MS,
  TCP_FRAME,
  CRED_KIND,
  TCP_ERROR_CODE,
  TCP_ERROR_NAME,
  computeRendezvousId,
  buildHostProveMessage,
  signHostProve,
  verifyHostProve,
  encodeTcpFrame,
  TcpFrameDecoder,
  encodeHostHello,
  decodeHostHello,
  encodeHostChallenge,
  decodeHostChallenge,
  encodeHostProve,
  decodeHostProve,
  encodeHostOk,
  decodeHostOk,
  encodeGuestHello,
  decodeGuestHello,
  encodePaired,
  decodePaired,
  encodeErrorFrame,
  decodeErrorFrame,
  encodePingPong,
  decodePingPong,
  parseTcpEndpoint,
  verifyTlsPeerBeforeAuth,
  TtlDatagramQueue,
  TcpRelayDuplexStream,
  connectVerifiedTls,
  TcpRelayHostClient,
  connectTcpRelayGuest,
};
