'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const EventEmitter = require('node:events');
const { normalizeEndpoint } = require('../overlay/allowlist.cjs');
const {
  ALPN_PROTOCOL,
  MAX_DATAGRAM_BYTES,
  MAX_TUNNEL_PAYLOAD_BYTES,
  MAX_GUEST_TICKET_BYTES,
  DEFAULT_MAX_CONTROL_QUEUE_BYTES,
  DEFAULT_CONTROL_BACKPRESSURE_TIMEOUT_MS,
  TCP_FRAME,
  CRED_KIND,
  TCP_ERROR_CODE,
  computeRendezvousId,
  verifyHostProve,
  encodeTcpFrame,
  TcpFrameDecoder,
  decodeHostHello,
  encodeHostChallenge,
  decodeHostProve,
  encodeHostOk,
  decodeGuestHello,
  encodePaired,
  encodeErrorFrame,
  encodePingPong,
  decodePingPong,
  TtlDatagramQueue,
} = require('../overlay/tcp-tunnel.cjs');

const TICKET_VERSION = 1;
const TICKET_BINARY_LEN = 62; // 1 + 8 + 4 + 2 + 1 + 14 + 32 = 62 bytes <= 96 bytes!

function sha256(bufOrStr) {
  return crypto.createHash('sha256').update(bufOrStr).digest();
}

function timingSafeTokenMatch(token, allowedHashes) {
  if (typeof token !== 'string' || token.length === 0) return false;
  const candidate = sha256(Buffer.from(token, 'utf8'));
  let ok = false;
  for (const expected of allowedHashes) {
    if (expected.length === candidate.length && crypto.timingSafeEqual(expected, candidate)) {
      ok = true;
    }
  }
  return ok;
}

/**
 * Issues a compact 62-byte (<= 96B) HMAC-SHA256 signed guest ticket bound strictly to:
 * - rendezvousId (single room)
 * - normalizedEndpoint (issuing relay)
 * - role = guest (2)
 * - expiresAtSec & maxUses
 */
function issueGuestTicket({
  ticketSecret,
  rendezvousId,
  normalizedEndpoint,
  ttlSec = 3600,
  maxUses = 16,
}) {
  const rv = Buffer.from(rendezvousId);
  const ep = normalizeEndpoint(normalizedEndpoint);
  if (rv.length !== 32 || !ep) throw new Error('Invalid ticket binding inputs');

  const ticketId = crypto.randomBytes(8);
  const expiresAtSec = Math.floor(Date.now() / 1000) + ttlSec;
  const issuerHintHash = sha256(Buffer.from(ep, 'utf8')).subarray(0, 14);

  const header = Buffer.alloc(30);
  let off = 0;
  header[off++] = TICKET_VERSION;
  ticketId.copy(header, off); off += 8;
  header.writeUInt32BE(expiresAtSec >>> 0, off); off += 4;
  header.writeUInt16BE(maxUses & 0xffff, off); off += 2;
  header[off++] = 2; // role = guest
  issuerHintHash.copy(header, off);

  const mac = crypto
    .createHmac('sha256', ticketSecret)
    .update(header)
    .update(rv)
    .update(Buffer.from(ep, 'utf8'))
    .digest();

  const ticket = Buffer.concat([header, mac]);
  if (ticket.length !== TICKET_BINARY_LEN || ticket.length > MAX_GUEST_TICKET_BYTES) {
    throw new Error('Unexpected guestTicket binary size');
  }
  return { ticket, ticketIdHex: ticketId.toString('hex'), expiresAtSec, maxUses };
}

function verifyGuestTicket({ ticketSecret, ticket, rendezvousId, normalizedEndpoint }) {
  const buf = Buffer.from(ticket);
  if (buf.length !== TICKET_BINARY_LEN) return { ok: false, reason: 'bad_len' };
  const ep = normalizeEndpoint(normalizedEndpoint);
  if (!ep) return { ok: false, reason: 'bad_endpoint' };

  const header = buf.subarray(0, 30);
  const mac = buf.subarray(30, 62);
  if (header[0] !== TICKET_VERSION) return { ok: false, reason: 'bad_version' };

  const ticketIdHex = header.subarray(1, 9).toString('hex');
  const expiresAtSec = header.readUInt32BE(9);
  const maxUses = header.readUInt16BE(13);
  const role = header[15];
  if (role !== 2) return { ok: false, reason: 'bad_role' };
  if (Math.floor(Date.now() / 1000) > expiresAtSec) return { ok: false, reason: 'expired' };

  const expectedHint = sha256(Buffer.from(ep, 'utf8')).subarray(0, 14);
  if (!crypto.timingSafeEqual(header.subarray(16, 30), expectedHint)) {
    return { ok: false, reason: 'wrong_issuer_relay' };
  }

  const expectedMac = crypto
    .createHmac('sha256', ticketSecret)
    .update(header)
    .update(Buffer.from(rendezvousId))
    .update(Buffer.from(ep, 'utf8'))
    .digest();

  if (!crypto.timingSafeEqual(mac, expectedMac)) {
    return { ok: false, reason: 'bad_mac' };
  }

  return { ok: true, ticketIdHex, expiresAtSec, maxUses };
}

/**
 * Production TLS 1.3 TCP Relay Server (D4):
 * - Independent HKDF-SHA256 rendezvousId verification from (roomId, certFingerprint, hostDhtPubKey)
 * - Ed25519 challenge-response ownership binding (prevents rendezvousId squatting)
 * - Compact <=96B guestTicket issuance bound to room + issuing relay endpoint
 * - Strict auth, per-IP limits, maxPairs/maxRooms limits, per-session bandwidth cap, TTL queue
 * - Zero secrets, tokens, or keys logged
 */
class TcpRelayServer extends EventEmitter {
  constructor({
    tlsKey,
    tlsCert,
    endpointAscii,
    authRequired = true,
    authTokens = [],
    ticketSecret = null,
    ticketStateFile = null,
    maxPairs = 256,
    maxRooms = 128,
    maxSessionsPerIp = 32,
    maxBpsPerSession = 2 * 1024 * 1024, // 2 MB/s default cap
    maxControlQueueBytes = DEFAULT_MAX_CONTROL_QUEUE_BYTES,
    controlBackpressureTimeoutMs = DEFAULT_CONTROL_BACKPRESSURE_TIMEOUT_MS,
    voiceMaxLatencyMs = 150,
    challengeTtlMs = 10000,
    keepaliveMs = 15000,
    idleTimeoutMs = 90000,
    ticketTtlSec = 3600,
    ticketMaxUses = 16,
    onStorageError = null,
  }) {
    super();
    this.tlsKey = tlsKey;
    this.tlsCert = tlsCert;
    this.endpointAscii = endpointAscii ? normalizeEndpoint(endpointAscii) : null;
    this.authRequired = authRequired;
    this.allowedTokenHashes = authTokens
      .filter((t) => typeof t === 'string' && t.length > 0)
      .map((t) => sha256(Buffer.from(t, 'utf8')));
    this.ticketSecret = ticketSecret
      ? Buffer.from(ticketSecret)
      : crypto.randomBytes(32);
    this.ticketStateFile = ticketStateFile || null;
    this.onStorageError = typeof onStorageError === 'function' ? onStorageError : null;

    this.maxPairs = maxPairs;
    this.maxRooms = maxRooms;
    this.maxSessionsPerIp = maxSessionsPerIp;
    this.maxBpsPerSession = maxBpsPerSession;
    this.maxControlQueueBytes = maxControlQueueBytes;
    this.controlBackpressureTimeoutMs = controlBackpressureTimeoutMs;
    this.voiceMaxLatencyMs = voiceMaxLatencyMs;
    this.challengeTtlMs = challengeTtlMs;
    this.keepaliveMs = keepaliveMs;
    this.idleTimeoutMs = idleTimeoutMs;
    this.ticketTtlSec = ticketTtlSec;
    this.ticketMaxUses = ticketMaxUses;

    this._server = null;
    this._rooms = new Map(); // rendezvousHex -> { ownerPubKeyHex, roomIdentityKey, standby: Set<conn>, lastActivityMs }
    this._roomIdentityOwners = new Map(); // `${roomIdHex}:${certFpHex}` -> ownerPubKeyHex
    this._ticketUses = new Map(); // ticketIdHex -> { uses, expiresAtSec }
    this._activePairs = new Set();
    this._sessionsByIp = new Map();
    this._sockets = new Set();

    this.stats = {
      connectionsAccepted: 0,
      roomsRegistered: 0,
      pairsActivated: 0,
      pairsActive: 0,
      bytesRelayed: 0,
      datagramsRelayed: 0,
      controlFramesRelayed: 0,
      authRejected: 0,
      limitRejected: 0,
      hostConflicts: 0,
      bandwidthDrops: 0,
      backpressureEvents: 0,
      controlOverloadCloses: 0,
      ticketStorageErrors: 0,
    };

    // Fail-closed: refuse to start with a corrupted or unreadable persisted ticket ledger.
    this._loadTicketUses();

    this._sweepTimer = setInterval(() => this._sweep(), 10000);
    this._sweepTimer.unref();
  }

  _reportStorageError(op, err) {
    this.stats.ticketStorageErrors++;
    const reason = (err && (err.code || err.message)) || 'UNKNOWN';
    console.error(`[nocensorspeak-tcp-relay] ticket state ${op} failed: ${reason}`);
    if (this.onStorageError) {
      try {
        this.onStorageError({ op, error: err });
      } catch {
        // ignore operator callback errors
      }
    }
    if (this.listenerCount('storage-error') > 0) {
      this.emit('storage-error', { op, error: err });
    }
  }

  _loadTicketUses() {
    if (!this.ticketStateFile) return;
    try {
      let content;
      try {
        content = fs.readFileSync(this.ticketStateFile, 'utf8');
      } catch (err) {
        if (err.code === 'ENOENT') return;
        throw err;
      }
      let parsed;
      try {
        parsed = JSON.parse(content);
      } catch {
        throw new Error('Invalid JSON in ticket state file');
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Ticket state file must contain a JSON object');
      }
      const nowSec = Math.floor(Date.now() / 1000);
      const seenIds = new Set();
      for (const [tid, rec] of Object.entries(parsed)) {
        const key = tid.toLowerCase();
        if (
          !/^[0-9a-f]{16}$/.test(key) || seenIds.has(key) ||
          !rec || typeof rec !== 'object' || Array.isArray(rec) ||
          !Number.isInteger(rec.uses) || rec.uses < 0 || rec.uses > 0xffff ||
          !Number.isInteger(rec.expiresAtSec) || rec.expiresAtSec < 0 ||
          rec.expiresAtSec > 0xffffffff
        ) {
          throw new Error('Invalid record in ticket state file');
        }
        seenIds.add(key);
        if (rec.expiresAtSec >= nowSec) {
          this._ticketUses.set(key, { uses: rec.uses, expiresAtSec: rec.expiresAtSec });
        }
      }
    } catch (err) {
      this._reportStorageError('load', err);
      throw err;
    }
  }

  _persistTicketUses({ throwOnError = false } = {}) {
    if (!this.ticketStateFile) return true;
    const tmpPath = `${this.ticketStateFile}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    let fd = null;
    try {
      const nowSec = Math.floor(Date.now() / 1000);
      const out = {};
      for (const [tid, rec] of this._ticketUses) {
        if (rec.expiresAtSec >= nowSec) {
          out[tid] = { uses: rec.uses, expiresAtSec: rec.expiresAtSec };
        }
      }
      fs.mkdirSync(path.dirname(this.ticketStateFile), { recursive: true });
      const payload = Buffer.from(JSON.stringify(out), 'utf8');
      fd = fs.openSync(tmpPath, 'wx', 0o600);
      fs.writeSync(fd, payload, 0, payload.length);
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fd = null;
      try {
        fs.chmodSync(tmpPath, 0o600);
      } catch {
        // ignore on non-POSIX platforms
      }
      fs.renameSync(tmpPath, this.ticketStateFile);
      return true;
    } catch (err) {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore
        }
      }
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // ignore
      }
      this._reportStorageError('persist', err);
      if (throwOnError) throw err;
      return false;
    }
  }

  _sweep() {
    const now = Date.now();
    const nowSec = Math.floor(now / 1000);
    let ticketPruned = false;
    for (const [rvHex, room] of this._rooms) {
      if (room.standby.size === 0 && now - room.lastActivityMs > this.idleTimeoutMs * 2) {
        this._rooms.delete(rvHex);
        if (room.roomIdentityKey) this._roomIdentityOwners.delete(room.roomIdentityKey);
      }
    }
    for (const [tid, rec] of this._ticketUses) {
      if (nowSec > rec.expiresAtSec) {
        this._ticketUses.delete(tid);
        ticketPruned = true;
      }
    }
    if (ticketPruned) this._persistTicketUses();
  }

  async listen(port = 443, host = '0.0.0.0') {
    this._server = tls.createServer(
      {
        key: this.tlsKey,
        cert: this.tlsCert,
        ALPNProtocols: [ALPN_PROTOCOL],
        minVersion: 'TLSv1.3',
      },
      (sock) => this._handleConnection(sock)
    );

    await new Promise((resolve, reject) => {
      this._server.once('error', reject);
      this._server.listen(port, host, () => {
        this._server.off('error', reject);
        resolve();
      });
    });

    const addr = this._server.address();
    if (!this.endpointAscii || this.endpointAscii.endsWith(':0')) {
      const bindHost = host === '0.0.0.0' ? '127.0.0.1' : host;
      this.endpointAscii = normalizeEndpoint(`${bindHost}:${addr.port}`);
    }
    return addr;
  }

  _sendErrorAndClose(sock, code, retryAfterMs = 0) {
    try {
      sock.write(encodeErrorFrame({ code, retryAfterMs }));
    } catch {
      // ignore
    }
    sock.end();
  }

  _handleConnection(sock) {
    this.stats.connectionsAccepted++;
    sock.setNoDelay(true);
    sock.setKeepAlive(true, this.keepaliveMs);

    const remoteIp = sock.remoteAddress || 'unknown';
    const ipCount = (this._sessionsByIp.get(remoteIp) || 0) + 1;
    this._sessionsByIp.set(remoteIp, ipCount);
    this._sockets.add(sock);

    const conn = {
      sock,
      remoteIp,
      state: 'init', // init | host_challenge | host_standby | paired | closed
      challenge: null,
      roomKeyHex: null,
      peerConn: null,
      controlQueue: [], // Reliable FIFO control lane (bounded by maxControlQueueBytes!)
      controlQueueBytes: 0,
      backpressured: false,
      controlBackpressureTimer: null,
      outQueue: new TtlDatagramQueue({ voiceMaxLatencyMs: this.voiceMaxLatencyMs }),
      bpsWindowStart: Date.now(),
      bpsWindowBytes: 0,
    };

    sock.on('drain', () => {
      conn.backpressured = false;
      this._flushConn(conn);
    });

    const cleanupConn = () => {
      if (conn.state === 'closed') return;
      conn.state = 'closed';
      if (conn.controlBackpressureTimer) {
        clearTimeout(conn.controlBackpressureTimer);
        conn.controlBackpressureTimer = null;
      }
      conn.controlQueue.length = 0;
      conn.controlQueueBytes = 0;
      if (conn.challenge && conn.challenge.timer) {
        clearTimeout(conn.challenge.timer);
      }
      conn.challenge = null;

      if (conn.roomKeyHex) {
        const room = this._rooms.get(conn.roomKeyHex);
        if (room) room.standby.delete(conn);
      }

      if (conn.peerConn) {
        const peer = conn.peerConn;
        conn.peerConn = null;
        peer.peerConn = null;
        if (this._activePairs.delete(conn._pairRef)) {
          this.stats.pairsActive = this._activePairs.size;
        }
        if (peer.sock && !peer.sock.destroyed) {
          try {
            peer.sock.write(encodeTcpFrame(TCP_FRAME.CLOSE, Buffer.from([0])));
          } catch {
            // ignore
          }
          peer.sock.end();
        }
      }

      this._sockets.delete(sock);
      const next = (this._sessionsByIp.get(remoteIp) || 1) - 1;
      if (next <= 0) this._sessionsByIp.delete(remoteIp);
      else this._sessionsByIp.set(remoteIp, next);
    };

    sock.on('error', cleanupConn);
    sock.on('close', cleanupConn);

    if (ipCount > this.maxSessionsPerIp) {
      this.stats.limitRejected++;
      this._sendErrorAndClose(sock, TCP_ERROR_CODE.ERR_RELAY_LIMIT, 2000);
      return;
    }

    const decoder = new TcpFrameDecoder(
      (type, body) => this._onFrame(conn, type, body),
      () => {
        this._sendErrorAndClose(sock, TCP_ERROR_CODE.ERR_PROTOCOL);
      }
    );
    sock.on('data', (chunk) => decoder.push(chunk));
  }

  _armControlBackpressureTimer(conn) {
    if (!conn || conn.state === 'closed' || conn.controlBackpressureTimer) return;
    conn.controlBackpressureTimer = setTimeout(() => {
      conn.controlBackpressureTimer = null;
      if (conn.state !== 'closed' && conn.controlQueue.length > 0) {
        this._closeControlOverload(conn);
      }
    }, this.controlBackpressureTimeoutMs);
    conn.controlBackpressureTimer.unref();
  }

  _clearControlBackpressureTimer(conn) {
    if (conn && conn.controlBackpressureTimer) {
      clearTimeout(conn.controlBackpressureTimer);
      conn.controlBackpressureTimer = null;
    }
  }

  _closeControlOverload(conn) {
    if (!conn || conn.state === 'closed') return;
    this.stats.controlOverloadCloses++;
    this._clearControlBackpressureTimer(conn);
    conn.controlQueue.length = 0;
    conn.controlQueueBytes = 0;
    if (conn.sock && !conn.sock.destroyed) {
      conn.sock.destroy();
    }
  }

  _flushConn(conn) {
    if (!conn || conn.state === 'closed' || !conn.sock || conn.sock.destroyed || conn.backpressured) {
      return;
    }
    while (conn.controlQueue.length > 0) {
      const frame = conn.controlQueue.shift();
      conn.controlQueueBytes = Math.max(0, conn.controlQueueBytes - frame.length);
      const ok = conn.sock.write(frame);
      if (!ok) {
        conn.backpressured = true;
        this.stats.backpressureEvents++;
        if (conn.controlQueue.length > 0) {
          this._armControlBackpressureTimer(conn);
        }
        return; // Strictly wait for 'drain' before writing more frames!
      }
    }
    this._clearControlBackpressureTimer(conn);
    conn.outQueue.flushToSocket(conn.sock);
    if (conn.outQueue.backpressured) {
      conn.backpressured = true;
      this.stats.backpressureEvents++;
    }
  }

  _onFrame(conn, type, body) {
    if (conn.state === 'closed') return;

    if (type === TCP_FRAME.PING) {
      try {
        const { timestampMs } = decodePingPong(body);
        if (!conn.backpressured) {
          const ok = conn.sock.write(encodePingPong(TCP_FRAME.PONG, timestampMs));
          if (!ok) {
            conn.backpressured = true;
            this.stats.backpressureEvents++;
          }
        }
      } catch {
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_PROTOCOL);
      }
      return;
    }

    if (type === TCP_FRAME.PONG) return;

    if (type === TCP_FRAME.CLOSE) {
      conn.sock.end();
      return;
    }

    if (conn.state === 'paired') {
      const peer = conn.peerConn;
      if (!peer || peer.state !== 'paired') return;

      if (type === TCP_FRAME.CONTROL) {
        if (body.length < 1 || body.length > MAX_TUNNEL_PAYLOAD_BYTES) {
          this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_PROTOCOL);
          return;
        }
        const encoded = encodeTcpFrame(TCP_FRAME.CONTROL, body);
        if (peer.controlQueueBytes + encoded.length > this.maxControlQueueBytes) {
          this._closeControlOverload(peer);
          return;
        }
        // Dedicated reliable control lane: NEVER TTL-dropped, bounded by maxControlQueueBytes!
        this.stats.controlFramesRelayed++;
        this.stats.bytesRelayed += body.length;
        peer.controlQueue.push(encoded);
        peer.controlQueueBytes += encoded.length;
        if (peer.backpressured) {
          this._armControlBackpressureTimer(peer);
        } else {
          this._flushConn(peer);
        }
        return;
      }

      if (type !== TCP_FRAME.DATA) return;
      if (body.length < 1 || body.length > MAX_TUNNEL_PAYLOAD_BYTES) {
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_PROTOCOL);
        return;
      }

      // Per-session bandwidth accounting (DATA plane only)
      const now = Date.now();
      if (now - conn.bpsWindowStart >= 1000) {
        conn.bpsWindowStart = now;
        conn.bpsWindowBytes = 0;
      }
      conn.bpsWindowBytes += body.length;
      if (conn.bpsWindowBytes > this.maxBpsPerSession) {
        this.stats.bandwidthDrops++;
        return; // Drop excess datagram while keeping session bounded
      }

      this.stats.datagramsRelayed++;
      this.stats.bytesRelayed += body.length;
      peer.outQueue.enqueue(encodeTcpFrame(TCP_FRAME.DATA, body), true);
      if (!peer.backpressured) {
        this._flushConn(peer);
      }
      return;
    }

    if (conn.state === 'init' && type === TCP_FRAME.HOST_HELLO) {
      let hello;
      try {
        hello = decodeHostHello(body);
      } catch {
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_PROTOCOL);
        return;
      }

      if (this.authRequired && !timingSafeTokenMatch(hello.authToken, this.allowedTokenHashes)) {
        this.stats.authRejected++;
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_RELAY_AUTH);
        return;
      }

      // Independently recompute rendezvousId from public (roomId, certFingerprint, hostDhtPubKey)
      // BEFORE creating or modifying any room owner record!
      const rendezvousId = computeRendezvousId({
        roomId: hello.roomId,
        certFingerprint: hello.certFingerprint,
        hostDhtPubKey: hello.hostDhtPubKey,
      });
      const rvHex = rendezvousId.toString('hex');
      const claimedPubHex = hello.hostDhtPubKey.toString('hex');
      const roomIdentityKey = `${hello.roomId.toString('hex')}:${hello.certFingerprint.toString('hex')}`;

      const identityOwner = this._roomIdentityOwners.get(roomIdentityKey);
      if (identityOwner && identityOwner !== claimedPubHex) {
        this.stats.hostConflicts++;
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_HOST_CONFLICT);
        return;
      }

      const existingRoom = this._rooms.get(rvHex);
      if (existingRoom && existingRoom.ownerPubKeyHex !== claimedPubHex) {
        this.stats.hostConflicts++;
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_HOST_CONFLICT);
        return;
      }
      if (!existingRoom && this._rooms.size >= this.maxRooms) {
        this.stats.limitRejected++;
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_RELAY_LIMIT, 2000);
        return;
      }

      const nonce = crypto.randomBytes(32);
      const timer = setTimeout(() => {
        if (conn.state === 'host_challenge') {
          this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_RELAY_AUTH);
        }
      }, this.challengeTtlMs);
      timer.unref();

      conn.state = 'host_challenge';
      conn.challenge = {
        nonce,
        rendezvousId,
        rvHex,
        roomIdentityKey,
        hostDhtPubKey: hello.hostDhtPubKey,
        claimedPubHex,
        timer,
      };
      conn.sock.write(encodeHostChallenge({ nonce }));
      return;
    }

    if (conn.state === 'host_challenge' && type === TCP_FRAME.HOST_PROVE) {
      const ch = conn.challenge;
      if (!ch) {
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_PROTOCOL);
        return;
      }
      clearTimeout(ch.timer);
      conn.challenge = null; // One-time nonce consumed immediately!

      let prove;
      try {
        prove = decodeHostProve(body);
      } catch {
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_PROTOCOL);
        return;
      }

      const sigOk = verifyHostProve({
        hostDhtPubKey: ch.hostDhtPubKey,
        rendezvousId: ch.rendezvousId,
        nonce: ch.nonce,
        endpointAscii: this.endpointAscii,
        signature: prove.signature,
      });
      if (!sigOk) {
        this.stats.authRejected++;
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_RELAY_AUTH);
        return;
      }

      const identityOwnerNow = this._roomIdentityOwners.get(ch.roomIdentityKey);
      if (identityOwnerNow && identityOwnerNow !== ch.claimedPubHex) {
        this.stats.hostConflicts++;
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_HOST_CONFLICT);
        return;
      }

      let room = this._rooms.get(ch.rvHex);
      if (room && room.ownerPubKeyHex !== ch.claimedPubHex) {
        this.stats.hostConflicts++;
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_HOST_CONFLICT);
        return;
      }
      if (!room) {
        room = {
          ownerPubKeyHex: ch.claimedPubHex,
          roomIdentityKey: ch.roomIdentityKey,
          standby: new Set(),
          lastActivityMs: Date.now(),
        };
        this._rooms.set(ch.rvHex, room);
        this._roomIdentityOwners.set(ch.roomIdentityKey, ch.claimedPubHex);
        this.stats.roomsRegistered++;
      }

      room.lastActivityMs = Date.now();
      room.standby.add(conn);
      conn.roomKeyHex = ch.rvHex;
      conn.state = 'host_standby';

      let guestTicket = null;
      if (prove.wantGuestTicket) {
        guestTicket = issueGuestTicket({
          ticketSecret: this.ticketSecret,
          rendezvousId: ch.rendezvousId,
          normalizedEndpoint: this.endpointAscii,
          ttlSec: this.ticketTtlSec,
          maxUses: this.ticketMaxUses,
        }).ticket;
      }

      conn.sock.write(
        encodeHostOk({
          maxDatagramBytes: MAX_DATAGRAM_BYTES,
          keepaliveMs: this.keepaliveMs,
          guestTicket,
        })
      );
      return;
    }

    if (conn.state === 'init' && type === TCP_FRAME.GUEST_HELLO) {
      let hello;
      try {
        hello = decodeGuestHello(body);
      } catch {
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_PROTOCOL);
        return;
      }

      if (this._activePairs.size >= this.maxPairs) {
        this.stats.limitRejected++;
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_RELAY_LIMIT, 2000);
        return;
      }

      // Guest authorization: guestTicket OR local permanent token (if authRequired)
      // IMPORTANT: guestTicket usage is debited ONLY AFTER confirming room + standby host exist!
      let verifiedTicketDebit = null;
      if (this.authRequired) {
        if (hello.credKind === CRED_KIND.LOCAL_TOKEN) {
          const ok = timingSafeTokenMatch(hello.cred.toString('utf8'), this.allowedTokenHashes);
          if (!ok) {
            this.stats.authRejected++;
            this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_RELAY_AUTH);
            return;
          }
        } else if (hello.credKind === CRED_KIND.GUEST_TICKET) {
          const tCheck = verifyGuestTicket({
            ticketSecret: this.ticketSecret,
            ticket: hello.cred,
            rendezvousId: hello.rendezvousId,
            normalizedEndpoint: this.endpointAscii,
          });
          if (!tCheck.ok) {
            this.stats.authRejected++;
            this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_RELAY_AUTH);
            return;
          }
          const rec = this._ticketUses.get(tCheck.ticketIdHex) || {
            uses: 0,
            expiresAtSec: tCheck.expiresAtSec,
          };
          if (rec.uses >= tCheck.maxUses) {
            this.stats.limitRejected++;
            this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_RELAY_LIMIT, 2000);
            return;
          }
          verifiedTicketDebit = { ticketIdHex: tCheck.ticketIdHex, rec };
        } else {
          this.stats.authRejected++;
          this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_RELAY_AUTH);
          return;
        }
      }

      const rvHex = hello.rendezvousId.toString('hex');
      const room = this._rooms.get(rvHex);
      if (!room || room.standby.size === 0) {
        // ERR_NO_ROUTE does NOT burn guestTicket uses!
        this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_NO_ROUTE, 1000);
        return;
      }

      // Debit guestTicket strictly upon successful pairing and persist fail-closed BEFORE confirming PAIRED!
      if (verifiedTicketDebit) {
        const hadExisting = this._ticketUses.has(verifiedTicketDebit.ticketIdHex);
        const prevUses = verifiedTicketDebit.rec.uses;
        verifiedTicketDebit.rec.uses++;
        this._ticketUses.set(verifiedTicketDebit.ticketIdHex, verifiedTicketDebit.rec);
        try {
          this._persistTicketUses({ throwOnError: true });
        } catch {
          if (hadExisting) {
            verifiedTicketDebit.rec.uses = prevUses;
          } else {
            this._ticketUses.delete(verifiedTicketDebit.ticketIdHex);
          }
          this.stats.limitRejected++;
          this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_RELAY_LIMIT, 2000);
          return;
        }
      }

      // Claim one standby host connection exclusively for this guest sessionId
      const hostConn = room.standby.values().next().value;
      room.standby.delete(hostConn);
      room.lastActivityMs = Date.now();

      const pairRef = { hostConn, guestConn: conn, createdAt: Date.now() };
      hostConn.state = 'paired';
      conn.state = 'paired';
      hostConn.peerConn = conn;
      conn.peerConn = hostConn;
      hostConn._pairRef = pairRef;
      conn._pairRef = pairRef;

      this._activePairs.add(pairRef);
      this.stats.pairsActivated++;
      this.stats.pairsActive = this._activePairs.size;

      const pairedFrame = encodePaired({ sessionId: hello.sessionId });
      hostConn.sock.write(pairedFrame);
      conn.sock.write(pairedFrame);
      this.emit('pair-activated', { activePairs: this._activePairs.size });
      return;
    }

    this._sendErrorAndClose(conn.sock, TCP_ERROR_CODE.ERR_PROTOCOL);
  }

  async close() {
    clearInterval(this._sweepTimer);
    for (const s of this._sockets) {
      if (!s.destroyed) s.destroy();
    }
    this._sockets.clear();
    this._rooms.clear();
    this._activePairs.clear();
    if (this._server) {
      await new Promise((res) => this._server.close(res));
      this._server = null;
    }
  }
}

module.exports = {
  TICKET_BINARY_LEN,
  issueGuestTicket,
  verifyGuestTicket,
  TcpRelayServer,
};
