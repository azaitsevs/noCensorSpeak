'use strict';

/**
 * End-to-End Authenticated Session Framing & Route-Switch Protocol (SSR2 — M3.2)
 *
 * Security & reliability properties:
 * 1. `sessionBindKey` is NEVER transmitted over the wire (not even inside the initial BIND).
 * 2. Initial handshake (`BIND_INIT` -> `BIND_CHALLENGE_ACK`) performs an ephemeral X25519 Diffie-Hellman
 *    exchange authenticated by the host's pinned Ed25519 `hostPublicKey` (signature over the full
 *    handshake transcript). Any relay attempting MITM fails Ed25519 verification immediately.
 * 3. Both participants independently derive `sessionBindKey` and `ctrlKey` via HKDF-SHA256.
 * 4. All subsequent route-switch control frames (`REBIND`, `BIND_ACK_AUTH`, `SWITCH_COMMIT`,
 *    `SWITCH_COMMIT_ACK`, `SWITCH_FINALIZE`, `STATE_SYNC`, `STATE_SYNC_ACK`) are AES-256-GCM
 *    encrypted & authenticated under `ctrlKey` with:
 *    - strictly monotonic per-sender 48-bit `recordSeq` in the 12-byte nonce (NEVER reused even across
 *      retries, rejections, cancellations, or rollbacks at the same epoch);
 *    - random 8-byte `attemptId` bound into header + AAD so a delayed ACK from a cancelled attempt
 *      can NEVER confirm a different attempt;
 *    - per-direction replay detection rejecting duplicate `recordSeq` values.
 * 5. Coordinated non-destructive switch recovery:
 *    - Host retains `previousStream` alive after `SWITCH_COMMIT` until Guest confirms receipt of
 *      `SWITCH_COMMIT_ACK` via `SWITCH_FINALIZE` (or inbound DATA on the new stream).
 *    - If the new stream drops before `SWITCH_FINALIZE`, Host automatically rolls back to
 *      `previousStream`. If Guest fails/cancels after sending `SWITCH_COMMIT`, Guest immediately
 *      sends `STATE_SYNC` on its surviving stream and Host reconciles with `STATE_SYNC_ACK`.
 * 6. Compatibility with legacy PV4 framing in both host and guest roles:
 *    - `HostTunnelMux` sends the 2-byte zero-length PV4 greeting (`0x00 0x00`) on raw Noise streams
 *      when `allowLegacyRaw: true`, auto-detects `SSR2` vs raw `[u16 BE len][QUIC]` (including tiny
 *      1-byte legacy packets), and both `FrameDecoder` & `LegacyRawFrameDecoder` consume `0x00 0x00`
 *      greetings without error.
 */

const crypto = require('node:crypto');
const dgram = require('node:dgram');
const EventEmitter = require('node:events');

const MAX_DATAGRAM_BYTES = 1500;
const MAX_CONTROL_FRAME_BYTES = 512;
const GRACE_DRAIN_MS = 300;
const FINALIZE_TIMEOUT_MS = 3000;
const REPLAY_WINDOW_SIZE = 4096;

const MAGIC = Buffer.from('SSR2', 'ascii');
const VERSION = 2;
const PV4_GREETING = Buffer.from([0x00, 0x00]);

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

const FRAME_TYPE = Object.freeze({
  BIND_INIT: 0x01,
  BIND_CHALLENGE_ACK: 0x02,
  SWITCH_COMMIT: 0x03,
  REBIND: 0x04,
  BIND_ACK_AUTH: 0x05,
  SWITCH_COMMIT_ACK: 0x06,
  SWITCH_FINALIZE: 0x07,
  STATE_SYNC: 0x08,
  STATE_SYNC_ACK: 0x09,
  DATA: 0x10,
});

const BIND_INIT_BODY_LEN = 4 + 1 + 16 + 4 + 1 + 32 + 16; // 74 -> frameLen = 75
const BIND_INIT_FRAME_LEN = 1 + BIND_INIT_BODY_LEN; // 75
const REBIND_BODY_LEN = 4 + 1 + 16 + 4 + 1 + 8 + 6 + 32 + 16; // 88 -> frameLen = 89
const REBIND_FRAME_LEN = 1 + REBIND_BODY_LEN; // 89

const TRANSPORT_KIND = Object.freeze({
  DIRECT: 1,
  RELAY_PEER: 2,
  RELAY_EXTERNAL: 3,
  TCP_443: 4,
});

const BIND_STATUS = Object.freeze({
  OK: 0,
  REJECT_AUTH: 1,
  STALE_EPOCH: 2,
});

const DIR = Object.freeze({
  GUEST_TO_HOST: 0x01,
  HOST_TO_GUEST: 0x02,
});

const ZERO_ATTEMPT_ID = Buffer.alloc(8);

function normalizeAttemptId(attemptId) {
  if (!attemptId) return ZERO_ATTEMPT_ID;
  const buf = Buffer.isBuffer(attemptId) ? attemptId : Buffer.from(attemptId);
  if (buf.length !== 8) throw new Error('attemptId must be 8 bytes');
  return buf;
}

function assertValidRecordSeq(recordSeq) {
  if (!Number.isSafeInteger(recordSeq) || recordSeq < 1 || recordSeq > 0xffffffffffff) {
    throw new Error(`Invalid recordSeq: ${recordSeq}`);
  }
}

/**
 * Bounded per-direction replay detector for 48-bit monotonic `recordSeq`.
 * Handles minor cross-stream reordering during retries while rejecting 100% of replayed frames.
 *
 * SECURITY (M3.3): Split into read-only `canAccept(seq)` (checked before AEAD decryption)
 * and `commit(seq)` (called ONLY AFTER AES-256-GCM authentication & payload validation succeed)
 * so unauthenticated forged frames with huge `recordSeq` values can NEVER advance `maxSeq`
 * or poison the replay window.
 */
class ReplaySeqGuard {
  constructor(windowSize = REPLAY_WINDOW_SIZE) {
    this.windowSize = windowSize;
    this.maxSeq = 0;
    this.seen = new Set();
  }

  canAccept(seq) {
    if (!Number.isSafeInteger(seq) || seq < 1) return false;
    if (this.seen.has(seq)) return false;
    if (this.maxSeq > this.windowSize && seq <= this.maxSeq - this.windowSize) {
      return false;
    }
    return true;
  }

  commit(seq) {
    if (!this.canAccept(seq)) return false;
    this.seen.add(seq);
    if (seq > this.maxSeq) {
      this.maxSeq = seq;
      if (this.seen.size > this.windowSize * 2) {
        const floor = this.maxSeq - this.windowSize;
        for (const s of this.seen) {
          if (s <= floor) this.seen.delete(s);
        }
      }
    }
    return true;
  }

  accept(seq) {
    return this.commit(seq);
  }
}

function generateX25519Ephemeral() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawPub = spki.subarray(spki.length - 32);
  return { rawPub: Buffer.from(rawPub), privateKey };
}

function x25519PublicFromRaw(raw32) {
  const buf = Buffer.from(raw32);
  if (buf.length !== 32) throw new Error('X25519 public key must be 32 bytes');
  return crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, buf]),
    format: 'der',
    type: 'spki',
  });
}

function deriveSessionKeys({ sharedSecret, sessionId, clientNonce, serverNonce }) {
  const salt = Buffer.concat([sessionId, clientNonce, serverNonce]);
  const sessionBindKey = Buffer.from(
    crypto.hkdfSync('sha256', sharedSecret, salt, Buffer.from('SSR2-BIND-KEY-v1', 'ascii'), 32)
  );
  const ctrlKey = Buffer.from(
    crypto.hkdfSync('sha256', sharedSecret, salt, Buffer.from('SSR2-CTRL-AEAD-v1', 'ascii'), 32)
  );
  return { sessionBindKey, ctrlKey };
}

function computeHandshakeTranscript({
  hostEd25519Pub,
  sessionId,
  epoch,
  transportKind,
  guestEphPub,
  hostEphPub,
  clientNonce,
  serverNonce,
}) {
  const epochBuf = Buffer.alloc(4);
  epochBuf.writeUInt32BE(epoch >>> 0, 0);
  return crypto
    .createHash('sha256')
    .update(Buffer.from('SSR2-HANDSHAKE-v1', 'ascii'))
    .update(Buffer.from(hostEd25519Pub))
    .update(sessionId)
    .update(epochBuf)
    .update(Buffer.from([transportKind & 0xff]))
    .update(guestEphPub)
    .update(hostEphPub)
    .update(clientNonce)
    .update(serverNonce)
    .digest();
}

function signEd25519Transcript(hostSecretKey, transcriptHash) {
  const sec = Buffer.from(hostSecretKey);
  if (sec.length !== 32 && sec.length !== 64) {
    throw new Error('hostSecretKey must be 32B seed or 64B sodium key');
  }
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, sec.subarray(0, 32)]),
    format: 'der',
    type: 'pkcs8',
  });
  return crypto.sign(null, transcriptHash, privKey);
}

function verifyEd25519Transcript(hostPublicKey, transcriptHash, signature) {
  const pub = Buffer.from(hostPublicKey);
  const sig = Buffer.from(signature);
  if (pub.length !== 32 || sig.length !== 64) return false;
  try {
    const pubKey = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, pub]),
      format: 'der',
      type: 'spki',
    });
    return crypto.verify(null, transcriptHash, pubKey, sig);
  } catch {
    return false;
  }
}

function computeBindAuthTag(sessionBindKey, sessionId, epoch, transportKind, attemptId = ZERO_ATTEMPT_ID) {
  const epochBuf = Buffer.alloc(4);
  epochBuf.writeUInt32BE(epoch >>> 0, 0);
  const aid = normalizeAttemptId(attemptId);
  return crypto
    .createHmac('sha256', sessionBindKey)
    .update(Buffer.from('SSR2-REBIND-v2', 'ascii'))
    .update(sessionId)
    .update(epochBuf)
    .update(Buffer.from([transportKind & 0xff]))
    .update(aid)
    .digest();
}

function buildCtrlNonce(direction, msgType, epoch, recordSeq) {
  assertValidRecordSeq(recordSeq);
  const nonce = Buffer.alloc(12);
  nonce[0] = direction & 0xff;
  nonce[1] = msgType & 0xff;
  nonce.writeUInt32BE(epoch >>> 0, 2);
  nonce.writeUIntBE(recordSeq, 6, 6);
  return nonce;
}

function buildCtrlAad({ sessionId, epoch, msgType, extraByte = 0, attemptId = ZERO_ATTEMPT_ID, recordSeq }) {
  const aid = normalizeAttemptId(attemptId);
  const aad = Buffer.alloc(16 + 4 + 2 + 8 + 6);
  sessionId.copy(aad, 0);
  aad.writeUInt32BE(epoch >>> 0, 16);
  aad[20] = msgType & 0xff;
  aad[21] = extraByte & 0xff;
  aid.copy(aad, 22);
  aad.writeUIntBE(recordSeq, 30, 6);
  return aad;
}

function sealCtrlPayload({
  ctrlKey,
  direction,
  msgType,
  sessionId,
  epoch,
  extraByte = 0,
  attemptId = ZERO_ATTEMPT_ID,
  recordSeq = 1,
  plaintext,
  onNonce = null,
}) {
  const nonce = buildCtrlNonce(direction, msgType, epoch, recordSeq);
  if (typeof onNonce === 'function') {
    onNonce({ nonceHex: nonce.toString('hex'), direction, msgType, epoch, recordSeq });
  }
  const aad = buildCtrlAad({ sessionId, epoch, msgType, extraByte, attemptId, recordSeq });

  const cipher = crypto.createCipheriv('aes-256-gcm', ctrlKey, nonce);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ct, tag]);
}

function openCtrlPayload({
  ctrlKey,
  direction,
  msgType,
  sessionId,
  epoch,
  extraByte = 0,
  attemptId = ZERO_ATTEMPT_ID,
  recordSeq = 1,
  sealed,
}) {
  if (!Buffer.isBuffer(sealed) || sealed.length < 16) {
    throw new Error('Sealed control payload too short');
  }
  const nonce = buildCtrlNonce(direction, msgType, epoch, recordSeq);
  const aad = buildCtrlAad({ sessionId, epoch, msgType, extraByte, attemptId, recordSeq });

  const ct = sealed.subarray(0, sealed.length - 16);
  const tag = sealed.subarray(sealed.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', ctrlKey, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function encodeFrame(type, body) {
  const frameLen = 1 + body.length;
  const out = Buffer.allocUnsafe(2 + frameLen);
  out.writeUInt16BE(frameLen, 0);
  out[2] = type;
  body.copy(out, 3);
  return out;
}

// 0x01 BIND_INIT (epoch = 1, ephemeral X25519 pub + clientNonce; ZERO secrets on wire!)
function encodeBindInitFrame({ sessionId, epoch, transportKind, guestEphPub, clientNonce }) {
  const body = Buffer.allocUnsafe(BIND_INIT_BODY_LEN);
  let off = 0;
  MAGIC.copy(body, off); off += 4;
  body[off++] = VERSION;
  sessionId.copy(body, off); off += 16;
  body.writeUInt32BE(epoch >>> 0, off); off += 4;
  body[off++] = transportKind & 0xff;
  guestEphPub.copy(body, off); off += 32;
  clientNonce.copy(body, off);
  return encodeFrame(FRAME_TYPE.BIND_INIT, body);
}

function decodeBindInitBody(body) {
  if (body.length !== BIND_INIT_BODY_LEN) throw new Error('BIND_INIT invalid length');
  if (!body.subarray(0, 4).equals(MAGIC)) throw new Error('BIND_INIT invalid magic');
  if (body[4] !== VERSION) throw new Error('BIND_INIT unsupported version');
  return {
    sessionId: Buffer.from(body.subarray(5, 21)),
    epoch: body.readUInt32BE(21),
    transportKind: body[25],
    guestEphPub: Buffer.from(body.subarray(26, 58)),
    clientNonce: Buffer.from(body.subarray(58, 74)),
  };
}

// 0x02 BIND_CHALLENGE_ACK (hostEphPub + serverNonce + Ed25519 signature over transcript)
function encodeBindChallengeAckFrame({ sessionId, epoch, status, hostEphPub, serverNonce, hostSignature }) {
  const body = Buffer.allocUnsafe(16 + 4 + 1 + 32 + 16 + 64);
  let off = 0;
  sessionId.copy(body, off); off += 16;
  body.writeUInt32BE(epoch >>> 0, off); off += 4;
  body[off++] = status & 0xff;
  hostEphPub.copy(body, off); off += 32;
  serverNonce.copy(body, off); off += 16;
  hostSignature.copy(body, off);
  return encodeFrame(FRAME_TYPE.BIND_CHALLENGE_ACK, body);
}

function decodeBindChallengeAckBody(body) {
  if (body.length !== 133) throw new Error('BIND_CHALLENGE_ACK invalid length');
  return {
    sessionId: Buffer.from(body.subarray(0, 16)),
    epoch: body.readUInt32BE(16),
    status: body[20],
    hostEphPub: Buffer.from(body.subarray(21, 53)),
    serverNonce: Buffer.from(body.subarray(53, 69)),
    hostSignature: Buffer.from(body.subarray(69, 133)),
  };
}

// 0x04 REBIND (epoch >= 2, attemptId + unique recordSeq + AES-256-GCM under ctrlKey)
function encodeRebindFrame({
  sessionId,
  epoch,
  transportKind,
  attemptId = ZERO_ATTEMPT_ID,
  recordSeq = 1,
  sessionBindKey,
  ctrlKey,
  onNonce = null,
}) {
  const aid = normalizeAttemptId(attemptId);
  assertValidRecordSeq(recordSeq);
  const proof = computeBindAuthTag(sessionBindKey, sessionId, epoch, transportKind, aid);
  const sealed = sealCtrlPayload({
    ctrlKey,
    direction: DIR.GUEST_TO_HOST,
    msgType: FRAME_TYPE.REBIND,
    sessionId,
    epoch,
    extraByte: transportKind,
    attemptId: aid,
    recordSeq,
    plaintext: proof,
    onNonce,
  });
  const body = Buffer.allocUnsafe(REBIND_BODY_LEN);
  let off = 0;
  MAGIC.copy(body, off); off += 4;
  body[off++] = VERSION;
  sessionId.copy(body, off); off += 16;
  body.writeUInt32BE(epoch >>> 0, off); off += 4;
  body[off++] = transportKind & 0xff;
  aid.copy(body, off); off += 8;
  body.writeUIntBE(recordSeq, off, 6); off += 6;
  sealed.copy(body, off);
  return encodeFrame(FRAME_TYPE.REBIND, body);
}

function decodeRebindBody(body) {
  if (body.length !== REBIND_BODY_LEN) throw new Error('REBIND invalid length');
  if (!body.subarray(0, 4).equals(MAGIC)) throw new Error('REBIND invalid magic');
  if (body[4] !== VERSION) throw new Error('REBIND unsupported version');
  return {
    sessionId: Buffer.from(body.subarray(5, 21)),
    epoch: body.readUInt32BE(21),
    transportKind: body[25],
    attemptId: Buffer.from(body.subarray(26, 34)),
    recordSeq: body.readUIntBE(34, 6),
    sealed: Buffer.from(body.subarray(40)),
  };
}

// 0x05 BIND_ACK_AUTH (AES-256-GCM authenticated response to REBIND, attempt-bound + unique recordSeq)
function encodeBindAckAuthFrame({
  sessionId,
  epoch,
  status,
  attemptId = ZERO_ATTEMPT_ID,
  recordSeq = 1,
  ctrlKey,
  onNonce = null,
}) {
  const aid = normalizeAttemptId(attemptId);
  assertValidRecordSeq(recordSeq);
  const sealed = ctrlKey
    ? sealCtrlPayload({
        ctrlKey,
        direction: DIR.HOST_TO_GUEST,
        msgType: FRAME_TYPE.BIND_ACK_AUTH,
        sessionId,
        epoch,
        extraByte: status,
        attemptId: aid,
        recordSeq,
        plaintext: Buffer.from([status & 0xff]),
        onNonce,
      })
    : Buffer.alloc(17);
  const body = Buffer.allocUnsafe(16 + 4 + 1 + 8 + 6 + sealed.length);
  let off = 0;
  sessionId.copy(body, off); off += 16;
  body.writeUInt32BE(epoch >>> 0, off); off += 4;
  body[off++] = status & 0xff;
  aid.copy(body, off); off += 8;
  body.writeUIntBE(recordSeq, off, 6); off += 6;
  sealed.copy(body, off);
  return encodeFrame(FRAME_TYPE.BIND_ACK_AUTH, body);
}

function decodeBindAckAuthBody(body) {
  if (body.length !== 16 + 4 + 1 + 8 + 6 + 17) throw new Error('BIND_ACK_AUTH invalid length');
  return {
    sessionId: Buffer.from(body.subarray(0, 16)),
    epoch: body.readUInt32BE(16),
    status: body[20],
    attemptId: Buffer.from(body.subarray(21, 29)),
    recordSeq: body.readUIntBE(29, 6),
    sealed: Buffer.from(body.subarray(35)),
  };
}

function encodeAuthCtrlFrame({
  frameType,
  direction,
  sessionId,
  epoch,
  attemptId = ZERO_ATTEMPT_ID,
  recordSeq = 1,
  ctrlKey,
  plaintext,
  onNonce = null,
}) {
  const aid = normalizeAttemptId(attemptId);
  assertValidRecordSeq(recordSeq);
  const sealed = sealCtrlPayload({
    ctrlKey,
    direction,
    msgType: frameType,
    sessionId,
    epoch,
    attemptId: aid,
    recordSeq,
    plaintext,
    onNonce,
  });
  const body = Buffer.allocUnsafe(16 + 4 + 8 + 6 + sealed.length);
  let off = 0;
  sessionId.copy(body, off); off += 16;
  body.writeUInt32BE(epoch >>> 0, off); off += 4;
  aid.copy(body, off); off += 8;
  body.writeUIntBE(recordSeq, off, 6); off += 6;
  sealed.copy(body, off);
  return encodeFrame(frameType, body);
}

function decodeAuthCtrlBody(body, expectedPlainLen, label) {
  if (body.length !== 16 + 4 + 8 + 6 + expectedPlainLen + 16) {
    throw new Error(`${label} invalid length`);
  }
  return {
    sessionId: Buffer.from(body.subarray(0, 16)),
    epoch: body.readUInt32BE(16),
    attemptId: Buffer.from(body.subarray(20, 28)),
    recordSeq: body.readUIntBE(28, 6),
    sealed: Buffer.from(body.subarray(34)),
  };
}

// 0x03 SWITCH_COMMIT
function encodeSwitchCommitFrame({ sessionId, epoch, attemptId = ZERO_ATTEMPT_ID, recordSeq = 1, ctrlKey, onNonce = null }) {
  return encodeAuthCtrlFrame({
    frameType: FRAME_TYPE.SWITCH_COMMIT,
    direction: DIR.GUEST_TO_HOST,
    sessionId,
    epoch,
    attemptId,
    recordSeq,
    ctrlKey,
    plaintext: Buffer.from('COMMIT', 'ascii'),
    onNonce,
  });
}

function decodeSwitchCommitBody(body) {
  return decodeAuthCtrlBody(body, 6, 'SWITCH_COMMIT');
}

// 0x06 SWITCH_COMMIT_ACK
function encodeSwitchCommitAckFrame({ sessionId, epoch, attemptId = ZERO_ATTEMPT_ID, recordSeq = 1, ctrlKey, onNonce = null }) {
  return encodeAuthCtrlFrame({
    frameType: FRAME_TYPE.SWITCH_COMMIT_ACK,
    direction: DIR.HOST_TO_GUEST,
    sessionId,
    epoch,
    attemptId,
    recordSeq,
    ctrlKey,
    plaintext: Buffer.from('COMMIT_OK', 'ascii'),
    onNonce,
  });
}

function decodeSwitchCommitAckBody(body) {
  return decodeAuthCtrlBody(body, 9, 'SWITCH_COMMIT_ACK');
}

// 0x07 SWITCH_FINALIZE (Guest -> Host: confirms SWITCH_COMMIT_ACK was applied; Host may now drain old path)
function encodeSwitchFinalizeFrame({ sessionId, epoch, attemptId = ZERO_ATTEMPT_ID, recordSeq = 1, ctrlKey, onNonce = null }) {
  return encodeAuthCtrlFrame({
    frameType: FRAME_TYPE.SWITCH_FINALIZE,
    direction: DIR.GUEST_TO_HOST,
    sessionId,
    epoch,
    attemptId,
    recordSeq,
    ctrlKey,
    plaintext: Buffer.from('FINALIZE', 'ascii'),
    onNonce,
  });
}

function decodeSwitchFinalizeBody(body) {
  return decodeAuthCtrlBody(body, 8, 'SWITCH_FINALIZE');
}

// 0x08 STATE_SYNC (Guest -> Host over surviving stream when a switch attempt failed/cancelled after SWITCH_COMMIT)
// Plaintext carries 'SYNC_REQ' (8B) + failedEpoch (u32 BE, 4B) and attemptId carries the failed switch's attemptId
// so Host never applies a late/delayed STATE_SYNC from an older failed switch against a newer active stream.
function encodeStateSyncFrame({
  sessionId,
  epoch,
  attemptId = ZERO_ATTEMPT_ID,
  failedEpoch = 0,
  recordSeq = 1,
  ctrlKey,
  onNonce = null,
}) {
  const plaintext = Buffer.allocUnsafe(12);
  Buffer.from('SYNC_REQ', 'ascii').copy(plaintext, 0);
  plaintext.writeUInt32BE(failedEpoch >>> 0, 8);
  return encodeAuthCtrlFrame({
    frameType: FRAME_TYPE.STATE_SYNC,
    direction: DIR.GUEST_TO_HOST,
    sessionId,
    epoch,
    attemptId,
    recordSeq,
    ctrlKey,
    plaintext,
    onNonce,
  });
}

function decodeStateSyncBody(body) {
  return decodeAuthCtrlBody(body, 12, 'STATE_SYNC');
}

// 0x09 STATE_SYNC_ACK (Host -> Guest over surviving stream confirming rollback/retention)
function encodeStateSyncAckFrame({ sessionId, epoch, attemptId = ZERO_ATTEMPT_ID, recordSeq = 1, ctrlKey, onNonce = null }) {
  return encodeAuthCtrlFrame({
    frameType: FRAME_TYPE.STATE_SYNC_ACK,
    direction: DIR.HOST_TO_GUEST,
    sessionId,
    epoch,
    attemptId,
    recordSeq,
    ctrlKey,
    plaintext: Buffer.from('SYNC_OK!', 'ascii'),
    onNonce,
  });
}

function decodeStateSyncAckBody(body) {
  return decodeAuthCtrlBody(body, 8, 'STATE_SYNC_ACK');
}

function encodeDataFrame(datagram) {
  if (datagram.length < 1 || datagram.length > MAX_DATAGRAM_BYTES) {
    throw new Error(`datagram out of bounds: ${datagram.length}`);
  }
  return encodeFrame(FRAME_TYPE.DATA, datagram);
}

function encodeLegacyRawFrame(datagram) {
  if (datagram.length < 1 || datagram.length > MAX_DATAGRAM_BYTES) {
    throw new Error(`legacy datagram out of bounds: ${datagram.length}`);
  }
  const out = Buffer.allocUnsafe(2 + datagram.length);
  out.writeUInt16BE(datagram.length, 0);
  datagram.copy(out, 2);
  return out;
}

function writeControlToStream(stream, frameBuf) {
  if (typeof stream.writeControl === 'function') {
    return stream.writeControl(frameBuf);
  }
  return stream.write(frameBuf);
}

function writeDatagramToStream(stream, frameBuf) {
  if (typeof stream.writeDatagram === 'function') {
    return stream.writeDatagram(frameBuf);
  }
  return stream.write(frameBuf);
}

/**
 * Stateful u16 BE length-prefixed frame parser for Noise or TCP/TLS streams.
 * Safely skips 2-byte zero-length PV4 host greetings (`0x00 0x00`) for mixed-version compatibility.
 */
class FrameDecoder {
  constructor(onFrame, onError) {
    this._onFrame = onFrame;
    this._onError = onError;
    this._buf = Buffer.alloc(0);
  }

  push(chunk) {
    this._buf = this._buf.length === 0 ? Buffer.from(chunk) : Buffer.concat([this._buf, chunk]);
    while (this._buf.length >= 2) {
      const frameLen = this._buf.readUInt16BE(0);
      if (frameLen === 0) {
        // Consume 2-byte PV4 zero-length greeting/keepalive (`overlay/bridge.cjs:137`)
        this._buf = this._buf.subarray(2);
        continue;
      }
      if (frameLen > 1 + MAX_DATAGRAM_BYTES) {
        this._buf = Buffer.alloc(0);
        this._onError(new Error(`Invalid frame length: ${frameLen}`));
        return;
      }
      if (this._buf.length < 2 + frameLen) return;
      const type = this._buf[2];
      const body = this._buf.subarray(3, 2 + frameLen);
      this._buf = this._buf.subarray(2 + frameLen);

      if (type !== FRAME_TYPE.DATA && body.length > MAX_CONTROL_FRAME_BYTES) {
        this._onError(new Error('Control frame exceeds limit'));
        return;
      }
      this._onFrame(type, body);
    }
  }
}

/**
 * Legacy PV4 raw `[u16 BE len][quicDatagram]` frame decoder.
 * Properly consumes `0x00 0x00` (len=0) PV4 host greeting sent by `overlay/bridge.cjs:137`.
 */
class LegacyRawFrameDecoder {
  constructor(onDatagram, onError, onGreeting = null) {
    this._onDatagram = onDatagram;
    this._onError = onError;
    this._onGreeting = onGreeting;
    this._buf = Buffer.alloc(0);
  }

  push(chunk) {
    this._buf = this._buf.length === 0 ? Buffer.from(chunk) : Buffer.concat([this._buf, chunk]);
    while (this._buf.length >= 2) {
      const len = this._buf.readUInt16BE(0);
      if (len === 0) {
        this._buf = this._buf.subarray(2);
        if (typeof this._onGreeting === 'function') this._onGreeting();
        continue;
      }
      if (len > MAX_DATAGRAM_BYTES) {
        this._buf = Buffer.alloc(0);
        this._onError(new Error(`Invalid legacy datagram length: ${len}`));
        return;
      }
      if (this._buf.length < 2 + len) return;
      const dgramBuf = this._buf.subarray(2, 2 + len);
      this._buf = this._buf.subarray(2 + len);
      this._onDatagram(dgramBuf);
    }
  }
}

/**
 * Guest-side persistent loopback UDP tunnel multiplexer with SSR2 E2E authenticated control channel.
 */
class GuestTunnelMux extends EventEmitter {
  constructor({
    quicPort,
    host = '127.0.0.1',
    hostPublicKey = null,
    graceDrainMs = GRACE_DRAIN_MS,
    onSealNonce = null,
  } = {}) {
    super();
    this.quicPort = quicPort;
    this.host = host;
    this.hostPublicKey = hostPublicKey
      ? Buffer.isBuffer(hostPublicKey)
        ? Buffer.from(hostPublicKey)
        : Buffer.from(hostPublicKey, 'hex')
      : null;
    this.graceDrainMs = graceDrainMs;
    this._onSealNonce = onSealNonce;
    this.sessionId = crypto.randomBytes(16);
    this.sessionBindKey = null; // Derived E2E via X25519 + HKDF, NEVER transmitted!
    this.ctrlKey = null; // Derived E2E via X25519 + HKDF, NEVER transmitted!
    this.epoch = 0;
    this._highestAttemptedEpoch = 0;
    this._txSeq = 0; // Strictly monotonic per-session 48-bit control sequence (NEVER reset!)
    this._rxSeqGuard = new ReplaySeqGuard();
    this.activeStream = null;
    this.activeTransportKind = null;
    this.lastPrevStreamMetrics = null;
    this.boundOnce = false;
    this.udp = null;
    this.localPort = 0;
    this.closed = false;
    this._drainingStreams = new Set();
    this._peerUdpAddr = null;
    this._commitChain = Promise.resolve();
    this.stats = {
      txDatagrams: 0,
      rxDatagrams: 0,
      droppedOversize: 0,
      switches: 0,
      ctrlFramesSealed: 0,
      stateSyncSent: 0,
      stateSyncAcked: 0,
    };
  }

  get activeEpoch() {
    return this.epoch;
  }

  _nextTxSeq() {
    this._txSeq += 1;
    this.stats.ctrlFramesSealed += 1;
    return this._txSeq;
  }

  async open() {
    if (this.udp) return this.localPort;
    this.udp = dgram.createSocket('udp4');
    this.udp.on('error', (err) => this.emit('error', err));
    this.udp.on('message', (msg, rinfo) => {
      this._peerUdpAddr = { address: rinfo.address, port: rinfo.port };
      if (msg.length === 0 || msg.length > MAX_DATAGRAM_BYTES) {
        this.stats.droppedOversize++;
        return;
      }
      if (this.activeStream && !this.activeStream.destroyed) {
        this.stats.txDatagrams++;
        writeDatagramToStream(this.activeStream, encodeDataFrame(msg));
      }
    });

    await new Promise((resolve, reject) => {
      this.udp.once('error', reject);
      this.udp.bind(0, this.host, () => {
        this.udp.off('error', reject);
        this.localPort = this.udp.address().port;
        resolve();
      });
    });

    return this.localPort;
  }

  /**
   * Sends an authenticated STATE_SYNC on the surviving activeStream so Host immediately restores
   * activeStream if a switch attempt failed or was cancelled after SWITCH_COMMIT.
   * Binds the failed attempt's epoch & attemptId so delayed syncs cannot clobber a newer switch.
   */
  reconcileSurvivingStream({ failedEpoch = 0, failedAttemptId = null } = {}) {
    if (
      this.closed ||
      !this.boundOnce ||
      !this.ctrlKey ||
      !this.activeStream ||
      this.activeStream.destroyed
    ) {
      return false;
    }
    const syncAttemptId = failedAttemptId ? normalizeAttemptId(failedAttemptId) : crypto.randomBytes(8);
    this.stats.stateSyncSent++;
    writeControlToStream(
      this.activeStream,
      encodeStateSyncFrame({
        sessionId: this.sessionId,
        epoch: this.epoch,
        attemptId: syncAttemptId,
        failedEpoch,
        recordSeq: this._nextTxSeq(),
        ctrlKey: this.ctrlKey,
        onNonce: this._onSealNonce,
      })
    );
    this.emit('state-sync-sent', { epoch: this.epoch, failedEpoch });
    return true;
  }

  commitStream(stream, transportKind, timeoutMs = 8000, signal = null) {
    const run = () => this._commitStreamExclusive(stream, transportKind, timeoutMs, signal);
    const next = this._commitChain.then(run, run);
    this._commitChain = next.catch(() => {});
    return next;
  }

  attachStream(stream, transportKind, timeoutMs = 8000, signal = null) {
    return this.commitStream(stream, transportKind, timeoutMs, signal);
  }

  _commitStreamExclusive(stream, transportKind, timeoutMs = 8000, signal = null) {
    return new Promise((resolve, reject) => {
      if (this.closed || !stream || stream.destroyed || (signal && signal.aborted)) {
        if (stream && !stream.destroyed) stream.destroy();
        return reject(new Error(signal && signal.aborted ? 'COMMIT_CANCELLED' : 'GuestTunnelMux closed or stream destroyed'));
      }

      const nextEpoch = Math.max(this.epoch, this._highestAttemptedEpoch) + 1;
      this._highestAttemptedEpoch = nextEpoch;
      const attemptId = crypto.randomBytes(8);
      const isInitial = !this.boundOnce;
      let settled = false;
      let awaitingSwitchAck = false;

      // Ephemeral X25519 state for initial E2E key agreement (epoch 1)
      const guestEph = isInitial ? generateX25519Ephemeral() : null;
      const clientNonce = isInitial ? crypto.randomBytes(16) : null;

      const fail = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (signal) signal.removeEventListener('abort', onAbort);
        if (!stream.destroyed) stream.destroy();
        if (isInitial) {
          // Initial epoch-1 commit was never confirmed by Guest: reset ephemeral session keys & counters
          // so retrying initial BIND_INIT on Path #2 with the same sessionId starts a clean handshake.
          this.sessionBindKey = null;
          this.ctrlKey = null;
          this._txSeq = 0;
          this._rxSeqGuard = new ReplaySeqGuard();
          this._highestAttemptedEpoch = 0;
        } else if (awaitingSwitchAck && this.activeStream && !this.activeStream.destroyed) {
          // Coordinated recovery: if SWITCH_COMMIT was already sent while we still have a live
          // surviving activeStream, immediately send STATE_SYNC bound to this failed attempt!
          this.reconcileSurvivingStream({
            failedEpoch: nextEpoch,
            failedAttemptId: attemptId,
          });
        }
        reject(err);
      };

      const onAbort = () => fail(new Error('COMMIT_CANCELLED'));
      if (signal) signal.addEventListener('abort', onAbort, { once: true });

      const timer = setTimeout(() => {
        fail(new Error(awaitingSwitchAck ? 'SWITCH_COMMIT_ACK timeout' : 'BIND_ACK timeout'));
      }, timeoutMs);

      const finalizeActive = () => {
        if (settled) return;
        if (signal && signal.aborted) return fail(new Error('COMMIT_CANCELLED'));
        settled = true;
        clearTimeout(timer);
        if (signal) signal.removeEventListener('abort', onAbort);

        const prevStream = this.activeStream;
        const prevTransportKind = this.activeTransportKind;

        // Snapshot previous transport queue metrics BEFORE draining/closing old stream!
        if (prevStream && prevStream !== stream && typeof prevStream.getMetrics === 'function') {
          try {
            this.lastPrevStreamMetrics = prevStream.getMetrics();
          } catch {
            this.lastPrevStreamMetrics = null;
          }
          this.emit('before-switch-close', {
            prevTransportKind,
            nextTransportKind: transportKind,
            prevMetrics: this.lastPrevStreamMetrics,
          });
        }

        this.epoch = nextEpoch;
        this.boundOnce = true;
        this.activeStream = stream;
        this.activeTransportKind = transportKind;

        // Confirm SWITCH_FINALIZE to Host over reliable control lane so Host can safely drain prevStream!
        writeControlToStream(
          stream,
          encodeSwitchFinalizeFrame({
            sessionId: this.sessionId,
            epoch: nextEpoch,
            attemptId,
            recordSeq: this._nextTxSeq(),
            ctrlKey: this.ctrlKey,
            onNonce: this._onSealNonce,
          })
        );

        if (prevStream && prevStream !== stream) {
          this.stats.switches++;
          this._drainingStreams.add(prevStream);
          setTimeout(() => {
            this._drainingStreams.delete(prevStream);
            if (!prevStream.destroyed) {
              if (typeof prevStream.end === 'function') prevStream.end();
              else prevStream.destroy();
            }
          }, this.graceDrainMs).unref();
        }

        this.emit('transport', { epoch: nextEpoch, transportKind });
        resolve({ epoch: nextEpoch, transportKind });
      };

      const decoder = new FrameDecoder(
        (type, body) => {
          if (type === FRAME_TYPE.BIND_CHALLENGE_ACK && isInitial) {
            if (settled || awaitingSwitchAck) return;
            let ack;
            try {
              ack = decodeBindChallengeAckBody(body);
            } catch (err) {
              return fail(err);
            }
            if (!ack.sessionId.equals(this.sessionId) || ack.epoch !== nextEpoch) return;
            if (ack.status !== BIND_STATUS.OK) {
              return fail(new Error(`BIND_INIT rejected: status=${ack.status}`));
            }
            if (!this.hostPublicKey) {
              return fail(new Error('ERR_HOST_KEY_REQUIRED'));
            }

            // CRITICAL SECURITY GATE: Verify Host's Ed25519 signature over full X25519 transcript!
            const transcript = computeHandshakeTranscript({
              hostEd25519Pub: this.hostPublicKey,
              sessionId: this.sessionId,
              epoch: nextEpoch,
              transportKind,
              guestEphPub: guestEph.rawPub,
              hostEphPub: ack.hostEphPub,
              clientNonce,
              serverNonce: ack.serverNonce,
            });
            const sigValid = verifyEd25519Transcript(
              this.hostPublicKey,
              transcript,
              ack.hostSignature
            );
            if (!sigValid) {
              const err = new Error('ERR_HOST_IDENTITY_MISMATCH');
              err.code = 'ERR_HOST_IDENTITY_MISMATCH';
              return fail(err);
            }

            // Derive sessionBindKey + ctrlKey locally (NEVER transmitted!)
            const sharedSecret = crypto.diffieHellman({
              privateKey: guestEph.privateKey,
              publicKey: x25519PublicFromRaw(ack.hostEphPub),
            });
            const keys = deriveSessionKeys({
              sharedSecret,
              sessionId: this.sessionId,
              clientNonce,
              serverNonce: ack.serverNonce,
            });
            this.sessionBindKey = keys.sessionBindKey;
            this.ctrlKey = keys.ctrlKey;

            // Send authenticated SWITCH_COMMIT (epoch 1) with unique recordSeq & attemptId
            awaitingSwitchAck = true;
            writeControlToStream(
              stream,
              encodeSwitchCommitFrame({
                sessionId: this.sessionId,
                epoch: nextEpoch,
                attemptId,
                recordSeq: this._nextTxSeq(),
                ctrlKey: this.ctrlKey,
                onNonce: this._onSealNonce,
              })
            );
            return;
          }

          if (type === FRAME_TYPE.BIND_ACK_AUTH && !isInitial) {
            if (settled || awaitingSwitchAck) return;
            let ack;
            try {
              ack = decodeBindAckAuthBody(body);
            } catch (err) {
              return fail(err);
            }
            if (
              !ack.sessionId.equals(this.sessionId) ||
              ack.epoch !== nextEpoch ||
              !ack.attemptId.equals(attemptId)
            ) {
              return;
            }
            if (ack.status !== BIND_STATUS.OK) {
              return fail(new Error(`REBIND rejected: status=${ack.status}`));
            }
            if (!this._rxSeqGuard.canAccept(ack.recordSeq)) {
              return fail(new Error('ERR_CTRL_REPLAY:BIND_ACK_AUTH'));
            }
            try {
              const pt = openCtrlPayload({
                ctrlKey: this.ctrlKey,
                direction: DIR.HOST_TO_GUEST,
                msgType: FRAME_TYPE.BIND_ACK_AUTH,
                sessionId: this.sessionId,
                epoch: nextEpoch,
                extraByte: ack.status,
                attemptId,
                recordSeq: ack.recordSeq,
                sealed: ack.sealed,
              });
              if (pt.length !== 1 || pt[0] !== BIND_STATUS.OK) {
                throw new Error('BIND_ACK_AUTH payload mismatch');
              }
            } catch (err) {
              return fail(new Error(`ERR_CTRL_AUTH:${err.message}`));
            }
            this._rxSeqGuard.commit(ack.recordSeq);

            awaitingSwitchAck = true;
            writeControlToStream(
              stream,
              encodeSwitchCommitFrame({
                sessionId: this.sessionId,
                epoch: nextEpoch,
                attemptId,
                recordSeq: this._nextTxSeq(),
                ctrlKey: this.ctrlKey,
                onNonce: this._onSealNonce,
              })
            );
            return;
          }

          if (type === FRAME_TYPE.SWITCH_COMMIT_ACK) {
            if (settled || !awaitingSwitchAck) return;
            let ack;
            try {
              ack = decodeSwitchCommitAckBody(body);
            } catch (err) {
              return fail(err);
            }
            if (
              !ack.sessionId.equals(this.sessionId) ||
              ack.epoch !== nextEpoch ||
              !ack.attemptId.equals(attemptId)
            ) {
              return;
            }
            if (!this._rxSeqGuard.canAccept(ack.recordSeq)) {
              return fail(new Error('ERR_CTRL_REPLAY:SWITCH_COMMIT_ACK'));
            }
            try {
              const pt = openCtrlPayload({
                ctrlKey: this.ctrlKey,
                direction: DIR.HOST_TO_GUEST,
                msgType: FRAME_TYPE.SWITCH_COMMIT_ACK,
                sessionId: this.sessionId,
                epoch: nextEpoch,
                attemptId,
                recordSeq: ack.recordSeq,
                sealed: ack.sealed,
              });
              if (!pt.equals(Buffer.from('COMMIT_OK', 'ascii'))) {
                throw new Error('SWITCH_COMMIT_ACK payload mismatch');
              }
            } catch (err) {
              return fail(new Error(`ERR_CTRL_AUTH:${err.message}`));
            }
            this._rxSeqGuard.commit(ack.recordSeq);
            finalizeActive();
            return;
          }

          if (type === FRAME_TYPE.STATE_SYNC_ACK) {
            if (!this.ctrlKey) return;
            try {
              const ack = decodeStateSyncAckBody(body);
              if (!ack.sessionId.equals(this.sessionId)) return;
              if (!this._rxSeqGuard.canAccept(ack.recordSeq)) return;
              const pt = openCtrlPayload({
                ctrlKey: this.ctrlKey,
                direction: DIR.HOST_TO_GUEST,
                msgType: FRAME_TYPE.STATE_SYNC_ACK,
                sessionId: ack.sessionId,
                epoch: ack.epoch,
                attemptId: ack.attemptId,
                recordSeq: ack.recordSeq,
                sealed: ack.sealed,
              });
              if (pt.equals(Buffer.from('SYNC_OK!', 'ascii'))) {
                this._rxSeqGuard.commit(ack.recordSeq);
                this.stats.stateSyncAcked++;
                this.emit('state-sync-ack', { epoch: ack.epoch });
              }
            } catch {
              // ignore invalid sync ack without mutating replay window
            }
            return;
          }

          if (type === FRAME_TYPE.DATA) {
            if (!this.udp || this.closed) return;
            this.stats.rxDatagrams++;
            const targetPort = this.quicPort || (this._peerUdpAddr && this._peerUdpAddr.port);
            const targetHost = (this._peerUdpAddr && this._peerUdpAddr.address) || this.host;
            if (targetPort) {
              this.udp.send(body, targetPort, targetHost);
            }
          }
        },
        (err) => fail(err)
      );

      stream.on('data', (chunk) => decoder.push(chunk));
      stream.on('error', (err) => fail(err));
      stream.on('close', () => {
        if (!settled) {
          fail(new Error('Stream closed before commit confirmation'));
        }
        if (this.activeStream === stream && !this.closed) {
          this.activeStream = null;
          this.emit('active-stream-closed');
        }
      });

      if (isInitial) {
        writeControlToStream(
          stream,
          encodeBindInitFrame({
            sessionId: this.sessionId,
            epoch: nextEpoch,
            transportKind,
            guestEphPub: guestEph.rawPub,
            clientNonce,
          })
        );
      } else {
        writeControlToStream(
          stream,
          encodeRebindFrame({
            sessionId: this.sessionId,
            epoch: nextEpoch,
            transportKind,
            attemptId,
            recordSeq: this._nextTxSeq(),
            sessionBindKey: this.sessionBindKey,
            ctrlKey: this.ctrlKey,
            onNonce: this._onSealNonce,
          })
        );
      }
    });
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    if (this.activeStream && !this.activeStream.destroyed) {
      this.activeStream.destroy();
    }
    this.activeStream = null;
    for (const s of this._drainingStreams) {
      if (!s.destroyed) s.destroy();
    }
    this._drainingStreams.clear();
    if (this.udp) {
      try {
        this.udp.close();
      } catch {
        // ignore
      }
      this.udp = null;
    }
  }
}

/**
 * Host-side session multiplexer with:
 * - SSR2 E2E X25519 + Ed25519 authenticated key derivation & unique-nonce AES-256-GCM control frames
 * - Coordinated non-destructive switch rollback & STATE_SYNC reconciliation
 * - Compatibility with legacy PV4 framing (sends a `0x00 0x00` greeting on raw Noise streams)
 * - Bounded reconnect window (`sessionIdleTimeoutMs`) evicting idle guest UDP sockets
 */
class HostTunnelMux extends EventEmitter {
  constructor({
    quicPort,
    host = '127.0.0.1',
    hostKeyPair = null,
    graceDrainMs = GRACE_DRAIN_MS,
    sessionIdleTimeoutMs = 30000,
    allowLegacyRaw = true,
    onSealNonce = null,
  } = {}) {
    super();
    this.quicPort = quicPort;
    this.host = host;
    this.hostKeyPair = hostKeyPair;
    this.graceDrainMs = graceDrainMs;
    this.sessionIdleTimeoutMs = sessionIdleTimeoutMs;
    this.allowLegacyRaw = allowLegacyRaw;
    this._onSealNonce = onSealNonce;
    this.sessions = new Map();
    this._legacySockets = new Set();
    this.closed = false;
    this.stats = {
      sessionsCreated: 0,
      sessionsExpired: 0,
      unconfirmedReplaced: 0,
      legacySessionsCreated: 0,
      activeUdpSockets: 0,
      switches: 0,
      rollbacks: 0,
      reconciles: 0,
      staleSyncIgnored: 0,
      authRejects: 0,
      replayRejects: 0,
      ctrlFramesSealed: 0,
      txDatagrams: 0,
      rxDatagrams: 0,
    };
  }

  _nextHostTxSeq(session) {
    session.txSeq += 1;
    this.stats.ctrlFramesSealed += 1;
    return session.txSeq;
  }

  _clearSessionCleanupTimer(session) {
    if (session.cleanupTimer) {
      clearTimeout(session.cleanupTimer);
      session.cleanupTimer = null;
    }
  }

  _clearFinalizeTimer(session) {
    if (session.finalizeTimer) {
      clearTimeout(session.finalizeTimer);
      session.finalizeTimer = null;
    }
  }

  _clearPrevDrainTimer(session) {
    if (session.prevDrainTimer) {
      clearTimeout(session.prevDrainTimer);
      session.prevDrainTimer = null;
    }
  }

  _finalizeSwitch(session, expectedStream) {
    if (!session || !session.pendingFinalize) return;
    if (expectedStream && session.activeStream !== expectedStream) return;
    this._clearFinalizeTimer(session);
    session.pendingFinalize = null;
    const prevStream = session.previousStream;
    session.previousStream = null;
    session.previousEpoch = 0;
    session.previousTransportKind = 0;
    if (prevStream && prevStream !== session.activeStream && !prevStream.destroyed) {
      this._clearPrevDrainTimer(session);
      session.prevDrainTimer = setTimeout(() => {
        session.prevDrainTimer = null;
        if (session.activeStream !== prevStream && !prevStream.destroyed) {
          if (typeof prevStream.end === 'function') prevStream.end();
          else prevStream.destroy();
        }
      }, this.graceDrainMs);
      session.prevDrainTimer.unref();
    }
  }

  _rollbackPendingSwitch(session) {
    if (!session || !session.pendingFinalize) return false;
    this._clearFinalizeTimer(session);
    const prevStream = session.previousStream;
    const prevEpoch = session.previousEpoch;
    const prevKind = session.previousTransportKind;
    session.pendingFinalize = null;
    session.previousStream = null;
    session.previousEpoch = 0;
    session.previousTransportKind = 0;

    if (prevStream && !prevStream.destroyed) {
      session.activeStream = prevStream;
      session.activeEpoch = prevEpoch;
      session.activeTransportKind = prevKind;
      this.stats.rollbacks++;
      this.emit('session-reconciled', {
        sessionIdHex: session.sessionIdHex,
        epoch: prevEpoch,
        transportKind: prevKind,
        reason: 'rollback_unfinalized_switch',
      });
      return true;
    }
    return false;
  }

  _scheduleSessionCleanup(session) {
    this._clearSessionCleanupTimer(session);
    if (this.closed || this.sessions.get(session.sessionIdHex) !== session) return;
    session.cleanupTimer = setTimeout(() => {
      session.cleanupTimer = null;
      if (this.closed) return;
      if (session.activeStream && !session.activeStream.destroyed) return;
      if (session.previousStream && !session.previousStream.destroyed) return;
      if (session.standbyStreams.size > 0) return;
      this._evictSession(session);
    }, this.sessionIdleTimeoutMs);
    session.cleanupTimer.unref();
  }

  _evictSession(session, { countExpired = true } = {}) {
    const keyHex = session.sessionIdHex;
    if (this.sessions.get(keyHex) !== session) return;
    this._clearSessionCleanupTimer(session);
    this._clearFinalizeTimer(session);
    this._clearPrevDrainTimer(session);
    this.sessions.delete(keyHex);
    if (session.activeStream && !session.activeStream.destroyed) {
      session.activeStream.destroy();
    }
    if (session.previousStream && !session.previousStream.destroyed) {
      session.previousStream.destroy();
    }
    for (const s of session.standbyStreams) {
      if (!s.destroyed) s.destroy();
    }
    session.standbyStreams.clear();
    if (!session.udpClosed) {
      session.udpClosed = true;
      this.stats.activeUdpSockets = Math.max(0, this.stats.activeUdpSockets - 1);
      try {
        session.udp.close();
      } catch {
        // ignore
      }
    }
    if (countExpired) {
      this.stats.sessionsExpired++;
      this.emit('session-expired', {
        sessionIdHex: keyHex,
        activeSessions: this.sessions.size,
        activeUdpSockets: this.stats.activeUdpSockets,
      });
    } else {
      this.stats.unconfirmedReplaced++;
    }
  }

  _acceptLegacyRawStream(stream, initialChunks) {
    const udp = dgram.createSocket('udp4');
    let udpClosed = false;
    let udpReady = false;
    const pendingToQuic = [];

    const cleanupLegacy = () => {
      if (udpClosed) return;
      udpClosed = true;
      this._legacySockets.delete(udp);
      this.stats.activeUdpSockets = Math.max(0, this.stats.activeUdpSockets - 1);
      try {
        udp.close();
      } catch {
        // ignore
      }
      if (!stream.destroyed) stream.destroy();
    };

    const decoder = new LegacyRawFrameDecoder(
      (dgramBuf) => {
        if (udpClosed) return;
        this.stats.rxDatagrams++;
        if (udpReady) {
          udp.send(dgramBuf, this.quicPort, this.host);
        } else {
          pendingToQuic.push(Buffer.from(dgramBuf));
        }
      },
      () => cleanupLegacy()
    );

    udp.on('message', (msg) => {
      if (msg.length === 0 || msg.length > MAX_DATAGRAM_BYTES) return;
      if (!stream.destroyed) {
        this.stats.txDatagrams++;
        stream.write(encodeLegacyRawFrame(msg));
      }
    });
    udp.on('error', () => cleanupLegacy());
    udp.bind(0, this.host, () => {
      if (this.closed || udpClosed) {
        try { udp.close(); } catch {}
        return;
      }
      udpReady = true;
      this._legacySockets.add(udp);
      this.stats.legacySessionsCreated++;
      this.stats.activeUdpSockets++;
      while (pendingToQuic.length > 0) {
        const pkt = pendingToQuic.shift();
        udp.send(pkt, this.quicPort, this.host);
      }
    });

    stream.on('data', (chunk) => decoder.push(chunk));
    stream.on('error', cleanupLegacy);
    stream.on('close', cleanupLegacy);

    for (const c of initialChunks) decoder.push(c);
  }

  _acceptSsr2Stream(stream, initialChunks) {
    let boundSession = null;
    let streamEpoch = 0;
    let streamTransportKind = 0;
    let streamAttemptId = null;

    const decoder = new FrameDecoder(
      (type, body) => {
        if (type === FRAME_TYPE.BIND_INIT) {
          let req;
          try {
            req = decodeBindInitBody(body);
          } catch (err) {
            stream.destroy(err);
            return;
          }

          if (!this.hostKeyPair || !this.hostKeyPair.publicKey || !this.hostKeyPair.secretKey) {
            stream.destroy(new Error('HostTunnelMux requires hostKeyPair for SSR2'));
            return;
          }

          const keyHex = req.sessionId.toString('hex');
          const existingSession = this.sessions.get(keyHex);
          if (existingSession) {
            if (existingSession.initialConfirmed) {
              this.stats.authRejects++;
              stream.destroy(new Error('Duplicate sessionId on BIND_INIT'));
              return;
            }
            // Initial epoch-1 handshake was never confirmed by Guest (BIND_CHALLENGE_ACK or
            // SWITCH_COMMIT_ACK was lost). Safely replace the unconfirmed entry on Path #2 retry.
            this._evictSession(existingSession, { countExpired: false });
          }

          let hostEph;
          let sharedSecret;
          try {
            hostEph = generateX25519Ephemeral();
            sharedSecret = crypto.diffieHellman({
              privateKey: hostEph.privateKey,
              publicKey: x25519PublicFromRaw(req.guestEphPub),
            });
          } catch (err) {
            this.stats.authRejects++;
            stream.destroy(err);
            return;
          }

          const serverNonce = crypto.randomBytes(16);
          const { sessionBindKey, ctrlKey } = deriveSessionKeys({
            sharedSecret,
            sessionId: req.sessionId,
            clientNonce: req.clientNonce,
            serverNonce,
          });

          const transcript = computeHandshakeTranscript({
            hostEd25519Pub: this.hostKeyPair.publicKey,
            sessionId: req.sessionId,
            epoch: req.epoch,
            transportKind: req.transportKind,
            guestEphPub: req.guestEphPub,
            hostEphPub: hostEph.rawPub,
            clientNonce: req.clientNonce,
            serverNonce,
          });
          const hostSignature = signEd25519Transcript(this.hostKeyPair.secretKey, transcript);

          const udp = dgram.createSocket('udp4');
          const session = {
            sessionId: req.sessionId,
            sessionIdHex: keyHex,
            sessionBindKey,
            ctrlKey,
            txSeq: 0, // Strictly monotonic host control sequence
            rxSeqGuard: new ReplaySeqGuard(),
            initialConfirmed: false,
            activeAttemptId: null,
            activeEpoch: 0,
            activeStream: null,
            activeTransportKind: 0,
            previousStream: null,
            previousEpoch: 0,
            previousTransportKind: 0,
            pendingFinalize: null,
            finalizeTimer: null,
            prevDrainTimer: null,
            standbyStreams: new Set([stream]),
            udp,
            udpLocalPort: 0,
            udpClosed: false,
            cleanupTimer: null,
          };

          udp.on('message', (msg) => {
            if (msg.length === 0 || msg.length > MAX_DATAGRAM_BYTES) return;
            const targetStream =
              session.activeStream && !session.activeStream.destroyed
                ? session.activeStream
                : session.previousStream && !session.previousStream.destroyed
                ? session.previousStream
                : null;
            if (targetStream) {
              this.stats.txDatagrams++;
              writeDatagramToStream(targetStream, encodeDataFrame(msg));
            }
          });
          udp.on('error', () => {});
          udp.bind(0, this.host, () => {
            if (this.closed || stream.destroyed) {
              try { udp.close(); } catch {}
              return;
            }
            const raceExisting = this.sessions.get(keyHex);
            if (raceExisting) {
              if (raceExisting.initialConfirmed) {
                try { udp.close(); } catch {}
                this.stats.authRejects++;
                stream.destroy(new Error('Duplicate sessionId on BIND_INIT'));
                return;
              }
              this._evictSession(raceExisting, { countExpired: false });
            }
            session.udpLocalPort = udp.address().port;
            this.sessions.set(keyHex, session);
            this.stats.sessionsCreated++;
            this.stats.activeUdpSockets++;
            boundSession = session;
            streamEpoch = req.epoch;
            streamTransportKind = req.transportKind;

            writeControlToStream(
              stream,
              encodeBindChallengeAckFrame({
                sessionId: req.sessionId,
                epoch: req.epoch,
                status: BIND_STATUS.OK,
                hostEphPub: hostEph.rawPub,
                serverNonce,
                hostSignature,
              })
            );
          });
          return;
        }

        if (type === FRAME_TYPE.REBIND) {
          let req;
          try {
            req = decodeRebindBody(body);
          } catch (err) {
            stream.destroy(err);
            return;
          }

          const keyHex = req.sessionId.toString('hex');
          const session = this.sessions.get(keyHex);
          if (!session) {
            this.stats.authRejects++;
            writeControlToStream(
              stream,
              encodeBindAckAuthFrame({
                sessionId: req.sessionId,
                epoch: req.epoch,
                status: BIND_STATUS.REJECT_AUTH,
                attemptId: req.attemptId,
                recordSeq: 1,
                ctrlKey: null,
              })
            );
            if (typeof stream.end === 'function') stream.end();
            else if (typeof stream.destroy === 'function') stream.destroy();
            return;
          }

          if (!session.rxSeqGuard.canAccept(req.recordSeq)) {
            this.stats.replayRejects++;
            this.stats.authRejects++;
            stream.destroy();
            return;
          }

          let proof;
          try {
            proof = openCtrlPayload({
              ctrlKey: session.ctrlKey,
              direction: DIR.GUEST_TO_HOST,
              msgType: FRAME_TYPE.REBIND,
              sessionId: req.sessionId,
              epoch: req.epoch,
              extraByte: req.transportKind,
              attemptId: req.attemptId,
              recordSeq: req.recordSeq,
              sealed: req.sealed,
            });
          } catch {
            this.stats.authRejects++;
            writeControlToStream(
              stream,
              encodeBindAckAuthFrame({
                sessionId: req.sessionId,
                epoch: req.epoch,
                status: BIND_STATUS.REJECT_AUTH,
                attemptId: req.attemptId,
                recordSeq: this._nextHostTxSeq(session),
                ctrlKey: session.ctrlKey,
                onNonce: this._onSealNonce,
              })
            );
            if (typeof stream.end === 'function') stream.end();
            else if (typeof stream.destroy === 'function') stream.destroy();
            return;
          }

          const expected = computeBindAuthTag(
            session.sessionBindKey,
            req.sessionId,
            req.epoch,
            req.transportKind,
            req.attemptId
          );
          if (proof.length !== expected.length || !crypto.timingSafeEqual(expected, proof)) {
            this.stats.authRejects++;
            writeControlToStream(
              stream,
              encodeBindAckAuthFrame({
                sessionId: req.sessionId,
                epoch: req.epoch,
                status: BIND_STATUS.REJECT_AUTH,
                attemptId: req.attemptId,
                recordSeq: this._nextHostTxSeq(session),
                ctrlKey: session.ctrlKey,
                onNonce: this._onSealNonce,
              })
            );
            if (typeof stream.end === 'function') stream.end();
            else if (typeof stream.destroy === 'function') stream.destroy();
            return;
          }

          session.rxSeqGuard.commit(req.recordSeq);

          if (req.epoch <= session.activeEpoch) {
            writeControlToStream(
              stream,
              encodeBindAckAuthFrame({
                sessionId: req.sessionId,
                epoch: req.epoch,
                status: BIND_STATUS.STALE_EPOCH,
                attemptId: req.attemptId,
                recordSeq: this._nextHostTxSeq(session),
                ctrlKey: session.ctrlKey,
                onNonce: this._onSealNonce,
              })
            );
            if (typeof stream.end === 'function') stream.end();
            else if (typeof stream.destroy === 'function') stream.destroy();
            return;
          }

          boundSession = session;
          streamEpoch = req.epoch;
          streamTransportKind = req.transportKind;
          streamAttemptId = req.attemptId;
          this._clearSessionCleanupTimer(session);
          session.standbyStreams.add(stream);
          writeControlToStream(
            stream,
            encodeBindAckAuthFrame({
              sessionId: req.sessionId,
              epoch: req.epoch,
              status: BIND_STATUS.OK,
              attemptId: req.attemptId,
              recordSeq: this._nextHostTxSeq(session),
              ctrlKey: session.ctrlKey,
              onNonce: this._onSealNonce,
            })
          );
          return;
        }

        if (type === FRAME_TYPE.SWITCH_COMMIT) {
          if (!boundSession) return;
          let commit;
          try {
            commit = decodeSwitchCommitBody(body);
          } catch {
            return;
          }
          if (
            !commit.sessionId.equals(boundSession.sessionId) ||
            commit.epoch !== streamEpoch ||
            commit.epoch <= boundSession.activeEpoch
          ) {
            return;
          }
          if (streamAttemptId && !commit.attemptId.equals(streamAttemptId)) {
            this.stats.authRejects++;
            stream.destroy();
            return;
          }
          if (!boundSession.rxSeqGuard.canAccept(commit.recordSeq)) {
            this.stats.replayRejects++;
            this.stats.authRejects++;
            stream.destroy();
            return;
          }

          try {
            const pt = openCtrlPayload({
              ctrlKey: boundSession.ctrlKey,
              direction: DIR.GUEST_TO_HOST,
              msgType: FRAME_TYPE.SWITCH_COMMIT,
              sessionId: commit.sessionId,
              epoch: commit.epoch,
              attemptId: commit.attemptId,
              recordSeq: commit.recordSeq,
              sealed: commit.sealed,
            });
            if (!pt.equals(Buffer.from('COMMIT', 'ascii'))) {
              throw new Error('SWITCH_COMMIT bad plaintext');
            }
          } catch {
            this.stats.authRejects++;
            stream.destroy();
            return;
          }
          boundSession.rxSeqGuard.commit(commit.recordSeq);

          const prevStream = boundSession.activeStream;
          const prevEpoch = boundSession.activeEpoch;
          const prevKind = boundSession.activeTransportKind;
          const wasInitial = prevEpoch === 0;

          this._clearSessionCleanupTimer(boundSession);
          this._clearFinalizeTimer(boundSession);
          this._clearPrevDrainTimer(boundSession);

          boundSession.standbyStreams.delete(stream);
          boundSession.activeStream = stream;
          boundSession.activeEpoch = commit.epoch;
          boundSession.activeTransportKind = streamTransportKind;
          boundSession.activeAttemptId = commit.attemptId;

          if (!wasInitial && prevStream && prevStream !== stream) {
            // Keep `previousStream` ALIVE until Guest confirms SWITCH_FINALIZE (or sends DATA on new stream)!
            boundSession.previousStream = prevStream;
            boundSession.previousEpoch = prevEpoch;
            boundSession.previousTransportKind = prevKind;
            boundSession.pendingFinalize = {
              attemptId: commit.attemptId,
              epoch: commit.epoch,
            };
            boundSession.finalizeTimer = setTimeout(() => {
              boundSession.finalizeTimer = null;
              // If new stream never received SWITCH_FINALIZE/DATA, roll back safely if prevStream is alive!
              if (boundSession.pendingFinalize && boundSession.activeStream === stream) {
                this._rollbackPendingSwitch(boundSession);
              }
            }, FINALIZE_TIMEOUT_MS);
            boundSession.finalizeTimer.unref();

            this.stats.switches++;
            this.emit('session-switched', {
              sessionIdHex: boundSession.sessionIdHex,
              epoch: commit.epoch,
              transportKind: streamTransportKind,
              udpLocalPort: boundSession.udpLocalPort,
            });
          } else {
            this.emit('session-bound', {
              sessionIdHex: boundSession.sessionIdHex,
              epoch: commit.epoch,
              transportKind: streamTransportKind,
              udpLocalPort: boundSession.udpLocalPort,
            });
          }

          // Confirm switch back to guest over reliable authenticated control channel!
          writeControlToStream(
            stream,
            encodeSwitchCommitAckFrame({
              sessionId: boundSession.sessionId,
              epoch: commit.epoch,
              attemptId: commit.attemptId,
              recordSeq: this._nextHostTxSeq(boundSession),
              ctrlKey: boundSession.ctrlKey,
              onNonce: this._onSealNonce,
            })
          );
          return;
        }

        if (type === FRAME_TYPE.SWITCH_FINALIZE) {
          if (!boundSession) return;
          let fin;
          try {
            fin = decodeSwitchFinalizeBody(body);
          } catch {
            return;
          }
          if (!fin.sessionId.equals(boundSession.sessionId)) return;
          if (!boundSession.rxSeqGuard.canAccept(fin.recordSeq)) {
            this.stats.replayRejects++;
            return;
          }
          try {
            const pt = openCtrlPayload({
              ctrlKey: boundSession.ctrlKey,
              direction: DIR.GUEST_TO_HOST,
              msgType: FRAME_TYPE.SWITCH_FINALIZE,
              sessionId: fin.sessionId,
              epoch: fin.epoch,
              attemptId: fin.attemptId,
              recordSeq: fin.recordSeq,
              sealed: fin.sealed,
            });
            if (!pt.equals(Buffer.from('FINALIZE', 'ascii'))) return;
          } catch {
            this.stats.authRejects++;
            return;
          }
          boundSession.rxSeqGuard.commit(fin.recordSeq);

          if (
            boundSession.activeStream === stream &&
            boundSession.activeEpoch === fin.epoch &&
            (!boundSession.activeAttemptId || boundSession.activeAttemptId.equals(fin.attemptId))
          ) {
            boundSession.initialConfirmed = true;
          }
          if (
            boundSession.pendingFinalize &&
            boundSession.pendingFinalize.epoch === fin.epoch &&
            boundSession.pendingFinalize.attemptId.equals(fin.attemptId)
          ) {
            this._finalizeSwitch(boundSession, stream);
          }
          return;
        }

        if (type === FRAME_TYPE.STATE_SYNC) {
          if (!boundSession) return;
          let sync;
          try {
            sync = decodeStateSyncBody(body);
          } catch {
            return;
          }
          if (!sync.sessionId.equals(boundSession.sessionId)) return;
          if (!boundSession.rxSeqGuard.canAccept(sync.recordSeq)) {
            this.stats.replayRejects++;
            return;
          }
          let failedEpoch = 0;
          try {
            const pt = openCtrlPayload({
              ctrlKey: boundSession.ctrlKey,
              direction: DIR.GUEST_TO_HOST,
              msgType: FRAME_TYPE.STATE_SYNC,
              sessionId: sync.sessionId,
              epoch: sync.epoch,
              attemptId: sync.attemptId,
              recordSeq: sync.recordSeq,
              sealed: sync.sealed,
            });
            if (pt.length !== 12 || !pt.subarray(0, 8).equals(Buffer.from('SYNC_REQ', 'ascii'))) {
              return;
            }
            failedEpoch = pt.readUInt32BE(8);
          } catch {
            this.stats.authRejects++;
            return;
          }
          boundSession.rxSeqGuard.commit(sync.recordSeq);

          // Case 1: Host is already active on this surviving stream at this exact epoch (no switch pending).
          const alreadyOnThisStream =
            boundSession.activeStream === stream &&
            boundSession.activeEpoch === sync.epoch &&
            !boundSession.pendingFinalize;

          // Case 2: Host has an active unfinalized switch whose previousStream is this stream AND
          // whose pending attempt matches the failed switch reported in STATE_SYNC.
          const matchesPendingSwitch =
            Boolean(boundSession.pendingFinalize) &&
            boundSession.previousStream === stream &&
            boundSession.previousEpoch === sync.epoch &&
            (failedEpoch === 0 ||
              (boundSession.pendingFinalize.epoch === failedEpoch &&
                boundSession.pendingFinalize.attemptId.equals(sync.attemptId)));

          if (!alreadyOnThisStream && !matchesPendingSwitch) {
            // Late/stale STATE_SYNC from an older failed switch after a newer switch became active/pending:
            // ignore strictly without disturbing the current working stream!
            this.stats.staleSyncIgnored++;
            this.emit('stale-sync-ignored', {
              sessionIdHex: boundSession.sessionIdHex,
              syncEpoch: sync.epoch,
              failedEpoch,
              activeEpoch: boundSession.activeEpoch,
            });
            return;
          }

          // Reconcile Host to this surviving stream!
          this._clearSessionCleanupTimer(boundSession);
          this._clearFinalizeTimer(boundSession);
          this._clearPrevDrainTimer(boundSession);

          const abandoned =
            matchesPendingSwitch &&
            boundSession.activeStream &&
            boundSession.activeStream !== stream
              ? boundSession.activeStream
              : null;
          boundSession.pendingFinalize = null;
          boundSession.previousStream = null;
          boundSession.previousEpoch = 0;
          boundSession.previousTransportKind = 0;
          boundSession.standbyStreams.delete(stream);
          boundSession.activeStream = stream;
          boundSession.activeEpoch = sync.epoch;
          boundSession.activeTransportKind = streamTransportKind;
          this.stats.reconciles++;

          if (abandoned && !abandoned.destroyed) {
            abandoned.destroy();
          }

          writeControlToStream(
            stream,
            encodeStateSyncAckFrame({
              sessionId: boundSession.sessionId,
              epoch: sync.epoch,
              attemptId: sync.attemptId,
              recordSeq: this._nextHostTxSeq(boundSession),
              ctrlKey: boundSession.ctrlKey,
              onNonce: this._onSealNonce,
            })
          );
          this.emit('session-reconciled', {
            sessionIdHex: boundSession.sessionIdHex,
            epoch: sync.epoch,
            transportKind: streamTransportKind,
            reason: 'state_sync',
          });
          return;
        }

        if (type === FRAME_TYPE.DATA) {
          if (!boundSession || boundSession.udpClosed || boundSession.activeEpoch === 0) return;
          if (boundSession.activeStream === stream) {
            boundSession.initialConfirmed = true;
          }
          // Implicit switch finalization if inbound DATA arrives on the new activeStream!
          if (boundSession.pendingFinalize && boundSession.activeStream === stream) {
            this._finalizeSwitch(boundSession, stream);
          }
          this.stats.rxDatagrams++;
          boundSession.udp.send(body, this.quicPort, this.host);
        }
      },
      (err) => {
        stream.destroy(err);
      }
    );

    stream.on('data', (chunk) => decoder.push(chunk));
    stream.on('error', () => {});
    stream.on('close', () => {
      if (!boundSession || this.sessions.get(boundSession.sessionIdHex) !== boundSession) return;
      boundSession.standbyStreams.delete(stream);
      if (boundSession.previousStream === stream) {
        boundSession.previousStream = null;
      }
      if (boundSession.activeStream === stream) {
        // If new stream died BEFORE Guest sent SWITCH_FINALIZE, immediately roll back to previousStream!
        if (!this._rollbackPendingSwitch(boundSession)) {
          boundSession.activeStream = null;
        }
      }
      if (
        !boundSession.activeStream &&
        !boundSession.previousStream &&
        boundSession.standbyStreams.size === 0
      ) {
        this._scheduleSessionCleanup(boundSession);
      }
    });

    for (const c of initialChunks) decoder.push(c);
  }

  acceptStream(stream) {
    if (this.closed) {
      stream.destroy();
      return;
    }

    // TCP/TLS 443 relay streams (`TcpRelayDuplexStream`) always speak SSR2 (never PV4 0.2.4)
    const isTcpRelayStream = typeof stream.writeControl === 'function';
    if (!this.allowLegacyRaw || isTcpRelayStream) {
      this._acceptSsr2Stream(stream, []);
      return;
    }

    // PV4 mixed-version compatibility (`overlay/bridge.cjs:137`):
    // Legacy PV4 guests wait for a 2-byte zero-length greeting (`0x00 0x00`) from the host.
    // before emitting `PORT <u16>` and sending QUIC datagrams! Both M3.2 `FrameDecoder` and
    // `LegacyRawFrameDecoder` cleanly skip `0x00 0x00`, so all 4 version combinations work!
    try {
      if (!stream.destroyed) {
        stream.write(PV4_GREETING);
      }
    } catch {
      // ignore write errors on closing stream
    }

    // Auto-detect SSR2 or legacy PV4 raw `[u16 len][QUIC]` framing:
    // - SSR2 BIND_INIT has frameLen === 75 and REBIND has frameLen === 89.
    // - Any non-zero u16 length different from 75/89 dispatches legacy IMMEDIATELY (even 1B packets!).
    let peekBuf = Buffer.alloc(0);
    const onPeek = (chunk) => {
      peekBuf = peekBuf.length === 0 ? Buffer.from(chunk) : Buffer.concat([peekBuf, chunk]);
      while (peekBuf.length >= 2 && peekBuf.readUInt16BE(0) === 0) {
        peekBuf = peekBuf.subarray(2);
      }
      if (peekBuf.length < 2) return;

      const firstLen = peekBuf.readUInt16BE(0);
      if (firstLen !== BIND_INIT_FRAME_LEN && firstLen !== REBIND_FRAME_LEN) {
        stream.off('data', onPeek);
        this._acceptLegacyRawStream(stream, [peekBuf]);
        return;
      }

      if (peekBuf.length < 7) {
        if (
          peekBuf.length >= 3 &&
          peekBuf[2] !== FRAME_TYPE.BIND_INIT &&
          peekBuf[2] !== FRAME_TYPE.REBIND
        ) {
          stream.off('data', onPeek);
          this._acceptLegacyRawStream(stream, [peekBuf]);
        }
        return;
      }

      stream.off('data', onPeek);
      const isSsr2 =
        (peekBuf[2] === FRAME_TYPE.BIND_INIT || peekBuf[2] === FRAME_TYPE.REBIND) &&
        peekBuf.subarray(3, 7).equals(MAGIC);
      if (isSsr2) {
        this._acceptSsr2Stream(stream, [peekBuf]);
      } else {
        this._acceptLegacyRawStream(stream, [peekBuf]);
      }
    };
    stream.on('data', onPeek);
    stream.on('error', () => {});
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    for (const udp of this._legacySockets) {
      this.stats.activeUdpSockets = Math.max(0, this.stats.activeUdpSockets - 1);
      try { udp.close(); } catch {}
    }
    this._legacySockets.clear();
    for (const session of this.sessions.values()) {
      this._clearSessionCleanupTimer(session);
      this._clearFinalizeTimer(session);
      this._clearPrevDrainTimer(session);
      if (session.activeStream && !session.activeStream.destroyed) {
        session.activeStream.destroy();
      }
      if (session.previousStream && !session.previousStream.destroyed) {
        session.previousStream.destroy();
      }
      for (const s of session.standbyStreams) {
        if (!s.destroyed) s.destroy();
      }
      session.standbyStreams.clear();
      if (!session.udpClosed) {
        session.udpClosed = true;
        this.stats.activeUdpSockets = Math.max(0, this.stats.activeUdpSockets - 1);
        try {
          session.udp.close();
        } catch {
          // ignore
        }
      }
    }
    this.sessions.clear();
  }
}

module.exports = {
  MAX_DATAGRAM_BYTES,
  PV4_GREETING,
  FRAME_TYPE,
  TRANSPORT_KIND,
  BIND_STATUS,
  ReplaySeqGuard,
  computeBindAuthTag,
  buildCtrlNonce,
  encodeBindInitFrame,
  decodeBindInitBody,
  encodeBindChallengeAckFrame,
  decodeBindChallengeAckBody,
  encodeRebindFrame,
  decodeRebindBody,
  encodeBindAckAuthFrame,
  decodeBindAckAuthBody,
  encodeSwitchCommitFrame,
  decodeSwitchCommitBody,
  encodeSwitchCommitAckFrame,
  decodeSwitchCommitAckBody,
  encodeSwitchFinalizeFrame,
  decodeSwitchFinalizeBody,
  encodeStateSyncFrame,
  decodeStateSyncBody,
  encodeStateSyncAckFrame,
  decodeStateSyncAckBody,
  encodeDataFrame,
  encodeLegacyRawFrame,
  FrameDecoder,
  LegacyRawFrameDecoder,
  GuestTunnelMux,
  HostTunnelMux,
};
