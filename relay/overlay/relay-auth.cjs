'use strict';

const crypto = require('node:crypto');
const EventEmitter = require('node:events');
const Protomux = require('protomux');
const c = require('compact-encoding');
const b4a = require('b4a');
const { messages: blindRelayMessages } = require('blind-relay');

const AUTH_PROTOCOL = 'nocensorspeak-relay-auth/1';
const BLIND_RELAY_PROTOCOL = 'blind-relay';

const AUTH_STATUS = Object.freeze({
  OK: 0,
  ERR_RELAY_AUTH: 1,
  ERR_RELAY_LIMIT: 2,
});

const authReqEncoding = {
  preencode(state, m) {
    c.uint.preencode(state, m.version);
    c.string.preencode(state, m.token);
  },
  encode(state, m) {
    c.uint.encode(state, m.version);
    c.string.encode(state, m.token);
  },
  decode(state) {
    return {
      version: c.uint.decode(state),
      token: c.string.decode(state),
    };
  },
};

const authResEncoding = {
  preencode(state, m) {
    c.uint.preencode(state, m.status);
    c.uint.preencode(state, m.leaseTtlMs);
  },
  encode(state, m) {
    c.uint.encode(state, m.status);
    c.uint.encode(state, m.leaseTtlMs);
  },
  decode(state) {
    return {
      status: c.uint.decode(state),
      leaseTtlMs: c.uint.decode(state),
    };
  },
};

function hashSha256(bufOrStr) {
  return crypto.createHash('sha256').update(bufOrStr).digest();
}

function timingSafeTokenMatch(token, allowedTokenHashes) {
  if (typeof token !== 'string' || token.length === 0) return false;
  const candidate = hashSha256(Buffer.from(token, 'utf8'));
  let matched = false;
  for (const expected of allowedTokenHashes) {
    if (expected.length === candidate.length && crypto.timingSafeEqual(expected, candidate)) {
      matched = true;
    }
  }
  return matched;
}

/**
 * Client-side probe + pre-auth over nocensorspeak-relay-auth/1 using dht.defaultKeyPair
 * (the exact identity hyperdht@6.36.0 uses for relayThrough sockets).
 */
async function probeAndAuthenticateRelay(
  dht, relayPublicKeyBuf, { token = '', timeoutMs = 2500, signal } = {}
) {
  const startedAt = Date.now();
  const aborted = { ok: false, code: 'ERR_NO_ROUTE', reason: 'aborted' };
  if (signal?.aborted) return { ...aborted, rttMs: 0 };
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      if (!socket.destroyed) {
        try {
          if (result.ok) socket.end();
          else socket.destroy();
        } catch {
          socket.destroy();
        }
      }
      resolve({ ...result, rttMs: Date.now() - startedAt });
    };

    const onAbort = () => finish(aborted);
    const socket = dht.connect(relayPublicKeyBuf);
    const timer = setTimeout(() => {
      finish({ ok: false, code: 'ERR_NO_ROUTE', reason: 'probe_timeout' });
    }, timeoutMs);
    signal?.addEventListener('abort', onAbort, { once: true });

    socket.on('error', () => {
      finish({ ok: false, code: 'ERR_NO_ROUTE', reason: 'socket_error' });
    });
    socket.once('close', () => {
      finish({ ok: false, code: 'ERR_NO_ROUTE', reason: 'socket_closed' });
    });

    socket.once('open', () => {
      if (settled) return;
      const mux = Protomux.from(socket);
      const channel = mux.createChannel({
        protocol: AUTH_PROTOCOL,
        onclose() {
          finish({ ok: false, code: 'ERR_NO_ROUTE', reason: 'auth_channel_closed' });
        },
      });
      const reqMsg = channel.addMessage({ encoding: authReqEncoding });
      channel.addMessage({
        encoding: authResEncoding,
        onmessage(res) {
          if (res.status === AUTH_STATUS.OK) {
            finish({ ok: true, code: 'OK', leaseTtlMs: res.leaseTtlMs });
          } else if (res.status === AUTH_STATUS.ERR_RELAY_AUTH) {
            finish({ ok: false, code: 'ERR_RELAY_AUTH', reason: 'invalid_token' });
          } else if (res.status === AUTH_STATUS.ERR_RELAY_LIMIT) {
            finish({ ok: false, code: 'ERR_RELAY_LIMIT', reason: 'limit_exceeded' });
          } else {
            finish({ ok: false, code: 'ERR_NO_ROUTE', reason: 'unknown_status' });
          }
        },
      });
      channel.open();
      reqMsg.send({ version: 1, token: token || '' });
    });
  });
}

/**
 * Wire-compatible blind-relay@1.6.1 server with PRE-ACTIVATION authorization,
 * lease expiration, one-time pairing token anti-replay, and connection/pair limits.
 */
class BlindRelayGateServer extends EventEmitter {
  constructor(dht, opts = {}) {
    super();
    this.dht = dht;
    this.authRequired = opts.authRequired !== false;
    this.allowedTokenHashes = (opts.authTokens || [])
      .filter((t) => typeof t === 'string' && t.length > 0)
      .map((t) => hashSha256(Buffer.from(t, 'utf8')));
    this.leaseTtlMs = opts.leaseTtlMs || 120000;
    this.maxPairs = opts.maxPairs || 256;
    this.maxPendingPairs = opts.maxPendingPairs || 128;
    this.maxSessionsPerIp = opts.maxSessionsPerIp || 32;
    this.maxPairsPerLease = opts.maxPairsPerLease || 16;
    this.pairTimeoutMs = opts.pairTimeoutMs || 15000;
    this.unauthResponderGraceMs = opts.unauthResponderGraceMs || 3000;
    this.consumedTokenTtlMs = opts.consumedTokenTtlMs || this.pairTimeoutMs * 2;
    this.maxPairDurationMs = opts.maxPairDurationMs || 3600000;

    this._leases = new Map(); // peerPubKeyHex -> { expiresAtMs, pairsUsed }
    this._pending = new Map(); // tokenHashHex -> { initiator, responder, authorizedByLease, timer }
    this._activePairs = new Map(); // tokenHashHex -> { streamA, streamB, timer }
    this._consumedTokens = new Map(); // tokenHashHex -> expiresAtMs
    this._sessionsByIp = new Map(); // ip -> count
    this._sockets = new Set();

    this.stats = {
      authAccepted: 0,
      authRejected: 0,
      limitRejected: 0,
      preActivationRejected: 0,
      replayRejected: 0,
      pairsActivated: 0,
      pairsActive: 0,
      bytesRelayed: 0,
    };
    this._completedBytesRelayed = 0;

    this._cleanupInterval = setInterval(() => this._sweepExpired(), 5000);
    this._cleanupInterval.unref();
  }

  _sweepExpired() {
    const now = Date.now();
    for (const [k, lease] of this._leases) {
      if (now >= lease.expiresAtMs) this._leases.delete(k);
    }
    for (const [k, exp] of this._consumedTokens) {
      if (now >= exp) this._consumedTokens.delete(k);
    }
  }

  _hasValidLease(peerKeyHex) {
    const lease = this._leases.get(peerKeyHex);
    if (!lease) return null;
    if (Date.now() >= lease.expiresAtMs) {
      this._leases.delete(peerKeyHex);
      return null;
    }
    return lease;
  }

  _markTokenConsumed(tokenHashHex) {
    this._consumedTokens.set(tokenHashHex, Date.now() + this.consumedTokenTtlMs);
  }

  _pairBytes(active) {
    const aTx = Number(active.streamA && active.streamA.bytesTransmitted) || 0;
    const bTx = Number(active.streamB && active.streamB.bytesTransmitted) || 0;
    const aRx = Number(active.streamA && active.streamA.bytesReceived) || 0;
    const bRx = Number(active.streamB && active.streamB.bytesReceived) || 0;
    return Math.max(aTx + bTx, aRx + bRx);
  }

  getStats() {
    let activeBytes = 0;
    for (const active of this._activePairs.values()) {
      activeBytes += this._pairBytes(active);
    }
    const total = this._completedBytesRelayed + activeBytes;
    this.stats.bytesRelayed = total;
    return {
      ...this.stats,
      bytesRelayed: total,
    };
  }

  _destroyPair(tokenHashHex) {
    const active = this._activePairs.get(tokenHashHex);
    if (!active) return;
    this._completedBytesRelayed += this._pairBytes(active);
    this._activePairs.delete(tokenHashHex);
    this.stats.pairsActive = this._activePairs.size;
    this.stats.bytesRelayed = this._completedBytesRelayed;
    clearTimeout(active.timer);
    if (active.streamA && !active.streamA.destroyed) active.streamA.destroy();
    if (active.streamB && !active.streamB.destroyed) active.streamB.destroy();
  }

  acceptSocket(socket) {
    const remoteIp =
      (socket.rawStream && socket.rawStream.remoteHost) || 'unknown';
    const ipCount = (this._sessionsByIp.get(remoteIp) || 0) + 1;
    this._sessionsByIp.set(remoteIp, ipCount);
    this._sockets.add(socket);

    const peerKeyHex = b4a.toString(socket.remotePublicKey, 'hex').toLowerCase();
    const mux = Protomux.from(socket);

    socket.setKeepAlive(5000);
    socket.on('error', () => {});
    socket.on('close', () => {
      this._sockets.delete(socket);
      const next = (this._sessionsByIp.get(remoteIp) || 1) - 1;
      if (next <= 0) this._sessionsByIp.delete(remoteIp);
      else this._sessionsByIp.set(remoteIp, next);
    });

    // Channel 1: nocensorspeak-relay-auth/1 (binds lease strictly to Noise-authenticated remotePublicKey)
    const authChan = mux.createChannel({ protocol: AUTH_PROTOCOL });
    let authResMsg;
    authChan.addMessage({
      encoding: authReqEncoding,
      onmessage: (req) => {
        if (
          this._activePairs.size >= this.maxPairs ||
          ipCount > this.maxSessionsPerIp
        ) {
          this.stats.limitRejected++;
          authResMsg.send({ status: AUTH_STATUS.ERR_RELAY_LIMIT, leaseTtlMs: 0 });
          return;
        }
        if (this.authRequired) {
          const ok = req.version === 1 && timingSafeTokenMatch(req.token, this.allowedTokenHashes);
          if (!ok) {
            this.stats.authRejected++;
            authResMsg.send({ status: AUTH_STATUS.ERR_RELAY_AUTH, leaseTtlMs: 0 });
            return;
          }
        }
        this._leases.set(peerKeyHex, {
          expiresAtMs: Date.now() + this.leaseTtlMs,
          pairsUsed: 0,
        });
        this.stats.authAccepted++;
        authResMsg.send({ status: AUTH_STATUS.OK, leaseTtlMs: this.leaseTtlMs });
      },
    });
    authResMsg = authChan.addMessage({ encoding: authResEncoding });
    authChan.open();

    // Channel 2: wire-compatible blind-relay Protomux channel with PRE-ACTIVATION gate
    const relayChan = mux.createChannel({
      protocol: BLIND_RELAY_PROTOCOL,
      id: socket.remotePublicKey,
      onclose: () => {
        // Clean up any pending pairings owned by this socket
        for (const [tokenHashHex, pending] of this._pending) {
          if (
            (pending.initiator && pending.initiator.socket === socket) ||
            (pending.responder && pending.responder.socket === socket)
          ) {
            clearTimeout(pending.timer);
            this._pending.delete(tokenHashHex);
            this._markTokenConsumed(tokenHashHex);
          }
        }
      },
    });

    let pairReplyMsg;
    pairReplyMsg = relayChan.addMessage({
      encoding: blindRelayMessages.pair,
      onmessage: (msg) => {
        this._handlePreActivationPair({
          socket,
          remoteIp,
          peerKeyHex,
          relayChan,
          pairReplyMsg,
          msg,
        });
      },
    });

    relayChan.addMessage({
      encoding: blindRelayMessages.unpair,
      onmessage: ({ token }) => {
        const tokenHashHex = hashSha256(token).toString('hex');
        const pending = this._pending.get(tokenHashHex);
        if (pending) {
          clearTimeout(pending.timer);
          this._pending.delete(tokenHashHex);
          this._markTokenConsumed(tokenHashHex);
        }
        this._destroyPair(tokenHashHex);
      },
    });

    relayChan.open();
  }

  /**
   * Synchronous PRE-ACTIVATION gate executed BEFORE creating UDX streams or calling relayTo().
   */
  _handlePreActivationPair({ socket, remoteIp, peerKeyHex, relayChan, pairReplyMsg, msg }) {
    const { isInitiator, token, id: remoteId } = msg;
    const tokenHashHex = hashSha256(token).toString('hex');
    this._sweepExpired();

    // Gate 1: Global & per-IP limits BEFORE allocating streams
    const ipCount = this._sessionsByIp.get(remoteIp) || 1;
    if (
      this._activePairs.size >= this.maxPairs ||
      this._pending.size >= this.maxPendingPairs ||
      ipCount > this.maxSessionsPerIp
    ) {
      this.stats.limitRejected++;
      this.stats.preActivationRejected++;
      this.emit('pre-activation-reject', { reason: 'ERR_RELAY_LIMIT' });
      relayChan.close();
      return;
    }

    // Gate 2: One-time pairing token anti-replay check
    if (this._consumedTokens.has(tokenHashHex) || this._activePairs.has(tokenHashHex)) {
      this.stats.replayRejected++;
      this.stats.preActivationRejected++;
      this.emit('pre-activation-reject', { reason: 'TOKEN_REPLAY' });
      relayChan.close();
      return;
    }

    const lease = this._hasValidLease(peerKeyHex);
    let pending = this._pending.get(tokenHashHex);

    // Gate 3: Initiator vs Responder authorization rules BEFORE stream activation.
    // Note: in hyperdht@6.36.0 the responder (host, isInitiator=false) typically connects
    // to the relay BEFORE the initiator (guest, isInitiator=true) because host triggers
    // _relayConnection() before returning the peerHandshake reply to guest.
    if (this.authRequired) {
      if (isInitiator) {
        const responderAuthorized = Boolean(pending && pending.authorizedByLease);
        if (!lease && !responderAuthorized) {
          // Neither initiator nor waiting responder has a valid lease -> reject BEFORE activation!
          if (pending) {
            clearTimeout(pending.timer);
            this._pending.delete(tokenHashHex);
            this._markTokenConsumed(tokenHashHex);
            if (pending.responder && pending.responder.relayChan) {
              pending.responder.relayChan.close();
            }
          }
          this.stats.authRejected++;
          this.stats.preActivationRejected++;
          this.emit('pre-activation-reject', { reason: 'ERR_RELAY_AUTH' });
          relayChan.close();
          return;
        }
        if (lease && lease.pairsUsed >= this.maxPairsPerLease) {
          this.stats.limitRejected++;
          this.stats.preActivationRejected++;
          this.emit('pre-activation-reject', { reason: 'ERR_RELAY_LIMIT' });
          relayChan.close();
          return;
        }
      } else {
        // Responder arrived: if initiator already arrived without a lease we would have rejected it.
        // If responder arrives first without its own lease, park it briefly (unauthResponderGraceMs)
        // WITHOUT allocating any UDX streams, waiting for an authorized initiator to match the 32B token.
        if (lease && lease.pairsUsed >= this.maxPairsPerLease) {
          this.stats.limitRejected++;
          this.stats.preActivationRejected++;
          this.emit('pre-activation-reject', { reason: 'ERR_RELAY_LIMIT' });
          relayChan.close();
          return;
        }
      }
    }

    if (!pending) {
      const waitMs =
        this.authRequired && !isInitiator && !lease
          ? this.unauthResponderGraceMs
          : this.pairTimeoutMs;
      const timer = setTimeout(() => {
        const expired = this._pending.get(tokenHashHex);
        if (expired) {
          this._pending.delete(tokenHashHex);
          this._markTokenConsumed(tokenHashHex);
          if (this.authRequired && !expired.authorizedByLease) {
            this.stats.authRejected++;
            this.stats.preActivationRejected++;
            this.emit('pre-activation-reject', { reason: 'ERR_RELAY_AUTH' });
            if (expired.responder && expired.responder.relayChan) {
              expired.responder.relayChan.close();
            }
          }
        }
      }, waitMs);
      timer.unref();
      pending = {
        token,
        initiator: null,
        responder: null,
        authorizedByLease: Boolean(lease) || !this.authRequired,
        timer,
      };
      this._pending.set(tokenHashHex, pending);
    } else if (lease) {
      pending.authorizedByLease = true;
    }

    const slot = isInitiator ? 'initiator' : 'responder';
    if (pending[slot]) {
      // Duplicate role for same pairing token -> reject before activation
      this.stats.preActivationRejected++;
      relayChan.close();
      return;
    }
    pending[slot] = { socket, remoteId, pairReplyMsg, relayChan, lease };

    if (!pending.initiator || !pending.responder) {
      return; // Waiting for peer (ZERO UDX streams created yet)
    }

    // Final synchronous pre-activation invariant: at least one side MUST hold an active lease
    if (this.authRequired && !pending.authorizedByLease) {
      clearTimeout(pending.timer);
      this._pending.delete(tokenHashHex);
      this._markTokenConsumed(tokenHashHex);
      this.stats.authRejected++;
      this.stats.preActivationRejected++;
      this.emit('pre-activation-reject', { reason: 'ERR_RELAY_AUTH' });
      pending.initiator.relayChan.close();
      pending.responder.relayChan.close();
      return;
    }

    // Both sides present and authorized -> consume token (one-time!) and activate streams
    clearTimeout(pending.timer);
    this._pending.delete(tokenHashHex);
    this._markTokenConsumed(tokenHashHex);

    if (pending.initiator.lease) pending.initiator.lease.pairsUsed++;
    else if (pending.responder.lease) pending.responder.lease.pairsUsed++;

    const initSide = pending.initiator;
    const respSide = pending.responder;

    const streamA = this.dht.createRawStream({
      framed: true,
      firewall(sock, port, host) {
        streamA.connect(sock, initSide.remoteId, port, host);
        return false;
      },
    });
    const streamB = this.dht.createRawStream({
      framed: true,
      firewall(sock, port, host) {
        streamB.connect(sock, respSide.remoteId, port, host);
        return false;
      },
    });

    const onClose = () => this._destroyPair(tokenHashHex);
    streamA.on('error', () => {}).on('close', onClose).relayTo(streamB);
    streamB.on('error', () => {}).on('close', onClose).relayTo(streamA);

    const maxDurTimer = setTimeout(onClose, this.maxPairDurationMs);
    maxDurTimer.unref();

    this._activePairs.set(tokenHashHex, { streamA, streamB, timer: maxDurTimer });
    this.stats.pairsActivated++;
    this.stats.pairsActive = this._activePairs.size;

    initSide.pairReplyMsg.send({
      isInitiator: true,
      token: pending.token,
      id: streamA.id,
      seq: 0,
    });
    respSide.pairReplyMsg.send({
      isInitiator: false,
      token: pending.token,
      id: streamB.id,
      seq: 0,
    });

    this.emit('pair-activated', { activePairs: this._activePairs.size });
  }

  close() {
    clearInterval(this._cleanupInterval);
    for (const pending of this._pending.values()) clearTimeout(pending.timer);
    this._pending.clear();
    for (const tokenHashHex of Array.from(this._activePairs.keys())) {
      this._destroyPair(tokenHashHex);
    }
    for (const sock of this._sockets) {
      if (!sock.destroyed) sock.destroy();
    }
    this._sockets.clear();
  }
}

module.exports = {
  AUTH_PROTOCOL,
  BLIND_RELAY_PROTOCOL,
  AUTH_STATUS,
  probeAndAuthenticateRelay,
  BlindRelayGateServer,
};
