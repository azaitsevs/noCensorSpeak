'use strict';

const EventEmitter = require('node:events');
const { normalizeHexKey, normalizeEndpoint, resolveLocalUdpToken } = require('./allowlist.cjs');
const { DEFAULTS } = require('../config/validate-profile.cjs');

const ROUTE_STATUS = Object.freeze({
  DIRECT_CONNECTING: 'DIRECT_CONNECTING',
  RELAY_CONNECTING: 'RELAY_CONNECTING',
  CONNECTED_DIRECT: 'CONNECTED_DIRECT',
  CONNECTED_RELAY_PEER: 'CONNECTED_RELAY_PEER',
  CONNECTED_RELAY_EXTERNAL: 'CONNECTED_RELAY_EXTERNAL',
  UPGRADING: 'UPGRADING',
  ERR_NO_ROUTE: 'ERR_NO_ROUTE',
  ERR_RELAY_AUTH: 'ERR_RELAY_AUTH',
  ERR_RELAY_LIMIT: 'ERR_RELAY_LIMIT',
});

const IPC_V1_MAX_LINE_BYTES = 68;
const IPC_V2_MAX_LINE_BYTES = 256;

const SECRET_PATTERNS = [
  /[0-9a-fA-F]{64}/g, // 32-byte hex keys / fingerprints / hashes
  /PV[1-5]:?[A-Za-z0-9_-]{20,}/g, // invite strings
];

/**
 * Sanitizes any log line so keys, tokens, secrets, and invite strings NEVER appear in logs.
 */
function sanitizeLogText(text, explicitSecrets = []) {
  let out = String(text);
  for (const secret of explicitSecrets) {
    if (typeof secret === 'string' && secret.length >= 4) {
      out = out.split(secret).join('[REDACTED]');
    }
  }
  for (const re of SECRET_PATTERNS) {
    out = out.replace(re, '[REDACTED]');
  }
  return out.replace(/[\r\n]+/g, ' ').trim();
}

/**
 * Formats an IPC stdout line respecting v1 (<=68B legacy) or v2 (<=256B extended) limits.
 */
function formatIpcLine(ipcVersion, line, explicitSecrets = []) {
  const safe = sanitizeLogText(line, explicitSecrets);
  const limit = ipcVersion >= 2 ? IPC_V2_MAX_LINE_BYTES : IPC_V1_MAX_LINE_BYTES;
  const buf = Buffer.from(safe, 'utf8');
  if (buf.length <= limit) return safe;
  return buf.subarray(0, limit).toString('utf8');
}

function destroyHandleSafe(handle) {
  if (!handle) return;
  try {
    if (typeof handle.destroy === 'function') handle.destroy();
    else if (handle.stream && typeof handle.stream.destroy === 'function') handle.stream.destroy();
  } catch {
    // ignore cleanup errors
  }
}

/**
 * Builds the ordered, deduplicated relay candidate list:
 * 1. Relays from invite (PV5) in invite order.
 *    If `inviteGuestTicket` + `inviteGuestTicketRelayIndex` are supplied, the ticket is
 *    strictly attached ONLY to `inviteRelays[inviteGuestTicketRelayIndex]` (never to other relays!).
 * 2. Active (enabled !== false) externalRelays from profile sorted by ascending priority.
 * 3. Participant relays ONLY if participantRelay !== 'off' AND isReconnect === true.
 */
function buildRelayCandidates({
  inviteRelays = [],
  inviteGuestTicket = null,
  inviteGuestTicketRelayIndex = null,
  profile = DEFAULTS,
  participantRelays = [],
  isReconnect = false,
} = {}) {
  const candidates = [];
  const seen = new Set();

  const pushUnique = (cand) => {
    const keyPart = cand.publicKey || '';
    const tcpPart = cand.tcpEndpoint || '';
    if (!keyPart && !tcpPart) return;
    const dedupId = `${keyPart}|${tcpPart}`;
    if (seen.has(dedupId)) return;
    seen.add(dedupId);
    candidates.push(cand);
  };

  // 1. Invite relays (preserve order; attach guestTicket strictly to its bound relay index)
  inviteRelays.forEach((r, idx) => {
    if (!r) return;
    let boundTicket = null;
    if (r.guestTicket) {
      boundTicket = r.guestTicket;
    } else if (
      inviteGuestTicket &&
      Number.isInteger(inviteGuestTicketRelayIndex) &&
      idx === inviteGuestTicketRelayIndex
    ) {
      boundTicket = inviteGuestTicket;
    }

    const normPublicKey = normalizeHexKey(r.publicKey);
    const localUdpToken = normPublicKey ? resolveLocalUdpToken(profile, normPublicKey) : null;

    pushUnique({
      source: r.isHostRole ? 'host' : 'invite',
      kind: r.isHostRole ? 'peer' : 'external',
      alias: `invite-${idx}`,
      publicKey: normPublicKey,
      tcpEndpoint: normalizeEndpoint(r.tcpEndpoint),
      tlsPinSha256: normalizeHexKey(r.tlsPinSha256),
      guestTicket: boundTicket,
      // Local UDP token merged for blind-relay auth; TCP token is ALWAYS resolved independently
      // via findTrustedLocalTcpEntry + resolveBoundTcpToken after TLS verification!
      token: localUdpToken,
    });
  });

  // 2. Local externalRelays (strictly enabled !== false, sorted by ascending priority)
  const localActive = (profile.externalRelays || [])
    .map((r, originalIdx) => ({ r, originalIdx }))
    .filter(({ r }) => r && r.enabled !== false)
    .sort((a, b) => (a.r.priority - b.r.priority) || (a.originalIdx - b.originalIdx));

  for (const { r } of localActive) {
    pushUnique({
      source: 'config',
      kind: 'external',
      alias: r.name,
      publicKey: normalizeHexKey(r.publicKey),
      tcpEndpoint: normalizeEndpoint(r.tcpEndpoint),
      tlsPinSha256: normalizeHexKey(r.tlsPinSha256),
      guestTicket: null,
      token: r.token || null,
    });
  }

  // 3. Participant relays (ONLY for reconnects, when participantRelay !== 'off')
  if (profile.participantRelay !== 'off' && isReconnect) {
    participantRelays.forEach((r, idx) => {
      if (!r) return;
      pushUnique({
        source: 'participant',
        kind: 'peer',
        alias: `peer-${idx}`,
        publicKey: normalizeHexKey(r.publicKey),
        tcpEndpoint: normalizeEndpoint(r.tcpEndpoint),
        tlsPinSha256: null,
        guestTicket: null,
        token: null,
      });
    });
  }

  return candidates;
}

/**
 * Single-owner route selection & parallel racing controller.
 *
 * Key invariant (enforced strictly):
 * - Candidate callbacks (`connectDirect`, `connectRelayUdp`, `connectRelayTcp`) ONLY establish
 *   and return a ready transport handle WITHOUT changing active transport or sending SWITCH_COMMIT.
 * - ONLY `RouteController` decides which `attemptId` wins and invokes `commitRoute(handle, routeInfo)`
 *   exclusively (serialized!). Any losing, late, or cancelled candidate handle is destroyed immediately.
 * - Calling `stop()` or `cancelAttempt(attemptId)` aborts in-flight work and settles pending `connect()`
 *   immediately with `ERR_CANCELLED`.
 */
class RouteController extends EventEmitter {
  constructor({
    profile = DEFAULTS,
    inviteRelays = [],
    inviteGuestTicket = null,
    inviteGuestTicketRelayIndex = null,
    participantRelays = [],
    isReconnect = false,
    ipcVersion = 1,
    connectDirect,
    probeRelay = null,
    connectRelayUdp = null,
    connectRelayTcp = null,
    commitRoute = null,
    upgradeToDirect = null,
    logFn = null,
  }) {
    super();
    this.profile = { ...DEFAULTS, ...profile };
    this.ipcVersion = ipcVersion;
    this.candidates = buildRelayCandidates({
      inviteRelays,
      inviteGuestTicket,
      inviteGuestTicketRelayIndex,
      profile: this.profile,
      participantRelays,
      isReconnect,
    });
    this._connectDirect = connectDirect;
    this._probeRelay = probeRelay;
    this._connectRelayUdp = connectRelayUdp;
    this._connectRelayTcp = connectRelayTcp;
    this._commitRoute = commitRoute;
    this._upgradeToDirect = upgradeToDirect;
    this._logFn = logFn;

    this.status = null;
    this.statusHistory = [];
    this.activeRoute = null;
    this.roomJoined = false;
    this.startedAt = 0;
    this._stopped = false;
    this._timers = new Set();
    this._nextAttemptSeq = 1;
    this._inFlightAttempts = new Map(); // attemptId -> { abortController, kind }
    this._commitInFlight = false;
    this._commitQueue = Promise.resolve();
    this._pendingConnectReject = null;

    this._secrets = (this.profile.externalRelays || [])
      .map((r) => r && r.token)
      .filter(Boolean);
    if (inviteGuestTicket) {
      this._secrets.push(
        Buffer.isBuffer(inviteGuestTicket)
          ? inviteGuestTicket.toString('base64url')
          : String(inviteGuestTicket)
      );
    }
  }

  _allocAttemptId(prefix) {
    return `${prefix}${this._nextAttemptSeq++}`;
  }

  _registerAttempt(attemptId, kind) {
    const ac = new AbortController();
    this._inFlightAttempts.set(attemptId, { abortController: ac, kind });
    return ac;
  }

  _unregisterAttempt(attemptId) {
    this._inFlightAttempts.delete(attemptId);
  }

  cancelAttempt(attemptId) {
    const entry = this._inFlightAttempts.get(attemptId);
    if (!entry) return false;
    this._inFlightAttempts.delete(attemptId);
    entry.abortController.abort();
    return true;
  }

  _cancelAllAttempts(exceptAttemptId = null) {
    for (const [id, entry] of Array.from(this._inFlightAttempts.entries())) {
      if (id === exceptAttemptId) continue;
      this._inFlightAttempts.delete(id);
      entry.abortController.abort();
    }
  }

  _setTimer(fn, ms) {
    const t = setTimeout(() => {
      this._timers.delete(t);
      if (!this._stopped) fn();
    }, ms);
    this._timers.add(t);
    return t;
  }

  _clearTimers() {
    for (const t of this._timers) clearTimeout(t);
    this._timers.clear();
  }

  _emitStatus(status, meta = {}) {
    if (this._stopped) return;
    this.status = status;
    const elapsedMs = this.startedAt ? Date.now() - this.startedAt : 0;
    const record = {
      status,
      route: meta.route || 'none',
      candidate: meta.candidate ?? '-',
      attemptId: meta.attemptId ?? '-',
      elapsedMs,
    };
    this.statusHistory.push(record);
    this.emit('status', record);

    if (this._logFn) {
      const line = `route_status=${status} route=${record.route} cand=${record.candidate} id=${record.attemptId} elapsed_ms=${elapsedMs}`;
      this._logFn(sanitizeLogText(line, this._secrets));
    }
  }

  markRoomJoined() {
    this.roomJoined = true;
    this.emit('room-joined', { route: this.activeRoute });
  }

  async connect() {
    this.startedAt = Date.now();
    this._stopped = false;
    this.activeRoute = null;

    const budgetMs =
      this.ipcVersion >= 2
        ? this.profile.totalConnectBudgetMs
        : Math.min(this.profile.totalConnectBudgetMs, 22000);
    const deadlineMs = this.startedAt + budgetMs;
    const policy = this.profile.transportPolicy;

    let winner = null;
    let settled = false;
    let resolveWinner;
    let rejectWinner;
    const winnerPromise = new Promise((res, rej) => {
      resolveWinner = (val) => {
        if (settled) return;
        settled = true;
        this._pendingConnectReject = null;
        res(val);
      };
      rejectWinner = (err) => {
        if (settled) return;
        settled = true;
        this._pendingConnectReject = null;
        rej(err);
      };
      this._pendingConnectReject = rejectWinner;
    });

    let directDone = false;
    let relayDone = false;
    let lastRelayError = ROUTE_STATUS.ERR_NO_ROUTE;

    const maybeFailAll = () => {
      if (!winner && !this._stopped && !this._commitInFlight && directDone && relayDone) {
        this._emitStatus(lastRelayError, { route: 'none' });
        const err = new Error(lastRelayError);
        err.code = lastRelayError;
        rejectWinner(err);
      }
    };

    const serializeCommit = (fn) => {
      const next = this._commitQueue.then(fn, fn);
      this._commitQueue = next.catch(() => {});
      return next;
    };

    const onCandidateReady = (routeInfo) =>
      serializeCommit(async () => {
        if (this._stopped) {
          destroyHandleSafe(routeInfo.handle);
          return false;
        }

        // Case 1: No winner yet -> this candidate wins!
        if (!winner) {
          const remainingBudgetMs = Math.max(0, deadlineMs - Date.now());
          if (remainingBudgetMs < 200) {
            destroyHandleSafe(routeInfo.handle);
            maybeFailAll();
            return false;
          }
          routeInfo.remainingBudgetMs = remainingBudgetMs;

          this._commitInFlight = true;
          try {
            if (typeof this._commitRoute === 'function') {
              await this._commitRoute(routeInfo.handle, routeInfo);
            }
          } catch (err) {
            this._commitInFlight = false;
            destroyHandleSafe(routeInfo.handle);
            maybeFailAll();
            return false;
          }
          this._commitInFlight = false;

          if (this._stopped) {
            destroyHandleSafe(routeInfo.handle);
            return false;
          }

          // Only cancel competing attempts AFTER commit succeeds so a failed Direct commit
          // never strands or kills an active Relay fallback!
          if (routeInfo.routeType === 'direct') {
            this._cancelAllAttempts(routeInfo.attemptId);
          }

          winner = routeInfo;
          this.activeRoute = routeInfo;
          this._emitStatus(routeInfo.status, {
            route: routeInfo.routeType,
            candidate: routeInfo.candidate || '-',
            attemptId: routeInfo.attemptId,
          });
          resolveWinner(routeInfo);

          if (routeInfo.routeType !== 'direct' && policy === 'auto') {
            this._schedulePeriodicUpgrade();
          }
          return true;
        }

        // Case 2: Relay already won, and Direct succeeded later -> single-owner live upgrade!
        if (
          winner.routeType !== 'direct' &&
          routeInfo.routeType === 'direct' &&
          policy === 'auto'
        ) {
          await this._performUpgradeSerialized(routeInfo);
          return true;
        }

        // Case 3: Losing or late candidate (e.g., relay arriving after direct won) -> discard immediately!
        destroyHandleSafe(routeInfo.handle);
        return false;
      });

    // Branch A: Direct attempt at t = 0 (only in auto mode)
    if (policy === 'auto' && typeof this._connectDirect === 'function') {
      const directAttemptId = this._allocAttemptId('d');
      const directAc = this._registerAttempt(directAttemptId, 'direct');
      this._emitStatus(ROUTE_STATUS.DIRECT_CONNECTING, {
        route: 'direct',
        attemptId: directAttemptId,
      });
      const directBudget = Math.min(
        this.profile.directTimeoutMs,
        Math.max(1000, deadlineMs - Date.now())
      );

      Promise.resolve()
        .then(() =>
          this._connectDirect({
            attemptId: directAttemptId,
            timeoutMs: directBudget,
            signal: directAc.signal,
          })
        )
        .then(async (handle) => {
          this._unregisterAttempt(directAttemptId);
          directDone = true;
          if (this._stopped || directAc.signal.aborted) {
            destroyHandleSafe(handle);
            return;
          }
          if (handle) {
            await onCandidateReady({
              attemptId: directAttemptId,
              status: ROUTE_STATUS.CONNECTED_DIRECT,
              routeType: 'direct',
              candidate: 'direct',
              handle,
            });
          } else {
            maybeFailAll();
          }
        })
        .catch(() => {
          this._unregisterAttempt(directAttemptId);
          directDone = true;
          maybeFailAll();
        });
    } else {
      directDone = true;
    }

    // Branch B: Relay candidates (delayed by relayStartDelayMs in auto mode, immediate in force-relay/tcp-only)
    const startRelayBranch = async () => {
      if (this._stopped || (winner && winner.routeType === 'direct')) {
        relayDone = true;
        return;
      }

      if (this.candidates.length === 0) {
        relayDone = true;
        lastRelayError = ROUTE_STATUS.ERR_NO_ROUTE;
        maybeFailAll();
        return;
      }

      this._emitStatus(ROUTE_STATUS.RELAY_CONNECTING, { route: 'relay' });

      // Phase 1: UDP blind-relay candidates (skipped in tcp-only)
      // Reserve a bounded slice of totalConnectBudgetMs for TCP/TLS 443 when TCP candidates exist
      // so failing UDP candidates never starve the TCP fallback phase.
      const hasTcpCandidates =
        typeof this._connectRelayTcp === 'function' &&
        this.candidates.some((c) => Boolean(c.tcpEndpoint));
      const tcpReserveMs = hasTcpCandidates
        ? Math.min(
            this.profile.relayTimeoutMs,
            Math.max(4000, Math.min(8000, Math.floor(budgetMs / 4)))
          )
        : 0;

      if (policy !== 'tcp-only' && typeof this._connectRelayUdp === 'function') {
        for (let i = 0; i < this.candidates.length; i++) {
          if (this._stopped || winner) break;
          const cand = this.candidates[i];
          if (!cand.publicKey) continue;

          const remaining = deadlineMs - Date.now();
          const udpRemaining = remaining - tcpReserveMs;
          if (udpRemaining <= 500) break;

          if (typeof this._probeRelay === 'function') {
            const probeRes = await this._probeRelay(cand, {
              timeoutMs: Math.min(this.profile.probeTimeoutMs, udpRemaining),
            });
            if (this._stopped || winner) break;
            if (!probeRes.ok) {
              if (
                probeRes.code === ROUTE_STATUS.ERR_RELAY_AUTH ||
                probeRes.code === ROUTE_STATUS.ERR_RELAY_LIMIT
              ) {
                lastRelayError = probeRes.code;
              }
              continue;
            }
          }

          const maxAttempts = 1 + this.profile.retryCount;
          for (let attempt = 0; attempt < maxAttempts; attempt++) {
            if (this._stopped || winner) break;
            const rem = deadlineMs - Date.now();
            const udpRem = rem - tcpReserveMs;
            if (udpRem <= 500) break;

            const attemptId = this._allocAttemptId('r');
            const ac = this._registerAttempt(attemptId, 'relay_udp');
            try {
              const handle = await this._connectRelayUdp(cand, {
                attemptId,
                attempt,
                timeoutMs: Math.min(this.profile.relayTimeoutMs, udpRem),
                signal: ac.signal,
              });
              this._unregisterAttempt(attemptId);
              if (this._stopped || ac.signal.aborted) {
                destroyHandleSafe(handle);
                break;
              }
              if (handle) {
                const status =
                  cand.kind === 'peer'
                    ? ROUTE_STATUS.CONNECTED_RELAY_PEER
                    : ROUTE_STATUS.CONNECTED_RELAY_EXTERNAL;
                const accepted = await onCandidateReady({
                  attemptId,
                  status,
                  routeType: cand.kind === 'peer' ? 'relay_peer' : 'relay_external',
                  candidate: cand.alias,
                  handle,
                });
                if (accepted) {
                  relayDone = true;
                  return;
                }
              }
            } catch (err) {
              this._unregisterAttempt(attemptId);
              if (
                err &&
                (err.code === ROUTE_STATUS.ERR_RELAY_AUTH ||
                  err.code === ROUTE_STATUS.ERR_RELAY_LIMIT)
              ) {
                lastRelayError = err.code;
                break; // Do not retry auth failure with same token
              }
            }
          }
        }
      }

      // Phase 2: TCP/TLS 443 fallback candidates
      if (!winner && !this._stopped && typeof this._connectRelayTcp === 'function') {
        for (let i = 0; i < this.candidates.length; i++) {
          if (this._stopped || winner) break;
          const cand = this.candidates[i];
          if (!cand.tcpEndpoint) continue;

          const rem = deadlineMs - Date.now();
          if (rem <= 500) break;

          const attemptId = this._allocAttemptId('t');
          const ac = this._registerAttempt(attemptId, 'relay_tcp');
          try {
            const handle = await this._connectRelayTcp(cand, {
              attemptId,
              timeoutMs: Math.min(this.profile.relayTimeoutMs, rem),
              signal: ac.signal,
            });
            this._unregisterAttempt(attemptId);
            if (this._stopped || ac.signal.aborted) {
              destroyHandleSafe(handle);
              break;
            }
            if (handle) {
              const accepted = await onCandidateReady({
                attemptId,
                status: ROUTE_STATUS.CONNECTED_RELAY_EXTERNAL,
                routeType: 'tcp_443',
                candidate: cand.alias,
                handle,
              });
              if (accepted) {
                relayDone = true;
                return;
              }
            }
          } catch (err) {
            this._unregisterAttempt(attemptId);
            if (
              err &&
              (err.code === ROUTE_STATUS.ERR_RELAY_AUTH ||
                err.code === ROUTE_STATUS.ERR_RELAY_LIMIT)
            ) {
              lastRelayError = err.code;
            }
          }
        }
      }

      relayDone = true;
      maybeFailAll();
    };

    if (policy === 'auto') {
      this._setTimer(() => {
        void startRelayBranch();
      }, this.profile.relayStartDelayMs);
    } else {
      void startRelayBranch();
    }

    return winnerPromise;
  }

  async _performUpgradeSerialized(directRouteInfo) {
    if (this._stopped || !this.activeRoute || this.activeRoute.routeType === 'direct') {
      destroyHandleSafe(directRouteInfo.handle);
      return;
    }
    const prevRoute = this.activeRoute;
    this._emitStatus(ROUTE_STATUS.UPGRADING, {
      route: 'direct',
      candidate: 'direct',
      attemptId: directRouteInfo.attemptId,
    });
    try {
      if (typeof this._commitRoute === 'function') {
        await this._commitRoute(directRouteInfo.handle, directRouteInfo);
      } else if (typeof this._upgradeToDirect === 'function') {
        await this._upgradeToDirect(directRouteInfo.handle, prevRoute.handle);
      }
      if (this._stopped) {
        destroyHandleSafe(directRouteInfo.handle);
        return;
      }
      this.activeRoute = directRouteInfo;
      this._emitStatus(ROUTE_STATUS.CONNECTED_DIRECT, {
        route: 'direct',
        candidate: 'direct',
        attemptId: directRouteInfo.attemptId,
      });
    } catch {
      destroyHandleSafe(directRouteInfo.handle);
      this._emitStatus(prevRoute.status, {
        route: prevRoute.routeType,
        candidate: prevRoute.candidate,
        attemptId: prevRoute.attemptId,
      });
    }
  }

  _schedulePeriodicUpgrade() {
    if (this._stopped || this.profile.transportPolicy !== 'auto') return;
    this._setTimer(async () => {
      if (this._stopped || !this.activeRoute || this.activeRoute.routeType === 'direct') return;
      if (typeof this._connectDirect !== 'function') return;

      const attemptId = this._allocAttemptId('u');
      const ac = this._registerAttempt(attemptId, 'upgrade');
      try {
        const handle = await this._connectDirect({
          attemptId,
          timeoutMs: this.profile.directTimeoutMs,
          signal: ac.signal,
        });
        this._unregisterAttempt(attemptId);
        if (handle && !this._stopped && !ac.signal.aborted) {
          const next = this._commitQueue.then(() =>
            this._performUpgradeSerialized({
              attemptId,
              status: ROUTE_STATUS.CONNECTED_DIRECT,
              routeType: 'direct',
              candidate: 'direct',
              handle,
            })
          );
          this._commitQueue = next.catch(() => {});
          await next;
          return;
        }
        destroyHandleSafe(handle);
      } catch {
        this._unregisterAttempt(attemptId);
      }
      this._schedulePeriodicUpgrade();
    }, this.profile.upgradeIntervalMs);
  }

  stop() {
    if (this._stopped) return;
    this._stopped = true;
    this._clearTimers();
    this._cancelAllAttempts();
    if (this._pendingConnectReject) {
      const err = new Error('ERR_CANCELLED');
      err.code = 'ERR_CANCELLED';
      this._pendingConnectReject(err);
    }
  }
}

module.exports = {
  ROUTE_STATUS,
  IPC_V1_MAX_LINE_BYTES,
  IPC_V2_MAX_LINE_BYTES,
  sanitizeLogText,
  formatIpcLine,
  buildRelayCandidates,
  RouteController,
};
