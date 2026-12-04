'use strict';

const HEX_32_RE = /^[0-9a-fA-F]{64}$/;

function normalizeHexKey(key) {
  if (Buffer.isBuffer(key) || key instanceof Uint8Array) {
    if (key.length !== 32) return null;
    return Buffer.from(key).toString('hex').toLowerCase();
  }
  if (typeof key === 'string' && HEX_32_RE.test(key)) {
    return key.toLowerCase();
  }
  return null;
}

function normalizeEndpoint(endpoint) {
  if (typeof endpoint !== 'string') return null;
  const trimmed = endpoint.trim().toLowerCase();
  return trimmed.length >= 3 ? trimmed : null;
}

/**
 * Builds the strict relayThrough publicKey allowlist for either host or guest.
 * Disabled local externalRelays entries (enabled === false) are NEVER included.
 * Participant relay keys are only included when participantRelay !== 'off' AND isReconnect === true.
 */
function buildRelayAllowlist({
  inviteRelays = [],
  profile = null,
  participantRelays = [],
  isReconnect = false,
} = {}) {
  const allowed = new Set();

  for (const relay of inviteRelays) {
    if (!relay) continue;
    const keyHex = normalizeHexKey(relay.publicKey);
    if (keyHex) allowed.add(keyHex);
  }

  if (profile && Array.isArray(profile.externalRelays)) {
    for (const relay of profile.externalRelays) {
      if (!relay || relay.enabled === false) continue;
      const keyHex = normalizeHexKey(relay.publicKey);
      if (keyHex) allowed.add(keyHex);
    }
  }

  const allowParticipant =
    profile && profile.participantRelay && profile.participantRelay !== 'off' && isReconnect;

  if (allowParticipant) {
    for (const relay of participantRelays) {
      if (!relay) continue;
      const keyHex = normalizeHexKey(relay.publicKey);
      if (keyHex) allowed.add(keyHex);
    }
  }

  return allowed;
}

/**
 * Finds the SINGLE trusted local externalRelays entry matching a target TCP endpoint
 * (and publicKey if configured on that local entry).
 *
 * Security invariant: BOTH the TLS verification policy (`tlsPinSha256` vs CA+SNI) AND
 * the right to send a permanent local `token` MUST originate from this exact same local record.
 * An invite's `tlsPinSha256` must NEVER downgrade or override a local entry's CA+SNI policy!
 */
function findTrustedLocalTcpEntry(profile, { tcpEndpoint, publicKey = null } = {}) {
  if (!profile || !Array.isArray(profile.externalRelays)) {
    return null;
  }
  const normEndpoint = normalizeEndpoint(tcpEndpoint);
  if (!normEndpoint) return null;
  const normKey = publicKey ? normalizeHexKey(publicKey) : null;

  for (const entry of profile.externalRelays) {
    if (!entry || entry.enabled === false) continue;
    const entryEndpoint = normalizeEndpoint(entry.tcpEndpoint);
    if (!entryEndpoint || entryEndpoint !== normEndpoint) continue;

    // If local entry specifies a publicKey, candidate publicKey MUST match exactly.
    const entryKey = entry.publicKey ? normalizeHexKey(entry.publicKey) : null;
    if (entryKey && (!normKey || entryKey !== normKey)) continue;

    return {
      alias: entry.name,
      tcpEndpoint: entryEndpoint,
      publicKey: entryKey,
      token: entry.token || null,
      tlsPinSha256: entry.tlsPinSha256 ? normalizeHexKey(entry.tlsPinSha256) : null,
      tlsPolicy: entry.tlsPinSha256 ? 'pin' : 'ca_sni',
    };
  }
  return null;
}

/**
 * Resolves whether a local externalRelay auth token is allowed to be sent to targetEndpoint.
 * Prevents redirecting a local token to an untrusted endpoint via matching name or publicKey in an invite.
 */
function resolveBoundTcpToken(profile, { tcpEndpoint, publicKey = null, tlsVerified = false } = {}) {
  if (!tlsVerified) {
    return null;
  }
  const entry = findTrustedLocalTcpEntry(profile, { tcpEndpoint, publicKey });
  if (!entry || !entry.token) {
    return null;
  }
  return {
    token: entry.token,
    tlsPinSha256: entry.tlsPinSha256,
    tlsPolicy: entry.tlsPolicy,
    alias: entry.alias,
  };
}

/**
 * Finds local UDP blind-relay token for a given relay publicKey (strictly enabled !== false).
 * Ensures an invite relay that ALSO exists in local externalRelays keeps access to local credentials.
 */
function resolveLocalUdpToken(profile, publicKey) {
  if (!profile || !Array.isArray(profile.externalRelays)) return null;
  const normKey = normalizeHexKey(publicKey);
  if (!normKey) return null;
  for (const entry of profile.externalRelays) {
    if (!entry || entry.enabled === false) continue;
    if (!entry.token) continue;
    const entryKey = normalizeHexKey(entry.publicKey);
    if (entryKey && entryKey === normKey) {
      return entry.token;
    }
  }
  return null;
}

/**
 * Validates an incoming HyperDHT noisePayload.relayThrough object against the strict allowlist.
 * Throws Error('RELAY_NOT_ALLOWED') if key is absent from allowlist or malformed.
 */
function assertRelayThroughAllowed(payload, allowedRelayKeys) {
  if (!payload || !payload.relayThrough) return;

  const rt = payload.relayThrough;
  if (rt.version !== 1) {
    const err = new Error('RELAY_NOT_ALLOWED: unsupported relayThrough version');
    err.code = 'RELAY_NOT_ALLOWED';
    throw err;
  }

  const keyHex = normalizeHexKey(rt.publicKey);
  if (!keyHex || !rt.token || rt.token.length !== 32) {
    const err = new Error('RELAY_NOT_ALLOWED: malformed relayThrough payload');
    err.code = 'RELAY_NOT_ALLOWED';
    throw err;
  }

  if (!(allowedRelayKeys instanceof Set) || !allowedRelayKeys.has(keyHex)) {
    const err = new Error('RELAY_NOT_ALLOWED');
    err.code = 'RELAY_NOT_ALLOWED';
    throw err;
  }
}

/**
 * Drop-in replacement for directHandshake(NoiseWrap, keyPair, remoteKey, authenticated)
 * in overlay/bridge.cjs:49-58.
 * Enforces strict allowlist validation on incoming payload.relayThrough for both host and guest.
 */
function createAllowlistedHandshake(NoiseWrap, allowedRelayKeys, opts = {}) {
  const onRelayRejected = typeof opts.onRelayRejected === 'function' ? opts.onRelayRejected : null;
  const onRelayAccepted = typeof opts.onRelayAccepted === 'function' ? opts.onRelayAccepted : null;

  return function allowlistedHandshake(keyPair, remotePublicKey) {
    const wrap = new NoiseWrap(keyPair, remotePublicKey);
    const origRecv = wrap.recv.bind(wrap);

    wrap.recv = function recvWithAllowlist(buf) {
      const payload = origRecv(buf);
      try {
        assertRelayThroughAllowed(payload, allowedRelayKeys);
        if (payload && payload.relayThrough && onRelayAccepted) {
          onRelayAccepted({ version: payload.relayThrough.version });
        }
      } catch (err) {
        if (onRelayRejected) {
          onRelayRejected({ reason: err.code || 'RELAY_NOT_ALLOWED' });
        }
        throw err;
      }
      return payload;
    };

    return wrap;
  };
}

module.exports = {
  normalizeHexKey,
  normalizeEndpoint,
  buildRelayAllowlist,
  findTrustedLocalTcpEntry,
  resolveBoundTcpToken,
  resolveLocalUdpToken,
  assertRelayThroughAllowed,
  createAllowlistedHandshake,
};
