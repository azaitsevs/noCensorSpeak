'use strict';

const fs = require('node:fs');

const TRANSPORT_POLICIES = new Set(['auto', 'force-relay', 'tcp-only']);
const PARTICIPANT_MODES = new Set(['off', 'auto', 'on']);
const NAT_TYPES = new Set(['open', 'cone', 'symmetric', 'blocked', 'unknown']);
const IPV6_STATES = new Set(['supported', 'unsupported', 'unknown']);
const REACH_STATES = new Set(['reachable', 'unreachable', 'unknown']);

const HEX_32_RE = /^[0-9a-fA-F]{64}$/;
const NAME_RE = /^[a-zA-Z0-9._ -]+$/;
const HOST_PORT_RE = /^(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+):([1-9][0-9]{0,4})$/;

const DEFAULTS = Object.freeze({
  version: 1,
  transportPolicy: 'auto',
  dhtBootstrap: [],
  participantRelay: 'off',
  relayStartDelayMs: 3500,
  directTimeoutMs: 18000,
  relayTimeoutMs: 10000,
  retryCount: 2,
  upgradeIntervalMs: 45000,
  voiceMaxLatencyMs: 150,
  probeTimeoutMs: 2500,
  totalConnectBudgetMs: 32000,
  capabilities: {
    natType: 'unknown',
    ipv6: 'unknown',
    udpPortReachable: 'unknown',
    tcp443Reachable: 'unknown',
  },
  externalRelays: [],
});

function isValidHostPort(value) {
  if (typeof value !== 'string' || value.length < 3 || value.length > 261) return false;
  const match = HOST_PORT_RE.exec(value);
  if (!match) return false;
  const port = Number(match[2]);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function checkIntRange(obj, field, min, max, errors) {
  const v = obj[field];
  if (typeof v !== 'number' || !Number.isInteger(v) || v < min || v > max) {
    errors.push(`${field}: expected integer in [${min}, ${max}]`);
  }
}

function validateNetworkProfile(raw) {
  const errors = [];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { valid: false, errors: ['root: expected JSON object'], profile: null };
  }

  const allowedRootKeys = new Set([
    'version',
    'transportPolicy',
    'dhtBootstrap',
    'participantRelay',
    'relayStartDelayMs',
    'directTimeoutMs',
    'relayTimeoutMs',
    'retryCount',
    'upgradeIntervalMs',
    'voiceMaxLatencyMs',
    'probeTimeoutMs',
    'totalConnectBudgetMs',
    'capabilities',
    'externalRelays',
  ]);

  for (const key of Object.keys(raw)) {
    if (!allowedRootKeys.has(key)) {
      errors.push(`root: unknown property "${key}"`);
    }
  }

  if (raw.version !== 1) errors.push('version: must equal 1');
  if (!TRANSPORT_POLICIES.has(raw.transportPolicy)) {
    errors.push('transportPolicy: must be auto, force-relay, or tcp-only');
  }
  if (!PARTICIPANT_MODES.has(raw.participantRelay)) {
    errors.push('participantRelay: must be off, auto, or on');
  }

  if (!Array.isArray(raw.dhtBootstrap)) {
    errors.push('dhtBootstrap: expected array of host:port');
  } else {
    raw.dhtBootstrap.forEach((entry, idx) => {
      if (!isValidHostPort(entry)) {
        errors.push(`dhtBootstrap[${idx}]: invalid host:port`);
      }
    });
  }

  checkIntRange(raw, 'relayStartDelayMs', 3000, 60000, errors);
  checkIntRange(raw, 'directTimeoutMs', 5000, 120000, errors);
  checkIntRange(raw, 'relayTimeoutMs', 3500, 60000, errors);
  checkIntRange(raw, 'retryCount', 0, 10, errors);
  checkIntRange(raw, 'upgradeIntervalMs', 10000, 600000, errors);
  checkIntRange(raw, 'voiceMaxLatencyMs', 40, 500, errors);

  if (raw.probeTimeoutMs !== undefined && raw.probeTimeoutMs !== null) {
    checkIntRange(raw, 'probeTimeoutMs', 1000, 15000, errors);
  }
  if (raw.totalConnectBudgetMs !== undefined && raw.totalConnectBudgetMs !== null) {
    checkIntRange(raw, 'totalConnectBudgetMs', 10000, 120000, errors);
  }

  if (
    typeof raw.directTimeoutMs === 'number' &&
    typeof raw.relayStartDelayMs === 'number' &&
    raw.directTimeoutMs <= raw.relayStartDelayMs
  ) {
    errors.push('directTimeoutMs: must be strictly greater than relayStartDelayMs');
  }

  const caps = raw.capabilities ?? DEFAULTS.capabilities;
  if (!caps || typeof caps !== 'object' || Array.isArray(caps)) {
    errors.push('capabilities: expected object');
  } else {
    const allowedCapKeys = new Set(['natType', 'ipv6', 'udpPortReachable', 'tcp443Reachable']);
    for (const k of Object.keys(caps)) {
      if (!allowedCapKeys.has(k)) errors.push(`capabilities: unknown property "${k}"`);
    }
    if (caps.natType !== undefined && caps.natType !== null && !NAT_TYPES.has(caps.natType)) {
      errors.push('capabilities.natType: invalid value');
    }
    if (caps.ipv6 !== undefined && caps.ipv6 !== null && !IPV6_STATES.has(caps.ipv6)) {
      errors.push('capabilities.ipv6: invalid value');
    }
    if (
      caps.udpPortReachable !== undefined &&
      caps.udpPortReachable !== null &&
      !REACH_STATES.has(caps.udpPortReachable)
    ) {
      errors.push('capabilities.udpPortReachable: invalid value');
    }
    if (
      caps.tcp443Reachable !== undefined &&
      caps.tcp443Reachable !== null &&
      !REACH_STATES.has(caps.tcp443Reachable)
    ) {
      errors.push('capabilities.tcp443Reachable: invalid value');
    }
  }

  const seenNames = new Set();
  if (!Array.isArray(raw.externalRelays)) {
    errors.push('externalRelays: expected array');
  } else {
    if (raw.externalRelays.length > 32) {
      errors.push('externalRelays: max 32 entries');
    }
    const allowedRelayKeys = new Set([
      'name',
      'publicKey',
      'tcpEndpoint',
      'token',
      'priority',
      'tlsPinSha256',
      'enabled',
    ]);
    raw.externalRelays.forEach((item, idx) => {
      const prefix = `externalRelays[${idx}]`;
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        errors.push(`${prefix}: expected object`);
        return;
      }
      for (const k of Object.keys(item)) {
        if (!allowedRelayKeys.has(k)) errors.push(`${prefix}: unknown property "${k}"`);
      }
      if (
        typeof item.name !== 'string' ||
        item.name.length < 1 ||
        item.name.length > 64 ||
        !NAME_RE.test(item.name)
      ) {
        errors.push(`${prefix}.name: invalid relay name`);
      } else {
        const lowerName = item.name.toLowerCase();
        if (seenNames.has(lowerName)) {
          errors.push(`${prefix}.name: duplicate relay name "${item.name}"`);
        }
        seenNames.add(lowerName);
      }

      if (
        typeof item.priority !== 'number' ||
        !Number.isInteger(item.priority) ||
        item.priority < 0 ||
        item.priority > 1000
      ) {
        errors.push(`${prefix}.priority: expected integer in [0, 1000]`);
      }

      const hasPublicKey = item.publicKey !== undefined && item.publicKey !== null;
      const hasTcpEndpoint = item.tcpEndpoint !== undefined && item.tcpEndpoint !== null;
      if (hasPublicKey && (typeof item.publicKey !== 'string' || !HEX_32_RE.test(item.publicKey))) {
        errors.push(`${prefix}.publicKey: expected 64 hex chars`);
      }
      if (hasTcpEndpoint && !isValidHostPort(item.tcpEndpoint)) {
        errors.push(`${prefix}.tcpEndpoint: invalid host:port`);
      }
      if (!hasPublicKey && !hasTcpEndpoint) {
        errors.push(`${prefix}: must specify at least one of publicKey or tcpEndpoint`);
      }
      if (
        item.token !== undefined &&
        item.token !== null &&
        (typeof item.token !== 'string' || item.token.length > 512)
      ) {
        errors.push(`${prefix}.token: expected string up to 512 chars`);
      }
      if (
        item.tlsPinSha256 !== undefined &&
        item.tlsPinSha256 !== null &&
        (typeof item.tlsPinSha256 !== 'string' || !HEX_32_RE.test(item.tlsPinSha256))
      ) {
        errors.push(`${prefix}.tlsPinSha256: expected 64 hex chars`);
      }
      if (item.enabled !== undefined && item.enabled !== null && typeof item.enabled !== 'boolean') {
        errors.push(`${prefix}.enabled: expected boolean`);
      }
    });
  }

  if (errors.length > 0) {
    return { valid: false, errors, profile: null };
  }

  const normalized = {
    version: 1,
    transportPolicy: raw.transportPolicy,
    dhtBootstrap: [...raw.dhtBootstrap],
    participantRelay: raw.participantRelay,
    relayStartDelayMs: raw.relayStartDelayMs,
    directTimeoutMs: raw.directTimeoutMs,
    relayTimeoutMs: raw.relayTimeoutMs,
    retryCount: raw.retryCount,
    upgradeIntervalMs: raw.upgradeIntervalMs,
    voiceMaxLatencyMs: raw.voiceMaxLatencyMs,
    probeTimeoutMs: raw.probeTimeoutMs ?? DEFAULTS.probeTimeoutMs,
    totalConnectBudgetMs: raw.totalConnectBudgetMs ?? DEFAULTS.totalConnectBudgetMs,
    capabilities: {
      natType: caps.natType ?? 'unknown',
      ipv6: caps.ipv6 ?? 'unknown',
      udpPortReachable: caps.udpPortReachable ?? 'unknown',
      tcp443Reachable: caps.tcp443Reachable ?? 'unknown',
    },
    externalRelays: raw.externalRelays.map((r) => ({
      name: r.name,
      publicKey: r.publicKey ? r.publicKey.toLowerCase() : null,
      tcpEndpoint: r.tcpEndpoint ? r.tcpEndpoint.toLowerCase() : null,
      token: r.token ?? null,
      priority: r.priority,
      tlsPinSha256: r.tlsPinSha256 ? r.tlsPinSha256.toLowerCase() : null,
      enabled: r.enabled !== false,
    })),
  };

  return { valid: true, errors: [], profile: normalized };
}

function loadAndValidateProfile(filePath) {
  const text = fs.readFileSync(filePath, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    return { valid: false, errors: [`json: ${err.message}`], profile: null };
  }
  return validateNetworkProfile(parsed);
}

if (require.main === module) {
  const target = process.argv[2];
  if (!target) {
    console.error('Usage: node config/validate-profile.cjs <path-to-network-profile.json>');
    process.exit(2);
  }
  const res = loadAndValidateProfile(target);
  if (!res.valid) {
    console.error(`INVALID ${target}:`);
    for (const e of res.errors) console.error(`  - ${e}`);
    process.exit(1);
  }
  console.log(`VALID ${target} (policy=${res.profile.transportPolicy}, externalRelays=${res.profile.externalRelays.length})`);
}

module.exports = {
  DEFAULTS,
  isValidHostPort,
  validateNetworkProfile,
  loadAndValidateProfile,
};
