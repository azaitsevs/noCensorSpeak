'use strict';

const PV5_PREFIX = 'PV5:';
const PV5_VERSION = 5;
const PV5_MAX_BINARY_BYTES = 512;
const PV5_MAX_STRING_CHARS = 688;
const PV5_MAX_RELAYS = 4;

const NAT_TO_CODE = Object.freeze({
  unknown: 0,
  open: 1,
  cone: 2,
  symmetric: 3,
  blocked: 4,
});
const CODE_TO_NAT = ['unknown', 'open', 'cone', 'symmetric', 'blocked'];

const IPV6_TO_CODE = Object.freeze({ unknown: 0, supported: 1, unsupported: 2 });
const CODE_TO_IPV6 = ['unknown', 'supported', 'unsupported'];

const REACH_TO_CODE = Object.freeze({ unknown: 0, reachable: 1, unreachable: 2 });
const CODE_TO_REACH = ['unknown', 'reachable', 'unreachable'];

function parseIpv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) throw new Error('Invalid IPv4');
  const out = Buffer.allocUnsafe(4);
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) throw new Error('Invalid IPv4 octet');
    out[i] = n;
  }
  return out;
}

function formatIpv4(buf) {
  return `${buf[0]}.${buf[1]}.${buf[2]}.${buf[3]}`;
}

function encodeCapabilities(caps = {}) {
  const nat = NAT_TO_CODE[caps.natType ?? 'unknown'] ?? 0;
  const ipv6 = IPV6_TO_CODE[caps.ipv6 ?? 'unknown'] ?? 0;
  const udp = REACH_TO_CODE[caps.udpPortReachable ?? 'unknown'] ?? 0;
  const tcp = REACH_TO_CODE[caps.tcp443Reachable ?? 'unknown'] ?? 0;
  return (nat & 0x07) | ((ipv6 & 0x03) << 3) | ((udp & 0x03) << 5) | ((tcp & 0x03) << 7);
}

function decodeCapabilities(bits) {
  const natCode = bits & 0x07;
  const ipv6Code = (bits >> 3) & 0x03;
  const udpCode = (bits >> 5) & 0x03;
  const tcpCode = (bits >> 7) & 0x03;
  return {
    natType: CODE_TO_NAT[natCode] ?? 'unknown',
    ipv6: CODE_TO_IPV6[ipv6Code] ?? 'unknown',
    udpPortReachable: CODE_TO_REACH[udpCode] ?? 'unknown',
    tcp443Reachable: CODE_TO_REACH[tcpCode] ?? 'unknown',
  };
}

function encodePv5Binary(invite) {
  const isIpv6 = Boolean(invite.localIpv6Bytes);
  const ipBuf = isIpv6 ? Buffer.from(invite.localIpv6Bytes) : parseIpv4(invite.localIpv4);
  if (isIpv6 && ipBuf.length !== 16) throw new Error('IPv6 must be 16 bytes');
  if (!Number.isInteger(invite.localPort) || invite.localPort < 1 || invite.localPort > 65535) {
    throw new Error('Invalid localPort');
  }

  const roomId = Buffer.from(invite.roomId);
  const joinSecret = Buffer.from(invite.joinSecret);
  const certFingerprint = Buffer.from(invite.certFingerprint);
  const hostDhtPublicKey = Buffer.from(invite.hostDhtPublicKey);
  if (roomId.length !== 16) throw new Error('roomId must be 16 bytes');
  if (joinSecret.length !== 32) throw new Error('joinSecret must be 32 bytes');
  if (certFingerprint.length !== 32) throw new Error('certFingerprint must be 32 bytes');
  if (hostDhtPublicKey.length !== 32) throw new Error('hostDhtPublicKey must be 32 bytes');

  const relays = invite.relays || [];
  if (relays.length > PV5_MAX_RELAYS) throw new Error('Too many relay hints');

  const guestTicket = invite.guestTicket ? Buffer.from(invite.guestTicket) : null;
  let guestTicketRelayIndex = null;
  if (guestTicket) {
    if (guestTicket.length < 1 || guestTicket.length > 96) {
      throw new Error('guestTicket length must be 1..96');
    }
    guestTicketRelayIndex =
      invite.guestTicketRelayIndex === undefined || invite.guestTicketRelayIndex === null
        ? 0
        : invite.guestTicketRelayIndex;
    if (
      !Number.isInteger(guestTicketRelayIndex) ||
      guestTicketRelayIndex < 0 ||
      guestTicketRelayIndex >= relays.length
    ) {
      throw new Error('guestTicketRelayIndex must point to an existing relay hint');
    }
  }

  let flags = 0;
  if (isIpv6) flags |= 0x01;
  if (guestTicket) flags |= 0x02;

  const chunks = [];
  const header = Buffer.alloc(2);
  header[0] = PV5_VERSION;
  header[1] = flags;
  chunks.push(header, ipBuf);

  const portBuf = Buffer.alloc(2);
  portBuf.writeUInt16BE(invite.localPort, 0);
  chunks.push(portBuf, roomId, joinSecret, certFingerprint, hostDhtPublicKey);

  const capBuf = Buffer.alloc(3);
  capBuf.writeUInt16BE(encodeCapabilities(invite.capabilities), 0);
  capBuf[2] = relays.length;
  chunks.push(capBuf);

  const toBuf32 = (val) => {
    if (!val) return null;
    if (Buffer.isBuffer(val)) return val;
    if (typeof val === 'string' && /^[0-9a-fA-F]{64}$/.test(val)) return Buffer.from(val, 'hex');
    return Buffer.from(val);
  };

  for (const r of relays) {
    let hintFlags = 0;
    const pk = toBuf32(r.publicKey);
    const ep = r.tcpEndpoint ? Buffer.from(r.tcpEndpoint, 'utf8') : null;
    const pin = toBuf32(r.tlsPinSha256);

    if (pk) {
      if (pk.length !== 32) throw new Error('relay publicKey must be 32 bytes');
      hintFlags |= 0x01;
    }
    if (ep) {
      if (ep.length < 3 || ep.length > 128) throw new Error('relay tcpEndpoint length 3..128');
      hintFlags |= 0x02;
    }
    if (pin) {
      if (pin.length !== 32) throw new Error('relay tlsPinSha256 must be 32 bytes');
      hintFlags |= 0x04;
    }
    if (r.isHostRole) hintFlags |= 0x08;

    chunks.push(Buffer.from([hintFlags]));
    if (pk) chunks.push(pk);
    if (ep) chunks.push(Buffer.from([ep.length]), ep);
    if (pin) chunks.push(pin);
  }

  if (guestTicket) {
    chunks.push(Buffer.from([guestTicketRelayIndex, guestTicket.length]), guestTicket);
  }

  const out = Buffer.concat(chunks);
  if (out.length > PV5_MAX_BINARY_BYTES) {
    throw new Error(`PV5 binary exceeds ${PV5_MAX_BINARY_BYTES} bytes`);
  }
  return out;
}

function decodePv5Binary(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 123 || buf.length > PV5_MAX_BINARY_BYTES) {
    throw new Error('Invalid PV5 binary length');
  }
  let off = 0;
  const version = buf[off++];
  if (version !== PV5_VERSION) throw new Error('Invalid PV5 version');

  const flags = buf[off++];
  if ((flags & 0x80) !== 0) throw new Error('Unsupported critical PV5 flag');

  const isIpv6 = (flags & 0x01) !== 0;
  const hasGuestTicket = (flags & 0x02) !== 0;

  let localIpv4 = null;
  let localIpv6Bytes = null;
  if (isIpv6) {
    if (off + 16 > buf.length) throw new Error('Truncated IPv6');
    localIpv6Bytes = Buffer.from(buf.subarray(off, off + 16));
    off += 16;
  } else {
    localIpv4 = formatIpv4(buf.subarray(off, off + 4));
    off += 4;
  }

  const localPort = buf.readUInt16BE(off);
  off += 2;

  const needFixed = 16 + 32 + 32 + 32 + 2 + 1;
  if (off + needFixed > buf.length) throw new Error('Truncated PV5 fixed fields');

  const roomId = Buffer.from(buf.subarray(off, off + 16));
  off += 16;
  const joinSecret = Buffer.from(buf.subarray(off, off + 32));
  off += 32;
  const certFingerprint = Buffer.from(buf.subarray(off, off + 32));
  off += 32;
  const hostDhtPublicKey = Buffer.from(buf.subarray(off, off + 32));
  off += 32;

  const capBits = buf.readUInt16BE(off);
  off += 2;
  const capabilities = decodeCapabilities(capBits);

  const relayCount = buf[off++];
  if (relayCount > PV5_MAX_RELAYS) throw new Error('PV5 relayCount exceeds 4');

  const relays = [];
  for (let i = 0; i < relayCount; i++) {
    if (off >= buf.length) throw new Error('Truncated PV5 relay hint');
    const hintFlags = buf[off++];
    if ((hintFlags & 0x80) !== 0) throw new Error('Unsupported critical relay hint flag');

    let publicKey = null;
    let tcpEndpoint = null;
    let tlsPinSha256 = null;
    const isHostRole = (hintFlags & 0x08) !== 0;

    if ((hintFlags & 0x01) !== 0) {
      if (off + 32 > buf.length) throw new Error('Truncated relay publicKey');
      publicKey = Buffer.from(buf.subarray(off, off + 32));
      off += 32;
    }
    if ((hintFlags & 0x02) !== 0) {
      if (off >= buf.length) throw new Error('Truncated relay tcpEndpoint len');
      const epLen = buf[off++];
      if (epLen < 3 || epLen > 128 || off + epLen > buf.length) {
        throw new Error('Invalid relay tcpEndpoint');
      }
      tcpEndpoint = buf.subarray(off, off + epLen).toString('utf8');
      off += epLen;
    }
    if ((hintFlags & 0x04) !== 0) {
      if (off + 32 > buf.length) throw new Error('Truncated relay tlsPinSha256');
      tlsPinSha256 = Buffer.from(buf.subarray(off, off + 32));
      off += 32;
    }

    relays.push({ publicKey, tcpEndpoint, tlsPinSha256, isHostRole });
  }

  let guestTicket = null;
  let guestTicketRelayIndex = null;
  if (hasGuestTicket) {
    if (off + 2 > buf.length) throw new Error('Truncated guestTicket header');
    guestTicketRelayIndex = buf[off++];
    if (guestTicketRelayIndex >= relays.length) {
      throw new Error('guestTicketRelayIndex out of range');
    }
    const tLen = buf[off++];
    if (tLen < 1 || tLen > 96 || off + tLen > buf.length) {
      throw new Error('Invalid guestTicket length');
    }
    guestTicket = Buffer.from(buf.subarray(off, off + tLen));
    off += tLen;
    // Bind ticket directly onto its issuing relay hint ONLY (never to other relays)
    relays[guestTicketRelayIndex].guestTicket = guestTicket;
  }

  if (off !== buf.length) {
    throw new Error('Trailing garbage bytes in PV5');
  }

  return {
    version,
    localIpv4,
    localIpv6Bytes,
    localPort,
    roomId,
    joinSecret,
    certFingerprint,
    hostDhtPublicKey,
    capabilities,
    relays,
    guestTicket,
    guestTicketRelayIndex,
  };
}

function encodePv5String(invite) {
  const bin = encodePv5Binary(invite);
  const str = PV5_PREFIX + bin.toString('base64url');
  if (str.length > PV5_MAX_STRING_CHARS) {
    throw new Error(`PV5 string exceeds ${PV5_MAX_STRING_CHARS} chars`);
  }
  return str;
}

function decodePv5String(str) {
  if (typeof str !== 'string' || !str.startsWith(PV5_PREFIX) || str.length > PV5_MAX_STRING_CHARS) {
    throw new Error('Invalid PV5 string format or length');
  }
  const b64 = str.slice(PV5_PREFIX.length);
  if (!/^[A-Za-z0-9_-]+$/.test(b64)) {
    throw new Error('Invalid Base64URL characters in PV5');
  }
  return decodePv5Binary(Buffer.from(b64, 'base64url'));
}

module.exports = {
  PV5_PREFIX,
  PV5_VERSION,
  PV5_MAX_BINARY_BYTES,
  PV5_MAX_STRING_CHARS,
  PV5_MAX_RELAYS,
  encodeCapabilities,
  decodeCapabilities,
  encodePv5Binary,
  decodePv5Binary,
  encodePv5String,
  decodePv5String,
};
