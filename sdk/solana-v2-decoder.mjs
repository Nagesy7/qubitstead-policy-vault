// QubitStead Zero-Dependency Solana Transaction Wire Decoder and Encoder (Legacy, V0, V1, and V2 / SIMD-0742 + SIMD-0759)
// decodeSolanaTransaction reads all four formats; encodeSolanaTransaction writes them back byte for byte.
// Size limits: legacy/v0 1,232 B; v1/v2 8,192 B by default, or 12,288 B with { profile: "simd-0791" }.
// opts.maxBytes can only lower these limits.
// Zero npm dependencies · zero preview packages · strict bounds & trailing-byte checks · returns exact signedBytes.

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export const V2_EDGENET_MTU_BYTES = 8192;
export const V2_MAX_BYTES = 12288; // 12 KiB limit, only with { profile: "simd-0791" }
export const V2_MAX_SIGNERS = 12;
export const V2_MAX_ADDRESSES = 64;
export const V2_MAX_INSTRUCTIONS = 64;
export const MLDSA44_PK_LEN = 1312;
export const MLDSA44_SIG_LEN = 2420;
export const ED25519_SIG_LEN = 64;
export const LEGACY_PACKET_BYTES = 1232; // packet limit for legacy and v0

export function base58Encode(u8) {
  if (u8.length === 0) return "";
  let leadingZeros = 0;
  while (leadingZeros < u8.length && u8[leadingZeros] === 0) leadingZeros++;
  const digits = [];
  for (let i = leadingZeros; i < u8.length; i++) {
    let carry = u8[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = "1".repeat(leadingZeros);
  for (let i = digits.length - 1; i >= 0; i--) out += B58_ALPHABET[digits[i]];
  return out;
}


// Pure-JS synchronous SHA-256 (zero deps, browser + Node identical) for SIMD-0759 typed-signer address verification.
const SHA256_K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
]);
const TYPED_SIGNER_SEED = new TextEncoder().encode("typed-signer");
const PDA_MARKER = new TextEncoder().encode("ProgramDerivedAddress");
const ZERO_32 = new Uint8Array(32);

function sha256Sync(msg) {
  const len = msg.length;
  const bitLen = len * 8;
  const paddedLen = ((len + 9 + 63) & ~63);
  const buf = new Uint8Array(paddedLen);
  buf.set(msg);
  buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(paddedLen - 4, bitLen >>> 0, false);
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false); odv.setUint32(4, h1, false); odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false); odv.setUint32(20, h5, false); odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
  return out;
}

export function deriveMldsa44Address(publicKey, bump) {
  const pkHash = sha256Sync(publicKey);
  const buf = new Uint8Array(TYPED_SIGNER_SEED.length + 1 + 32 + 1 + 32 + PDA_MARKER.length);
  let o = 0;
  buf.set(TYPED_SIGNER_SEED, o); o += TYPED_SIGNER_SEED.length;
  buf[o++] = 1;
  buf.set(pkHash, o); o += 32;
  buf[o++] = bump & 0xff;
  buf.set(ZERO_32, o); o += 32;
  buf.set(PDA_MARKER, o);
  return sha256Sync(buf);
}

function readShortVec(bytes, off) {
  let len = 0;
  let shift = 0;
  let consumed = 0;
  while (true) {
    if (off + consumed >= bytes.length || consumed >= 3) throw new Error("Truncated or invalid shortvec");
    const b = bytes[off + consumed++];
    if (consumed === 3 && b > 3) throw new Error("short_u16 exceeds u16 max (65535)");
    len |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      if (consumed > 1 && b === 0) throw new Error("Non-canonical overlong short_u16");
      break;
    }
    shift += 7;
  }
  return { value: len, next: off + consumed };
}

function readU32LE(b, off) {
  if (off + 4 > b.length) throw new Error("Truncated u32");
  return (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0;
}

function readU16LE(b, off) {
  if (off + 2 > b.length) throw new Error("Truncated u16");
  return b[off] | (b[off + 1] << 8);
}

function decodeConfigValues(mask, bytes, off) {
  if ((mask & ~0x1f) !== 0) throw new Error(`Unknown V1/V2 config bit set: 0x${mask.toString(16)}`);
  if ((mask & 0x03) !== 0 && (mask & 0x03) !== 0x03) throw new Error("Only half of the priority fee config is set");
  const config = {};
  const names = [
    "priorityFeeMicroLamportsLow",
    "priorityFeeMicroLamportsHigh",
    "computeUnitLimit",
    "loadedAccountsDataSizeLimit",
    "heapSize",
  ];
  // Count set bits in 32-bit mask
  for (let bit = 0; bit < 32; bit++) {
    if ((mask >>> bit) & 1) {
      const val = readU32LE(bytes, off);
      off += 4;
      config[names[bit] || `flag_${bit}`] = val;
    }
  }
  if (config.heapSize !== undefined && config.heapSize % 1024 !== 0) {
    throw new Error(`Heap size ${config.heapSize} is not a multiple of 1024`);
  }
  return { config, next: off };
}

function tighten(limit, value, name) {
  if (value === undefined || value === null) return limit;
  if (!Number.isInteger(value) || value <= 0) throw new Error(`${name} must be a positive integer`);
  return Math.min(limit, value);
}

// Shared size rule for the decoder, encoder and size checks.
export function wireSizeLimit(version, opts = {}) {
  let limit = LEGACY_PACKET_BYTES;
  if (version === 1 || version === 2) {
    limit = opts.profile === "simd-0791" ? V2_MAX_BYTES : V2_EDGENET_MTU_BYTES;
    if (opts.strictMtu) limit = Math.min(limit, V2_EDGENET_MTU_BYTES);
  }
  return tighten(limit, opts.maxBytes, "maxBytes");
}

// The fixed 42-byte header of a v1 or v2 transaction.
function parseV1OrV2Header(bytes) {
  if (bytes.length < 42) throw new Error("Truncated V1/V2 header");

  const requiredSignatures = bytes[1];
  const readonlySigners = bytes[2];
  const readonlyNonSigners = bytes[3];
  const configMask = readU32LE(bytes, 4);
  const lifetime = bytes.slice(8, 40);
  const numInstructions = bytes[40];
  const numAddresses = bytes[41];

  if (requiredSignatures === 0 || requiredSignatures > V2_MAX_SIGNERS) {
    throw new Error(`Invalid requiredSignatures: ${requiredSignatures}`);
  }
  if (readonlySigners >= requiredSignatures) throw new Error("Fee payer cannot be read-only");
  if (numAddresses === 0 || numAddresses > V2_MAX_ADDRESSES || requiredSignatures > numAddresses) {
    throw new Error(`Invalid numAddresses: ${numAddresses}`);
  }
  if (readonlyNonSigners > numAddresses - requiredSignatures) {
    throw new Error("readonlyNonSigners exceeds non-signer addresses");
  }
  if (numInstructions > V2_MAX_INSTRUCTIONS) throw new Error(`Invalid numInstructions: ${numInstructions}`);
  if ((configMask & ~0x1f) !== 0) throw new Error(`Unknown V1/V2 config bit set: 0x${configMask.toString(16)}`);
  if ((configMask & 0x03) !== 0 && (configMask & 0x03) !== 0x03) throw new Error("Only half of the priority fee config is set");

  return { requiredSignatures, readonlySigners, readonlyNonSigners, configMask, lifetime, numInstructions, numAddresses };
}

/**
 * Wire version of a serialized transaction.
 * Legacy and v0 start with the shortvec signature count (high bit clear) and return "legacy".
 * 0x81 (v1) and 0x82 (v2) return 1 or 2 only when the v1/v2 header parses.
 * Any other high-bit prefix, or an invalid v1/v2 header, also returns "legacy"
 * so that the conservative 1,232 B limit applies.
 */
export function transactionWireVersion(rawBytes) {
  if (!rawBytes || rawBytes.length === 0) return "legacy";
  if (rawBytes[0] !== 0x81 && rawBytes[0] !== 0x82) return "legacy";
  try {
    parseV1OrV2Header(rawBytes);
  } catch {
    return "legacy";
  }
  return rawBytes[0] === 0x81 ? 1 : 2;
}

function decodeV1OrV2(bytes, version, maxBytes = V2_EDGENET_MTU_BYTES) {
  if (bytes.length > maxBytes) {
    throw new Error(`V${version} transaction exceeds ${maxBytes} bytes`);
  }
  const { requiredSignatures, readonlySigners, readonlyNonSigners, configMask, lifetime, numInstructions, numAddresses } = parseV1OrV2Header(bytes);

  let off = 42;
  if (off + numAddresses * 32 > bytes.length) throw new Error("Truncated static addresses");
  const addresses = [];
  const seen = new Set();
  for (let i = 0; i < numAddresses; i++) {
    const addr = bytes.slice(off, off + 32);
    const b58 = base58Encode(addr);
    if (seen.has(b58)) throw new Error("Duplicate static account address");
    seen.add(b58);
    addresses.push(b58);
    off += 32;
  }

  const cfg = decodeConfigValues(configMask, bytes, off);
  off = cfg.next;

  if (off + numInstructions * 4 > bytes.length) throw new Error("Truncated instruction headers");
  const ixHeaders = [];
  for (let i = 0; i < numInstructions; i++) {
    const programIndex = bytes[off];
    const numAccounts = bytes[off + 1];
    const dataLen = readU16LE(bytes, off + 2);
    if (programIndex === 0) throw new Error("Fee payer cannot be used as programId");
    if (programIndex >= numAddresses) throw new Error("Instruction programIndex out of range");
    ixHeaders.push({ programIndex, numAccounts, dataLen });
    off += 4;
  }

  const instructions = [];
  for (const h of ixHeaders) {
    if (off + h.numAccounts + h.dataLen > bytes.length) throw new Error("Truncated instruction payload");
    const accounts = [];
    for (let j = 0; j < h.numAccounts; j++) {
      const idx = bytes[off++];
      if (idx >= numAddresses) throw new Error("Instruction account index out of range");
      accounts.push(idx);
    }
    const data = bytes.slice(off, off + h.dataLen);
    off += h.dataLen;
    instructions.push({ programIndex: h.programIndex, programId: addresses[h.programIndex], accounts, data });
  }

  const signedBytes = bytes.slice(0, off);
  const signatures = [];
  if (version === 1) {
    if (off + requiredSignatures * ED25519_SIG_LEN !== bytes.length) {
      throw new Error("V1 signature section length mismatch");
    }
    for (let i = 0; i < requiredSignatures; i++) {
      const sig = bytes.slice(off, off + ED25519_SIG_LEN);
      off += ED25519_SIG_LEN;
      signatures.push({ scheme: "ed25519", signature: sig, signatureB58: base58Encode(sig) });
    }
  } else {
    for (let i = 0; i < requiredSignatures; i++) {
      if (off >= bytes.length) throw new Error("Truncated V2 signer scheme");
      const schemeByte = bytes[off++];
      if (schemeByte === 0x00) {
        if (off + ED25519_SIG_LEN > bytes.length) throw new Error("Truncated V2 Ed25519 signature");
        const sig = bytes.slice(off, off + ED25519_SIG_LEN);
        off += ED25519_SIG_LEN;
        signatures.push({ scheme: "ed25519", signature: sig, signatureB58: base58Encode(sig) });
      } else if (schemeByte === 0x01) {
        if (off + 1 + MLDSA44_PK_LEN + MLDSA44_SIG_LEN > bytes.length) {
          throw new Error("Truncated V2 ML-DSA-44 signature");
        }
        const bump = bytes[off++];
        const publicKey = bytes.slice(off, off + MLDSA44_PK_LEN);
        off += MLDSA44_PK_LEN;
        const signature = bytes.slice(off, off + MLDSA44_SIG_LEN);
        off += MLDSA44_SIG_LEN;
        const derivedAddr = base58Encode(deriveMldsa44Address(publicKey, bump));
        if (derivedAddr !== addresses[i]) {
          throw new Error(`ML-DSA-44 signer #${i} public key does not match address ${addresses[i]}`);
        }
        signatures.push({ scheme: "ml-dsa-44", bump, publicKey, signature });
      } else {
        throw new Error(`Unsupported V2 signer scheme: 0x${schemeByte.toString(16)}`);
      }
    }
  }

  if (off !== bytes.length) throw new Error(`Trailing bytes after transaction: ${bytes.length - off}`);

  return {
    format: version === 1 ? "v1" : "v2",
    version,
    wireBytes: bytes.length,
    header: { requiredSignatures, readonlySigners, readonlyNonSigners },
    configMask,
    config: cfg.config,
    recentBlockhash: base58Encode(lifetime),
    lifetimeBytes: lifetime,
    addresses,
    instructions,
    signatures,
    pqSigners: signatures.filter((s) => s.scheme === "ml-dsa-44").length,
    ed25519Signers: signatures.filter((s) => s.scheme === "ed25519").length,
    signedBytes,
  };
}

function decodeLegacyOrV0(bytes) {
  if (bytes.length > LEGACY_PACKET_BYTES) {
    throw new Error(`Legacy/V0 transaction exceeds ${LEGACY_PACKET_BYTES} bytes`);
  }
  let off = 0;
  const sigCount = readShortVec(bytes, off);
  off = sigCount.next;
  if (sigCount.value === 0 || off + sigCount.value * ED25519_SIG_LEN > bytes.length) {
    throw new Error("Invalid Legacy/V0 signature count");
  }
  const signatures = [];
  for (let i = 0; i < sigCount.value; i++) {
    const sig = bytes.slice(off, off + ED25519_SIG_LEN);
    off += ED25519_SIG_LEN;
    signatures.push({ scheme: "ed25519", signature: sig, signatureB58: base58Encode(sig) });
  }

  const msgStart = off;
  if (off >= bytes.length) throw new Error("Truncated Legacy/V0 message");
  let format = "legacy";
  let version = "legacy";
  if ((bytes[off] & 0x80) !== 0) {
    const v = bytes[off++] & 0x7f;
    if (v !== 0) throw new Error(`Unsupported versioned legacy prefix: v${v}`);
    format = "v0";
    version = 0;
  }

  if (off + 3 > bytes.length) throw new Error("Truncated message header");
  const requiredSignatures = bytes[off++];
  const readonlySigners = bytes[off++];
  const readonlyNonSigners = bytes[off++];

  const acctCount = readShortVec(bytes, off);
  off = acctCount.next;
  if (off + acctCount.value * 32 > bytes.length) throw new Error("Truncated static accounts");
  const addresses = [];
  for (let i = 0; i < acctCount.value; i++) {
    addresses.push(base58Encode(bytes.slice(off, off + 32)));
    off += 32;
  }

  if (off + 32 > bytes.length) throw new Error("Truncated blockhash");
  const recentBlockhash = base58Encode(bytes.slice(off, off + 32));
  off += 32;

  const ixCount = readShortVec(bytes, off);
  off = ixCount.next;
  const instructions = [];
  for (let i = 0; i < ixCount.value; i++) {
    if (off >= bytes.length) throw new Error("Truncated instruction");
    const programIndex = bytes[off++];
    const aCount = readShortVec(bytes, off);
    off = aCount.next;
    if (off + aCount.value > bytes.length) throw new Error("Truncated ix accounts");
    const accounts = Array.from(bytes.slice(off, off + aCount.value));
    off += aCount.value;
    const dCount = readShortVec(bytes, off);
    off = dCount.next;
    if (off + dCount.value > bytes.length) throw new Error("Truncated ix data");
    const data = bytes.slice(off, off + dCount.value);
    off += dCount.value;
    instructions.push({ programIndex, programId: addresses[programIndex] || `lookup#${programIndex}`, accounts, data });
  }

  const addressTableLookups = [];
  if (version === 0) {
    const altCount = readShortVec(bytes, off);
    off = altCount.next;
    for (let i = 0; i < altCount.value; i++) {
      if (off + 32 > bytes.length) throw new Error("Truncated ALT key");
      const accountKey = base58Encode(bytes.slice(off, off + 32));
      off += 32;
      const wCount = readShortVec(bytes, off);
      off = wCount.next;
      if (off + wCount.value > bytes.length) throw new Error("Truncated ALT writable");
      const writableIndexes = Array.from(bytes.slice(off, off + wCount.value));
      off += wCount.value;
      const rCount = readShortVec(bytes, off);
      off = rCount.next;
      if (off + rCount.value > bytes.length) throw new Error("Truncated ALT readonly");
      const readonlyIndexes = Array.from(bytes.slice(off, off + rCount.value));
      off += rCount.value;
      addressTableLookups.push({ accountKey, writableIndexes, readonlyIndexes });
    }
  }

  if (off !== bytes.length) throw new Error(`Trailing bytes after transaction: ${bytes.length - off}`);

  return {
    format,
    version,
    wireBytes: bytes.length,
    header: { requiredSignatures, readonlySigners, readonlyNonSigners },
    recentBlockhash,
    addresses,
    instructions,
    addressTableLookups,
    signatures,
    pqSigners: 0,
    ed25519Signers: signatures.length,
    signedBytes: bytes.slice(msgStart),
  };
}

export function decodeSolanaTransaction(input, opts = {}) {
  const bytes = input instanceof Uint8Array
    ? input
    : typeof input === "string"
      ? (typeof Buffer !== "undefined" ? new Uint8Array(Buffer.from(input, "base64")) : Uint8Array.from(atob(input), (c) => c.charCodeAt(0)))
      : null;
  if (!bytes || bytes.length === 0) throw new Error("Empty transaction wire");

  // V1 (0x81) and V2 (0x82) start with version prefix byte (high bit set)
  if ((bytes[0] & 0x80) !== 0) {
    const version = bytes[0] & 0x7f;
    if (version === 1 || version === 2) return decodeV1OrV2(bytes, version, wireSizeLimit(version, opts));
    throw new Error(`Unsupported versioned transaction header: 0x${bytes[0].toString(16)}`);
  }
  const limit = wireSizeLimit("legacy", opts);
  if (bytes.length > limit) throw new Error(`Legacy/V0 transaction exceeds ${limit} bytes`);
  return decodeLegacyOrV0(bytes);
}

function encodeShortVec(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) throw new Error("shortvec value out of range");
  const out = [];
  let n = value;
  for (;;) {
    const byte = n & 0x7f;
    n >>= 7;
    if (n === 0) {
      out.push(byte);
      break;
    }
    out.push(byte | 0x80);
  }
  return Uint8Array.from(out);
}

function concatBytes(parts) {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const part of parts) {
    out.set(part, off);
    off += part.length;
  }
  return out;
}

function signatureBytes(slot) {
  const sig = slot && slot.signature;
  if (!(sig instanceof Uint8Array)) throw new Error("Decoded signature slot is missing signature bytes");
  return sig;
}

/**
 * Re-serialise a transaction returned by decodeSolanaTransaction to its wire bytes.
 *
 * The decoder keeps the exact signed message bytes in `signedBytes`, so the writer
 * rebuilds the signature framing around them:
 * - legacy / v0: shortvec signature count, 64-byte Ed25519 signatures, message
 * - v1: message, then 64-byte Ed25519 signatures
 * - v2: message, then typed slots (0x00 + Ed25519 signature, or 0x01 + bump + ML-DSA-44 key + signature)
 *
 * Size limits match the decoder: legacy/v0 up to the 1,232 B packet limit, v1/v2 up to
 * 8,192 B by default (Edgenet), or 12,288 B with { profile: "simd-0791" }.
 */
export function encodeSolanaTransaction(decoded, opts = {}) {
  if (!decoded || typeof decoded !== "object") throw new Error("Expected a decoded transaction");
  if (!(decoded.signedBytes instanceof Uint8Array)) throw new Error("Decoded transaction is missing signedBytes");
  if (!Array.isArray(decoded.signatures) || decoded.signatures.length === 0) {
    throw new Error("Decoded transaction has no signatures");
  }
  const format = decoded.format;
  let out;
  if (format === "v2" || format === "v1") {
    const parts = [decoded.signedBytes];
    for (const slot of decoded.signatures) {
      const sig = signatureBytes(slot);
      if (format === "v1" && slot.scheme !== "ed25519") throw new Error("V1 signatures must be Ed25519");
      if (slot.scheme === "ed25519") {
        if (sig.length !== ED25519_SIG_LEN) throw new Error("Invalid Ed25519 signature length");
        if (format === "v2") parts.push(Uint8Array.of(0x00));
        parts.push(sig);
      } else if (slot.scheme === "ml-dsa-44") {
        if (!Number.isInteger(slot.bump) || slot.bump < 0 || slot.bump > 255) throw new Error("Invalid ML-DSA-44 bump");
        if (!(slot.publicKey instanceof Uint8Array) || slot.publicKey.length !== MLDSA44_PK_LEN) {
          throw new Error("Invalid ML-DSA-44 public key length");
        }
        if (sig.length !== MLDSA44_SIG_LEN) throw new Error("Invalid ML-DSA-44 signature length");
        parts.push(Uint8Array.of(0x01, slot.bump), slot.publicKey, sig);
      } else {
        throw new Error(`Unsupported signature scheme: ${slot.scheme}`);
      }
    }
    out = concatBytes(parts);
    const version = format === "v1" ? 1 : 2;
    if (transactionWireVersion(out) !== version) {
      throw new Error(`Encoded bytes do not have a valid ${format} header`);
    }
    const limit = wireSizeLimit(version, opts);
    if (out.length > limit) throw new Error(`${format === "v1" ? "V1" : "V2"} transaction exceeds ${limit} bytes`);
  } else if (format === "legacy" || format === "v0") {
    const sigs = decoded.signatures.map((slot) => {
      if (slot.scheme !== "ed25519") throw new Error("Legacy/V0 signatures must be Ed25519");
      const sig = signatureBytes(slot);
      if (sig.length !== ED25519_SIG_LEN) throw new Error("Invalid Ed25519 signature length");
      return sig;
    });
    out = concatBytes([encodeShortVec(sigs.length), ...sigs, decoded.signedBytes]);
    const limit = wireSizeLimit("legacy", opts);
    if (out.length > limit) throw new Error(`Legacy/V0 transaction exceeds ${limit} bytes`);
  } else {
    throw new Error(`Unsupported decoded transaction format: ${format}`);
  }
  return out;
}
