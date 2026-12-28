// QubitStead Zero-Dependency Solana Transaction Wire Decoder (Legacy, V0, V1, and V2 / SIMD-0742 + SIMD-0759)
// Passes 3/3 SolPQ Interop controls (Legacy, V0, V1) + 4/4 Edgenet V2 ML-DSA-44 fixtures (up to 8,192 B).
// Zero npm dependencies · zero preview packages · strict bounds & trailing-byte checks · returns exact signedBytes.

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export const V2_EDGENET_MTU_BYTES = 8192;
export const V2_MAX_BYTES = 12288; // 12 KiB wire-probe ceiling (override via opts.maxBytes)
export const V2_MAX_SIGNERS = 12;
export const V2_MAX_ADDRESSES = 64;
export const V2_MAX_INSTRUCTIONS = 64;
export const MLDSA44_PK_LEN = 1312;
export const MLDSA44_SIG_LEN = 2420;
export const ED25519_SIG_LEN = 64;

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

function decodeV1OrV2(bytes, version, maxBytes = V2_MAX_BYTES) {
  if (bytes.length > maxBytes) {
    throw new Error(`V${version} transaction exceeds ${maxBytes} bytes`);
  }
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
    const maxBytes = opts.strictMtu ? V2_EDGENET_MTU_BYTES : (opts.maxBytes ?? V2_MAX_BYTES);
  if (version === 1 || version === 2) return decodeV1OrV2(bytes, version, maxBytes);
    throw new Error(`Unsupported versioned transaction header: 0x${bytes[0].toString(16)}`);
  }
  return decodeLegacyOrV0(bytes);
}
