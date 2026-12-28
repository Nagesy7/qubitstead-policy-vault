/**
 * QubitStead Air-Gapped Cold Signer Core (Zero-Network, Zero-Server)
 * - Generates Falcon-512 keypairs (897 B pk + 32 B SHA-256 pkHash for Policy-Vault v3)
 * - Signs arbitrary unsigned Policy-Vault v3 payloads offline (666 B padded Falcon-512, 0x39 header)
 * - Self-verifies every signature locally before exporting a qs-cold-sig-v1 transfer envelope
 */

export const COLD_SIG_SCHEMA = 'qs-cold-sig-v1';
export const FALCON512_PK_LEN = 897;
export const FALCON512_SIG_LEN = 666;
export const FALCON512_HEADER = 0x39;

export function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

export function fromHex(hex) {
  if (typeof hex !== 'string') throw new Error('Hex input must be a string.');
  const clean = hex.trim().replace(/^0x/i, '');
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('Invalid hex string.');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function sha256Bytes(bytes, cryptoObj = globalThis.crypto) {
  return new Uint8Array(await cryptoObj.subtle.digest('SHA-256', bytes));
}

export function wipeBytes(bytes) {
  if (bytes instanceof Uint8Array) bytes.fill(0);
}

/**
 * Generate a fresh Falcon-512 keypair offline.
 */
export async function generateFalcon512ColdKey(falcon512padded, cryptoObj = globalThis.crypto) {
  if (!falcon512padded || typeof falcon512padded.keygen !== 'function') {
    throw new Error('falcon512padded implementation is required.');
  }
  const { publicKey, secretKey } = falcon512padded.keygen();
  if (publicKey.length !== FALCON512_PK_LEN) {
    throw new Error(`Unexpected Falcon-512 public key length: ${publicKey.length}`);
  }
  const pkHash = await sha256Bytes(publicKey, cryptoObj);
  return {
    publicKey,
    secretKey,
    pkHash,
    publicKeyHex: toHex(publicKey),
    pkHashHex: toHex(pkHash),
  };
}

/**
 * Parse and validate an unsigned offline signing request JSON or raw hex payload.
 */
export function parseUnsignedPayload(input) {
  const trimmed = String(input || '').trim();
  if (!trimmed) throw new Error('Unsigned payload is empty.');
  if (trimmed.startsWith('{')) {
    const obj = JSON.parse(trimmed);
    if (!obj.payloadHex || typeof obj.payloadHex !== 'string') {
      throw new Error('Unsigned request JSON must include payloadHex.');
    }
    const payloadBytes = fromHex(obj.payloadHex);
    return {
      payloadBytes,
      payloadHex: toHex(payloadBytes),
      summary: {
        programId: obj.programId || 'G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa',
        vault: obj.vault || '(unspecified)',
        action: obj.action || '(unspecified)',
        recipient: obj.recipient || '(unspecified)',
        lamports: obj.lamports != null ? String(obj.lamports) : '(unspecified)',
        nonce: obj.nonce != null ? String(obj.nonce) : '(unspecified)',
      },
    };
  }
  const payloadBytes = fromHex(trimmed);
  return {
    payloadBytes,
    payloadHex: toHex(payloadBytes),
    summary: {
      programId: 'G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa',
      vault: '(raw hex payload)',
      action: 'Raw Falcon-512 Sign',
      recipient: '(n/a)',
      lamports: '(n/a)',
      nonce: '(n/a)',
    },
  };
}

/**
 * Sign an unsigned payload offline and self-verify before returning the transfer envelope.
 */
export async function signPayloadOffline({
  payloadBytes,
  publicKey,
  secretKey,
  summary = {},
  falcon512padded,
  cryptoObj = globalThis.crypto,
}) {
  if (!(payloadBytes instanceof Uint8Array) || payloadBytes.length === 0) {
    throw new Error('payloadBytes must be non-empty.');
  }
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== FALCON512_PK_LEN) {
    throw new Error('publicKey must be 897 bytes.');
  }
  if (!(secretKey instanceof Uint8Array) || secretKey.length === 0) {
    throw new Error('secretKey is required.');
  }
  const signature = falcon512padded.sign(payloadBytes, secretKey);
  if (signature.length !== FALCON512_SIG_LEN || signature[0] !== FALCON512_HEADER) {
    throw new Error(`Invalid Falcon-512 padded signature shape (len=${signature.length}, hdr=0x${signature[0]?.toString(16)}).`);
  }
  const ok = falcon512padded.verify(signature, payloadBytes, publicKey);
  if (!ok) throw new Error('Offline self-verification failed (aborting export).');

  const [pkHash, payloadSha256] = await Promise.all([
    sha256Bytes(publicKey, cryptoObj),
    sha256Bytes(payloadBytes, cryptoObj),
  ]);

  return {
    schema: COLD_SIG_SCHEMA,
    scheme: 'falcon-512-padded-0x39',
    publicKeyHex: toHex(publicKey),
    pkHashHex: toHex(pkHash),
    payloadHex: toHex(payloadBytes),
    payloadSha256Hex: toHex(payloadSha256),
    signatureHex: toHex(signature),
    sigBytes: signature.length,
    summary,
    signedAtIso: new Date().toISOString(),
  };
}

/**
 * Independently verify a qs-cold-sig-v1 envelope offline.
 */
export async function verifyColdSigEnvelope(envelope, falcon512padded, cryptoObj = globalThis.crypto) {
  if (!envelope || envelope.schema !== COLD_SIG_SCHEMA) {
    return { valid: false, reason: `Unsupported schema (expected ${COLD_SIG_SCHEMA}).` };
  }
  try {
    const pk = fromHex(envelope.publicKeyHex);
    const payload = fromHex(envelope.payloadHex);
    const sig = fromHex(envelope.signatureHex);
    if (pk.length !== FALCON512_PK_LEN) return { valid: false, reason: 'Invalid public key length.' };
    if (sig.length !== FALCON512_SIG_LEN || sig[0] !== FALCON512_HEADER) {
      return { valid: false, reason: 'Invalid Falcon-512 666 B signature header.' };
    }
    const [pkHash, payloadHash] = await Promise.all([
      sha256Bytes(pk, cryptoObj),
      sha256Bytes(payload, cryptoObj),
    ]);
    if (envelope.pkHashHex && toHex(pkHash) !== envelope.pkHashHex.toLowerCase()) {
      return { valid: false, reason: 'Public key SHA-256 mismatch.' };
    }
    if (envelope.payloadSha256Hex && toHex(payloadHash) !== envelope.payloadSha256Hex.toLowerCase()) {
      return { valid: false, reason: 'Payload SHA-256 mismatch.' };
    }
    const valid = Boolean(falcon512padded.verify(sig, payload, pk));
    return { valid, reason: valid ? 'OK' : 'Falcon-512 mathematical verification failed.' };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}
