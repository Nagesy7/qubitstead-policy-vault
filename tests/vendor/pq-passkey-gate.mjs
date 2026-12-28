/**
 * QubitStead WebAuthn Passkey / YubiKey Hardware Gate (Zero-Server, Strict CSP)
 * Wraps and unwraps Post-Quantum private key material (Falcon-512 / XMSS-64)
 * using WebAuthn PRF extension -> HKDF-SHA-256 -> AES-256-GCM with bound AAD.
 *
 * Security invariants:
 * - userVerification is strictly "required" (physical Face ID / Touch ID / PIN / YubiKey touch).
 * - Fail-closed if authenticator/browser omits PRF output or returns < 32 bytes.
 * - Random 32-byte PRF salt + random 12-byte GCM IV per wrap; AAD binds schema, rpId, credId, purpose, pkHash, publicKeyHex.
 * - Derived raw key buffers are zeroed in finally blocks.
 */

export const PASSKEY_GATE_SCHEMA = 'qs-passkey-pq-key-v1';
const HKDF_INFO = new TextEncoder().encode('QUBITSTEAD-PQ-PASSKEY-GATE-V1-AES256GCM');

function toBase64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(str) {
  if (typeof str !== 'string' || !str.length) throw new Error('Invalid base64url input.');
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function wipe(buf) {
  if (buf instanceof Uint8Array) buf.fill(0);
}

function buildAad({ rpId, credentialIdB64u, keyPurpose, pkHashHex, publicKeyHex = '' }) {
  const canonical = `${PASSKEY_GATE_SCHEMA}|${rpId}|${credentialIdB64u}|${keyPurpose}|${pkHashHex}|${publicKeyHex}`;
  return new TextEncoder().encode(canonical);
}

async function deriveAesKeyFromPrf(prfBytes, hkdfSalt, cryptoObj) {
  if (!(prfBytes instanceof Uint8Array) || prfBytes.length < 32) {
    throw new Error('Hardware authenticator did not return a 32-byte WebAuthn PRF secret (fail-closed).');
  }
  const baseKey = await cryptoObj.subtle.importKey('raw', prfBytes, 'HKDF', false, ['deriveKey']);
  return cryptoObj.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: hkdfSalt, info: HKDF_INFO },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

function defaultWebAuthnProvider() {
  if (typeof navigator === 'undefined' || !navigator.credentials) {
    throw new Error('WebAuthn is unavailable in this environment.');
  }
  return navigator.credentials;
}

/**
 * Register a hardware-backed Passkey / YubiKey with WebAuthn PRF enabled.
 */
export async function registerHardwarePasskey({
  rpId = typeof location !== 'undefined' ? location.hostname : 'qubitstead.com',
  rpName = 'QubitStead Post-Quantum Vault',
  userLabel = 'QubitStead PQ Custodian',
  webauthn = defaultWebAuthnProvider(),
  cryptoObj = globalThis.crypto,
} = {}) {
  const challenge = cryptoObj.getRandomValues(new Uint8Array(32));
  const userId = cryptoObj.getRandomValues(new Uint8Array(16));
  const cred = await webauthn.create({
    publicKey: {
      challenge,
      rp: { id: rpId, name: rpName },
      user: { id: userId, name: userLabel, displayName: userLabel },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },   // ES256
        { type: 'public-key', alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'required',
      },
      extensions: { prf: {} },
    },
  });
  if (!cred || !cred.rawId) throw new Error('Passkey registration was canceled or returned no credential.');
  const ext = typeof cred.getClientExtensionResults === 'function' ? cred.getClientExtensionResults() : {};
  const prfSupported = Boolean(ext?.prf?.enabled);
  if (!prfSupported) {
    throw new Error('Authenticator does not support WebAuthn PRF hardware key wrapping (fail-closed).');
  }
  return {
    credentialIdB64u: toBase64Url(new Uint8Array(cred.rawId)),
    rpId,
    prfSupported: true,
  };
}

async function evaluatePrf({ rpId, credentialIdB64u, prfSalt, webauthn, cryptoObj }) {
  const challenge = cryptoObj.getRandomValues(new Uint8Array(32));
  const assertion = await webauthn.get({
    publicKey: {
      challenge,
      rpId,
      allowCredentials: [{ type: 'public-key', id: fromBase64Url(credentialIdB64u) }],
      userVerification: 'required',
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });
  if (!assertion) throw new Error('Hardware Passkey verification was canceled.');
  const ext = typeof assertion.getClientExtensionResults === 'function' ? assertion.getClientExtensionResults() : {};
  const first = ext?.prf?.results?.first;
  if (!first) throw new Error('Authenticator returned no WebAuthn PRF output (fail-closed).');
  return new Uint8Array(first);
}

/**
 * Wrap a PQ private key payload (Uint8Array) under a hardware Passkey / YubiKey.
 */
export async function wrapPqKeyWithPasskey({
  secretBytes,
  credentialIdB64u,
  rpId,
  keyPurpose = 'falcon-512-policy-vault-v3',
  pkHashHex = '',
  publicKeyHex = '',
  webauthn = defaultWebAuthnProvider(),
  cryptoObj = globalThis.crypto,
}) {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length === 0) {
    throw new Error('secretBytes must be a non-empty Uint8Array.');
  }
  if (!credentialIdB64u || !rpId) throw new Error('credentialIdB64u and rpId are required.');

  const prfSalt = cryptoObj.getRandomValues(new Uint8Array(32));
  const hkdfSalt = cryptoObj.getRandomValues(new Uint8Array(32));
  const iv = cryptoObj.getRandomValues(new Uint8Array(12));
  const aad = buildAad({ rpId, credentialIdB64u, keyPurpose, pkHashHex, publicKeyHex });

  let prfBytes = null;
  try {
    prfBytes = await evaluatePrf({ rpId, credentialIdB64u, prfSalt, webauthn, cryptoObj });
    const aesKey = await deriveAesKeyFromPrf(prfBytes, hkdfSalt, cryptoObj);
    const ct = new Uint8Array(
      await cryptoObj.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, secretBytes)
    );
    return {
      schema: PASSKEY_GATE_SCHEMA,
      rpId,
      credentialIdB64u,
      keyPurpose,
      pkHashHex,
      publicKeyHex,
      prfSaltB64u: toBase64Url(prfSalt),
      hkdfSaltB64u: toBase64Url(hkdfSalt),
      ivB64u: toBase64Url(iv),
      ciphertextB64u: toBase64Url(ct),
      createdAtIso: new Date().toISOString(),
    };
  } finally {
    wipe(prfBytes);
  }
}

/**
 * Unwrap a hardware-gated PQ private key envelope (requires live hardware tap).
 */
export async function unwrapPqKeyWithPasskey({
  envelope,
  expectedRpId = null,
  webauthn = defaultWebAuthnProvider(),
  cryptoObj = globalThis.crypto,
}) {
  if (!envelope || envelope.schema !== PASSKEY_GATE_SCHEMA) {
    throw new Error(`Unsupported key envelope schema (expected ${PASSKEY_GATE_SCHEMA}).`);
  }
  if (expectedRpId && envelope.rpId !== expectedRpId) {
    throw new Error(`RP ID mismatch: envelope bound to ${envelope.rpId}, got ${expectedRpId}.`);
  }
  const prfSalt = fromBase64Url(envelope.prfSaltB64u);
  const hkdfSalt = fromBase64Url(envelope.hkdfSaltB64u);
  const iv = fromBase64Url(envelope.ivB64u);
  const ct = fromBase64Url(envelope.ciphertextB64u);
  if (prfSalt.length !== 32 || hkdfSalt.length !== 32 || iv.length !== 12) {
    throw new Error('Malformed Passkey key envelope parameters.');
  }
  const aad = buildAad({
    rpId: envelope.rpId,
    credentialIdB64u: envelope.credentialIdB64u,
    keyPurpose: envelope.keyPurpose,
    pkHashHex: envelope.pkHashHex || '',
    publicKeyHex: envelope.publicKeyHex || '',
  });

  let prfBytes = null;
  try {
    prfBytes = await evaluatePrf({
      rpId: envelope.rpId,
      credentialIdB64u: envelope.credentialIdB64u,
      prfSalt,
      webauthn,
      cryptoObj,
    });
    const aesKey = await deriveAesKeyFromPrf(prfBytes, hkdfSalt, cryptoObj);
    const plain = await cryptoObj.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      aesKey,
      ct
    );
    return new Uint8Array(plain);
  } finally {
    wipe(prfBytes);
  }
}
