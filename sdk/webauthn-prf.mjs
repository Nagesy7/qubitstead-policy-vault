/* QubitStead WebAuthn PRF (Passkey / YubiKey) Hardware-Wrapped PQ Key Custody.
   Derives a 256-bit wrapping key via HKDF-SHA256(ikm=prfOut, salt=32B_random,
   info="QUBITSTEAD:WEBAUTHN-PRF:v1" || credId), binds credId + rpId + algId in AES-256-GCM AAD,
   and zeroes temporary key buffers in finally.
   Developer-reviewed, not independently audited. Zero network calls. */

const te = new TextEncoder();

export const WEBAUTHN_PRF_SCHEMA = "QBTSTD:WEBAUTHN-PRF-WRAP:v1";
const PRF_INFO_PREFIX = "QUBITSTEAD:WEBAUTHN-PRF:v1:";

function b64uEncode(u) {
  let s = "";
  if (typeof Buffer !== "undefined") {
    s = Buffer.from(u).toString("base64");
  } else {
    let bin = "";
    for (let i = 0; i < u.length; i++) bin += String.fromCharCode(u[i]);
    s = btoa(bin);
  }
  return s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uDecode(str) {
  const s = String(str || "");
  if (!/^[A-Za-z0-9_-]+$/.test(s) || s.length % 4 === 1) throw new Error("invalid canonical base64url");
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const out = typeof Buffer !== "undefined"
    ? new Uint8Array(Buffer.from(b64, "base64"))
    : Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  if (b64uEncode(out) !== s) throw new Error("non-canonical base64url encoding");
  return out;
}

export function isWebAuthnPrfSupported(env = globalThis) {
  return Boolean(
    env &&
    env.PublicKeyCredential &&
    env.navigator &&
    env.navigator.credentials &&
    typeof env.navigator.credentials.get === "function" &&
    env.crypto &&
    env.crypto.subtle,
  );
}

export async function derivePrfWrappingKey(prfOutputBytes, saltBytes, credentialIdB64u = "") {
  if (!(prfOutputBytes instanceof Uint8Array) || prfOutputBytes.length < 32) {
    throw new Error("prfOutputBytes must be >= 32 bytes");
  }
  if (!(saltBytes instanceof Uint8Array) || saltBytes.length < 32) {
    throw new Error("saltBytes must be >= 32 bytes");
  }
  const ikmCopy = new Uint8Array(prfOutputBytes);
  try {
    const ikm = await crypto.subtle.importKey("raw", ikmCopy, "HKDF", false, ["deriveKey"]);
    const info = te.encode(PRF_INFO_PREFIX + String(credentialIdB64u || ""));
    return await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: saltBytes, info },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    ikmCopy.fill(0);
  }
}

export async function wrapPqSecretWithPrf({
  secretBytes,
  prfOutputBytes,
  algId = "falcon-512",
  credentialIdB64u = "",
  rpId = "qubitstead.com",
  label = "pq-signing-key",
  zeroPrfInput = false,
}) {
  if (typeof algId !== "string" || !algId.trim()) throw new Error("non-empty algId required");
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length < 16) {
    throw new Error("secretBytes must be >= 16 bytes");
  }
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const credId = String(credentialIdB64u || "");
  try {
    const key = await derivePrfWrappingKey(prfOutputBytes, salt, credId);
    const aadObj = {
      schema: WEBAUTHN_PRF_SCHEMA,
      algId: String(algId),
      credentialIdB64u: credId,
      rpId: String(rpId || ""),
      label: String(label),
    };
    const aad = te.encode(JSON.stringify(aadObj));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, secretBytes));
    return {
      ...aadObj,
      saltB64u: b64uEncode(salt),
      ivB64u: b64uEncode(iv),
      ctB64u: b64uEncode(ct),
    };
  } finally {
    if (zeroPrfInput && prfOutputBytes instanceof Uint8Array) prfOutputBytes.fill(0);
  }
}

export async function unwrapPqSecretWithPrf({ wrapped, prfOutputBytes, zeroPrfInput = false }) {
  if (!wrapped || wrapped.schema !== WEBAUTHN_PRF_SCHEMA) {
    throw new Error("invalid WebAuthn PRF wrapped envelope schema");
  }
  if (typeof wrapped.algId !== "string" || !wrapped.algId.trim()) throw new Error("invalid algId in wrapped envelope");
  const salt = b64uDecode(wrapped.saltB64u);
  const iv = b64uDecode(wrapped.ivB64u);
  const ct = b64uDecode(wrapped.ctB64u);
  if (salt.length !== 32) throw new Error("invalid HKDF salt length (must be 32 bytes)");
  if (iv.length !== 12) throw new Error("invalid AES-GCM IV length (must be 12 bytes)");
  if (ct.length < 16) throw new Error("invalid AES-GCM ciphertext length");
  const credId = String(wrapped.credentialIdB64u || "");
  try {
    const key = await derivePrfWrappingKey(prfOutputBytes, salt, credId);
    const aadObj = {
      schema: wrapped.schema,
      algId: String(wrapped.algId),
      credentialIdB64u: credId,
      rpId: String(wrapped.rpId || ""),
      label: String(wrapped.label || "pq-signing-key"),
    };
    const aad = te.encode(JSON.stringify(aadObj));
    const pt = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, ct));
    return { algId: wrapped.algId, rpId: wrapped.rpId || "", label: wrapped.label, secretBytes: pt };
  } finally {
    if (zeroPrfInput && prfOutputBytes instanceof Uint8Array) prfOutputBytes.fill(0);
  }
}
