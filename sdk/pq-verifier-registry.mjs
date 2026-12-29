/**
 * QubitStead Crypto-Agility Core — pq-verifier-registry.mjs (r3)
 * Single source of truth for Post-Quantum signature scheme metadata, domain-bound
 * signing/verification, and strict fail-closed anti-downgrade dispatch.
 * Zero network calls, zero innerHTML, zero eval, zero hardcoded single-algorithm lock-in.
 */

const TE = new TextEncoder();

export const PQ_SCHEMES = Object.freeze({
  "falcon-512": Object.freeze({
    algId: "falcon-512",
    verifierId: 0,
    family: "lattice-ntru",
    nistStatus: "FN-DSA (FIPS 206 finalizing)",
    pkBytes: 897,
    skBytes: 1281,
    sigBytesMin: 600,
    sigBytesMax: 666,
    sigBytes: 666,
    securityLevelBits: 128,
    pqSafe: true,
    deprecated: false,
  }),
  "ml-dsa-44": Object.freeze({
    algId: "ml-dsa-44",
    verifierId: 1,
    family: "lattice-module-lwe",
    nistStatus: "FIPS 204",
    pkBytes: 1312,
    skBytes: 2560,
    sigBytesMin: 2420,
    sigBytesMax: 2420,
    sigBytes: 2420,
    securityLevelBits: 128,
    pqSafe: true,
    deprecated: false,
  }),
  "xmss-wots-sha256": Object.freeze({
    algId: "xmss-wots-sha256",
    verifierId: 2,
    family: "hash-stateful-sha256",
    nistStatus: "RFC 8391 / SP 800-208",
    pkBytes: 32,
    skBytes: 32,
    sigBytesMin: 768,
    sigBytesMax: 768,
    sigBytes: 768,
    securityLevelBits: 128,
    pqSafe: true,
    deprecated: false,
  }),
  "slh-dsa-sha2-128s": Object.freeze({
    algId: "slh-dsa-sha2-128s",
    verifierId: 3,
    family: "hash-stateless-sha256",
    nistStatus: "FIPS 205",
    pkBytes: 32,
    skBytes: 64,
    sigBytesMin: 7856,
    sigBytesMax: 7856,
    sigBytes: 7856,
    securityLevelBits: 128,
    pqSafe: true,
    deprecated: false,
  }),
  "ml-dsa-65": Object.freeze({
    algId: "ml-dsa-65",
    verifierId: 4,
    family: "lattice-module-lwe",
    nistStatus: "FIPS 204 (Level 3)",
    pkBytes: 1952,
    skBytes: 4032,
    sigBytesMin: 3309,
    sigBytesMax: 3309,
    sigBytes: 3309,
    securityLevelBits: 192,
    pqSafe: true,
    deprecated: false,
  }),
});

const BY_VID = new Map(Object.values(PQ_SCHEMES).map((s) => [s.verifierId, s]));

export function getScheme(algIdOrVid) {
  if (typeof algIdOrVid === "number" && Number.isInteger(algIdOrVid)) return BY_VID.get(algIdOrVid) || null;
  if (typeof algIdOrVid === "string") {
    const k = algIdOrVid.trim().toLowerCase();
    return Object.hasOwn(PQ_SCHEMES, k) ? PQ_SCHEMES[k] : null;
  }
  return null;
}

export function buildAgilePreimage(domainTag, scheme, payloadBytes) {
  if (typeof domainTag !== "string" || !domainTag.trim() || domainTag.includes("\0")) {
    throw new Error("Invalid domainTag");
  }
  const canonical = getScheme(scheme?.algId);
  if (!canonical || canonical.verifierId !== scheme?.verifierId || !canonical.pqSafe || canonical.deprecated) {
    throw new Error("Unknown, forged, non-PQ, or deprecated signature scheme");
  }
  if (!(payloadBytes instanceof Uint8Array)) throw new Error("payloadBytes must be Uint8Array");
  const header = TE.encode(`QS-AGILE:v1\0${domainTag}\0${canonical.algId}\0vid=${canonical.verifierId}\0`);
  const out = new Uint8Array(header.length + payloadBytes.length);
  out.set(header, 0);
  out.set(payloadBytes, header.length);
  return out;
}

export function createVerifierRegistry(initialBackends = {}) {
  const backends = new Map();

  function register(algId, backend) {
    const scheme = getScheme(algId);
    if (!scheme) throw new Error(`Unsupported PQ scheme: ${algId}`);
    if (!backend || typeof backend.verify !== "function") {
      throw new Error(`Backend for ${algId} must implement verify(sig, msg, pk)`);
    }
    backends.set(scheme.algId, backend);
  }

  for (const [k, v] of Object.entries(initialBackends)) register(k, v);

  async function signEnvelope({ algId, domainTag, payloadBytes, secretKey, publicKey }) {
    const scheme = getScheme(algId);
    if (!scheme || !scheme.pqSafe || scheme.deprecated) throw new Error(`Disallowed scheme: ${algId}`);
    const backend = backends.get(scheme.algId);
    if (!backend || typeof backend.sign !== "function") {
      throw new Error(`No signing backend registered for ${scheme.algId}`);
    }
    if (!(secretKey instanceof Uint8Array) || secretKey.length !== scheme.skBytes) {
      throw new Error(`Expected ${scheme.skBytes}-byte secretKey for ${scheme.algId}`);
    }
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== scheme.pkBytes) {
      throw new Error(`Expected ${scheme.pkBytes}-byte publicKey for ${scheme.algId}`);
    }
    const preimage = buildAgilePreimage(domainTag, scheme, payloadBytes);
    const sig = await backend.sign(preimage, secretKey);
    if (!(sig instanceof Uint8Array) || sig.length < scheme.sigBytesMin || sig.length > scheme.sigBytesMax) {
      throw new Error(`Backend returned invalid signature length for ${scheme.algId}`);
    }
    const pkHash = new Uint8Array(await crypto.subtle.digest("SHA-256", publicKey));
    return {
      schema: "QS-AGILE-ENV:v1",
      domainTag,
      algId: scheme.algId,
      verifierId: scheme.verifierId,
      publicKey,
      publicKeySha256: Array.from(pkHash, (b) => b.toString(16).padStart(2, "0")).join(""),
      signature: sig,
    };
  }

  async function verifyEnvelope(envelope, payloadBytes, opts = {}) {
    try {
      if (!envelope || typeof envelope !== "object" || envelope.schema !== "QS-AGILE-ENV:v1") {
        return { ok: false, error: "Invalid agile envelope schema" };
      }
      if (!(payloadBytes instanceof Uint8Array)) {
        return { ok: false, error: "payloadBytes must be Uint8Array" };
      }
      if (typeof envelope.domainTag !== "string" || !envelope.domainTag.trim() || envelope.domainTag.includes("\0")) {
        return { ok: false, error: "Invalid domainTag" };
      }
      const schemeByAlg = getScheme(envelope.algId);
      const schemeByVid = getScheme(envelope.verifierId);
      if (!schemeByAlg || !schemeByVid || schemeByAlg.algId !== schemeByVid.algId) {
        return { ok: false, error: "Algorithm / verifierId mismatch or unknown scheme" };
      }
      if (!schemeByAlg.pqSafe || schemeByAlg.deprecated) {
        return { ok: false, error: `Scheme ${schemeByAlg.algId} is disallowed or deprecated` };
      }
      if (opts.minSecurityBits !== undefined && schemeByAlg.securityLevelBits < opts.minSecurityBits) {
        return { ok: false, error: "Scheme below required security level" };
      }
      if (Array.isArray(opts.allowedAlgs) && !opts.allowedAlgs.includes(schemeByAlg.algId)) {
        return { ok: false, error: `Scheme ${schemeByAlg.algId} not in allowedAlgs policy` };
      }
      if (opts.expectedDomainTag !== undefined && envelope.domainTag !== opts.expectedDomainTag) {
        return { ok: false, error: "Domain tag mismatch" };
      }
      if (opts.expectedPinHex !== undefined) {
        if (typeof opts.expectedPinHex !== "string" || !/^[0-9a-f]{64}$/i.test(opts.expectedPinHex.trim())) {
          return { ok: false, error: "expectedPinHex must be a strict 64-char hex SHA-256" };
        }
      }
      const backend = backends.get(schemeByAlg.algId);
      if (!backend) return { ok: false, error: `No verifier backend loaded for ${schemeByAlg.algId}` };
      if (!(envelope.publicKey instanceof Uint8Array) || envelope.publicKey.length !== schemeByAlg.pkBytes) {
        return { ok: false, error: "Public key length mismatch" };
      }
      if (!(envelope.signature instanceof Uint8Array) || envelope.signature.length < schemeByAlg.sigBytesMin || envelope.signature.length > schemeByAlg.sigBytesMax) {
        return { ok: false, error: "Signature length mismatch" };
      }
      const pkHash = Array.from(
        new Uint8Array(await crypto.subtle.digest("SHA-256", envelope.publicKey)),
        (b) => b.toString(16).padStart(2, "0")
      ).join("");
      if (envelope.publicKeySha256 !== undefined) {
        if (typeof envelope.publicKeySha256 !== "string" || envelope.publicKeySha256.toLowerCase() !== pkHash) {
          return { ok: false, error: "Declared publicKeySha256 mismatch" };
        }
      }
      if (opts.expectedPinHex !== undefined && pkHash !== opts.expectedPinHex.trim().toLowerCase()) {
        return { ok: false, error: "Signer pin mismatch" };
      }
      const preimage = buildAgilePreimage(envelope.domainTag, schemeByAlg, payloadBytes);
      const valid = await backend.verify(envelope.signature, preimage, envelope.publicKey);
      if (!valid) return { ok: false, error: `Signature verification failed for ${schemeByAlg.algId}` };
      return { ok: true, algId: schemeByAlg.algId, verifierId: schemeByAlg.verifierId, signerPinHex: pkHash };
    } catch (err) {
      return { ok: false, error: err?.message || "Envelope verification error" };
    }
  }

  return { register, signEnvelope, verifyEnvelope, listRegistered: () => [...backends.keys()] };
}
