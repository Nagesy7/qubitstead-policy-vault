import { sha256, utf8, decodeBase58, encodeBase58, concatBytes } from "./bytes.mjs";
import { POLICY_VAULT_PROGRAM_ID, VAULT_SEED_PREFIX, NOTE_SEED_PREFIX } from "./constants.mjs";

const PDA_MARKER = utf8("ProgramDerivedAddress");
const P = (1n << 255n) - 19n;
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;

function mod(a) { const r = a % P; return r >= 0n ? r : r + P; }
function modPow(base, exp) {
  let res = 1n, b = mod(base), e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return res;
}

export function isOnEd25519Curve(bytes32) {
  if (!(bytes32 instanceof Uint8Array) || bytes32.length !== 32) throw new Error("expected 32 bytes");
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(bytes32[i]);
  y &= (1n << 255n) - 1n;
  if (y >= P) return false;
  const y2 = mod(y * y);
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const v3 = mod(v * v * v);
  const v7 = mod(v3 * v3 * v);
  const x = mod(u * v3 * modPow(mod(u * v7), (P - 5n) >> 3n));
  const vx2 = mod(v * x * x);
  if (vx2 === u) return true;
  if (vx2 === mod(-u)) return true;
  return false;
}

function as32(value, label) {
  if (value instanceof Uint8Array) {
    if (value.length !== 32) throw new Error(label + " must be 32 bytes");
    return value;
  }
  if (typeof value === "string") return decodeBase58(value, 32);
  throw new Error(label + " must be base58 or 32 bytes");
}

export function findProgramAddress(seeds, programId = POLICY_VAULT_PROGRAM_ID) {
  const prog = as32(programId, "programId");
  const seedBytes = seeds.map((s) => (s instanceof Uint8Array ? s : utf8(String(s))));
  for (const s of seedBytes) {
    if (s.length > 32) throw new Error("seed longer than 32 bytes");
  }
  for (let bump = 255; bump >= 0; bump--) {
    const cand = sha256(...seedBytes, new Uint8Array([bump]), prog, PDA_MARKER);
    if (!isOnEd25519Curve(cand)) {
      return { address: cand, addressB58: encodeBase58(cand), bump };
    }
  }
  throw new Error("unable to find a viable program address");
}

export function findVaultPda(vaultSeed, programId = POLICY_VAULT_PROGRAM_ID) {
  const seed = as32(vaultSeed, "vaultSeed");
  const found = findProgramAddress([utf8(VAULT_SEED_PREFIX), seed], programId);
  return { pda: found.address, pdaB58: found.addressB58, bump: found.bump };
}

export function findCashNotePda(commitment, programId = POLICY_VAULT_PROGRAM_ID) {
  const c = as32(commitment, "commitment");
  const found = findProgramAddress([utf8(NOTE_SEED_PREFIX), c], programId);
  return { pda: found.address, pdaB58: found.addressB58, bump: found.bump };
}

export function createProgramAddress(seeds, programId = POLICY_VAULT_PROGRAM_ID) {
  const prog = as32(programId, "programId");
  const seedBytes = seeds.map((s) => (s instanceof Uint8Array ? s : utf8(String(s))));
  const cand = sha256(...seedBytes, prog, PDA_MARKER);
  if (isOnEd25519Curve(cand)) throw new Error("invalid seeds: address is on the ed25519 curve");
  return cand;
}
