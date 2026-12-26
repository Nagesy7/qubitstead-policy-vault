// Zero-dependency RFC 8032 Ed25519 on-curve check for Solana base58 addresses (Node & browser).
// On Solana, any on-curve address IS a raw Ed25519 public key — exposed on day 1 even with 0 SOL / 0 txs.
// Policy-Vault PDAs are mathematically off-curve (no Ed25519 private key exists).
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const P = (1n << 255n) - 19n;
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n; // -121665/121666 mod P
const mod = (a) => ((a % P) + P) % P;
const pow = (b, e) => { let r = 1n; b = mod(b); while (e > 0n) { if (e & 1n) r = (r * b) % P; b = (b * b) % P; e >>= 1n; } return r; };

export function decodeBase58_32(addr) {
  let n = 0n;
  for (const ch of addr) {
    const idx = B58.indexOf(ch);
    if (idx < 0) return null;
    n = n * 58n + BigInt(idx);
  }
  const bytes = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) { bytes[i] = Number(n & 0xffn); n >>= 8n; }
  if (n !== 0n) return null;
  let lz = 0; while (lz < addr.length && addr[lz] === '1') lz++;
  for (let i = 0; i < lz; i++) if (bytes[i] !== 0) return null;
  return bytes;
}

export function isOnEd25519Curve(address) {
  const b = typeof address === 'string' ? decodeBase58_32(address) : address;
  if (!b || b.length !== 32) return false;
  const sign = (b[31] >> 7) & 1;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? b[i] & 0x7f : b[i]);
  if (y >= P) return false;
  const y2 = (y * y) % P;
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  if (v === 0n) return false;
  const x2 = (u * pow(v, P - 2n)) % P;
  if (x2 === 0n) return sign === 0;
  return pow(x2, (P - 1n) >> 1n) === 1n;
}
