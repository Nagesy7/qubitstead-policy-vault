import { encodeBase58, toHex } from "./bytes.mjs";
import {
  CASH_NOTE_MAGIC,
  CASH_NOTE_LEN,
  CASH_NOTE_LEN_V11,
  DOMAIN_TAG,
  VAULT_STATE_LEN,
  VAULT_OFFSETS,
  STATUS_FROZEN,
} from "./constants.mjs";

function u64(data, off) { return new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(off, true); }
function i64(data, off) { return new DataView(data.buffer, data.byteOffset, data.byteLength).getBigInt64(off, true); }
function ascii(data, off, len) { return new TextDecoder().decode(data.subarray(off, off + len)); }

export function decodeCashNoteAccount(data, lamports = null) {
  const buf = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (buf.length !== CASH_NOTE_LEN && buf.length !== CASH_NOTE_LEN_V11) {
    throw new Error("cash note account must be 49 or 89 bytes");
  }
  const magic = ascii(buf, 0, 8);
  if (magic !== CASH_NOTE_MAGIC) throw new Error("cash note magic mismatch");
  const version = buf.length === CASH_NOTE_LEN ? "v1.2" : "v1.1";
  const burned = buf[48] !== 0;
  const out = {
    version,
    layoutBytes: buf.length,
    magic,
    commitment: toHex(buf.subarray(8, 40)),
    amountLamports: u64(buf, 40).toString(),
    claimed: burned,
    burned,
    lamports: lamports === null || lamports === undefined ? null : String(lamports),
    creator: null,
    expiresAt: null,
    expiresAtIso: null,
  };
  if (buf.length === CASH_NOTE_LEN) {
    out.creator = encodeBase58(buf.subarray(49, 81));
    const exp = i64(buf, 81);
    out.expiresAt = exp.toString();
    out.expiresAtIso = exp === 0n ? null : new Date(Number(exp) * 1000).toISOString();
  }
  return out;
}

export function decodeVaultAccount(data) {
  const buf = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (buf.length !== VAULT_STATE_LEN) throw new Error("vault account must be 1328 bytes");
  const magic = ascii(buf, 0, 8);
  if (magic !== DOMAIN_TAG) throw new Error("vault magic mismatch");
  const o = VAULT_OFFSETS;
  return {
    magic,
    version: buf[o.version],
    bump: buf[o.bump],
    status: buf[o.status] === STATUS_FROZEN ? "frozen" : "active",
    statusCode: buf[o.status],
    chainId: buf[o.chainId],
    rootNonce: u64(buf, o.rootNonce).toString(),
    vaultSeed: toHex(buf.subarray(o.vaultSeed, o.vaultSeed + 32)),
    rootCommitment: toHex(buf.subarray(o.rootCommit, o.rootCommit + 32)),
    delegate: encodeBase58(buf.subarray(o.delegate, o.delegate + 32)),
    watchtower: encodeBase58(buf.subarray(o.watchtower, o.watchtower + 32)),
    heir: encodeBase58(buf.subarray(o.heir, o.heir + 32)),
  };
}
