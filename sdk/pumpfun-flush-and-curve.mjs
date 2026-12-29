/**
 * QubitStead Permissionless Pump.fun Creator-Fee Flush + Bonding-Curve Milestone Reader
 * Zero-dependency pure ESM (Node 20+ & browser compatible — no web3.js bundle required).
 *
 * Security invariants:
 * - Hardcodes the 10 verified immutable Mainnet accounts for $QBTSTD collect_creator_fee_v2.
 * - Zero signer privileges granted inside the instruction — caller is feePayer ONLY.
 * - Fees can ONLY land in QubitStead's Falcon-512 Creator PDA (m5bm2f...5vEVH).
 */

export const PUMP_PROGRAM_ID = "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P";
export const QBTSTD_MINT = "2WPoQ2svfpR2rnYSp2uCRoUQTaVeonPrT4tr1rGw5vHk";
export const QBTSTD_BONDING_CURVE_PDA = "AswCFcqA4DuRbcNaxLMPaqnzhDQJsh5RVKATPPLR5CgS";
export const QBTSTD_CREATOR_SYS_PDA = "m5bm2fNusktCZp6JazAC5UBVjTWAcFtDBsmXAp5vEVH";
export const QBTSTD_CREATOR_VAULT_PDA = "FcUENguPhGTyDSdFstvmDvMoqgHUufm4ZL5CWfueynxW";
export const COLLECT_CREATOR_FEE_V2_DISC_HEX = "cf118af204221338";
export const CREATOR_VAULT_RENT_FLOOR_LAMPORTS = 890_880n;
export const INITIAL_REAL_TOKEN_RESERVES = 793_100_000_000_000n; // 793.1M * 10^6

export const CURVE_MILESTONES_PCT = Object.freeze([15, 25, 50, 100]);

export const COLLECT_CREATOR_FEE_V2_ACCOUNTS = Object.freeze([
  { pubkey: "m5bm2fNusktCZp6JazAC5UBVjTWAcFtDBsmXAp5vEVH", isSigner: false, isWritable: true },  // creator (Falcon-512 System PDA)
  { pubkey: "FG8kuiDWjYaREFhRzjniFRTnxXFXv2dw7U9SPfcqVCmF", isSigner: false, isWritable: true },  // creator WSOL ATA
  { pubkey: "FcUENguPhGTyDSdFstvmDvMoqgHUufm4ZL5CWfueynxW", isSigner: false, isWritable: true },  // pump.fun creator-vault PDA
  { pubkey: "FSiv9FXqcuMoxw7aRkkLM1gPtrAixcGDv7QMpSQShfs8", isSigner: false, isWritable: true },  // pump.fun creator-vault WSOL ATA
  { pubkey: "So11111111111111111111111111111111111111112",  isSigner: false, isWritable: false }, // WSOL mint
  { pubkey: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",  isSigner: false, isWritable: false }, // SPL Token program
  { pubkey: "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", isSigner: false, isWritable: false }, // Associated Token program
  { pubkey: "11111111111111111111111111111111",             isSigner: false, isWritable: false }, // System program
  { pubkey: "Ce6TQqeHC9p8KetsN6JsjHK7UTZk7nasjjnr7XxXp9F1", isSigner: false, isWritable: false }, // pump.fun event authority
  { pubkey: "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P",  isSigner: false, isWritable: false }, // pump.fun program
]);

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = (() => {
  const m = new Int16Array(128).fill(-1);
  for (let i = 0; i < B58_ALPHABET.length; i++) m[B58_ALPHABET.charCodeAt(i)] = i;
  return m;
})();

export function decodeBase58(str, expectedLen = 32) {
  if (typeof str !== "string" || str.length === 0) throw new Error("Invalid base58 string");
  const bytes = [0];
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    const val = code < 128 ? B58_MAP[code] : -1;
    if (val < 0) throw new Error(`Invalid base58 char at ${i}`);
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  let leadingZeros = 0;
  for (let i = 0; i < str.length && str[i] === "1"; i++) leadingZeros++;
  // Drop trailing high-order 0s in little-endian bytes[]
  while (bytes.length > 0 && bytes[bytes.length - 1] === 0) bytes.pop();
  const trimmed = new Uint8Array(leadingZeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    trimmed[trimmed.length - 1 - i] = bytes[i];
  }
  if (expectedLen && trimmed.length !== expectedLen) {
    // Pad or slice exact 32-byte key
    if (trimmed.length < expectedLen) {
      const padded = new Uint8Array(expectedLen);
      padded.set(trimmed, expectedLen - trimmed.length);
      return padded;
    }
    throw new Error(`Expected ${expectedLen}B base58, got ${trimmed.length}B`);
  }
  return trimmed;
}

export function encodeBase58(bytes) {
  const digits = [0];
  for (let i = 0; i < bytes.length; i++) {
    let carry = bytes[i];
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
  let out = "";
  for (let i = 0; i < bytes.length && bytes[i] === 0; i++) out += "1";
  for (let i = digits.length - 1; i >= 0; i--) out += B58_ALPHABET[digits[i]];
  return out;
}

function encodeShortVec(len) {
  const out = [];
  let rem = len;
  for (;;) {
    let elem = rem & 0x7f;
    rem >>= 7;
    if (rem === 0) {
      out.push(elem);
      break;
    }
    out.push(elem | 0x80);
  }
  return Uint8Array.from(out);
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64");
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64) {
  if (typeof Buffer !== "undefined") return Uint8Array.from(Buffer.from(b64, "base64"));
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function readU64LE(bytes, offset) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[offset + i]);
  }
  return v;
}

/**
 * Build a zero-dependency unsigned Solana legacy Transaction for permissionless
 * pump.fun collect_creator_fee_v2 targeting QubitStead's Falcon-512 Creator PDA.
 *
 * Returns { messageBytes, txBytes, txBase64, instructionDescriptor }.
 */
export function buildPermissionlessFlushTx({ feePayerBase58, recentBlockhash }) {
  const feePayerBytes = decodeBase58(feePayerBase58, 32);
  const blockhashBytes = decodeBase58(recentBlockhash, 32);

  // Account ordering for legacy Solana message:
  // 1. Writable signers: [feePayer]
  // 2. Readonly signers: []
  // 3. Writable non-signers: 4 vault/ATA accounts
  // 4. Readonly non-signers: 6 program/mint accounts (includes PUMP_PROGRAM_ID at end)
  const writableNonSigners = COLLECT_CREATOR_FEE_V2_ACCOUNTS.filter((a) => a.isWritable && a.pubkey !== feePayerBase58);
  const readonlyNonSigners = COLLECT_CREATOR_FEE_V2_ACCOUNTS.filter((a) => !a.isWritable && a.pubkey !== feePayerBase58);

  const accountKeys = [
    feePayerBase58,
    ...writableNonSigners.map((a) => a.pubkey),
    ...readonlyNonSigners.map((a) => a.pubkey),
  ];
  const indexOf = new Map(accountKeys.map((k, idx) => [k, idx]));

  const ixAccountIndices = Uint8Array.from(
    COLLECT_CREATOR_FEE_V2_ACCOUNTS.map((a) => indexOf.get(a.pubkey))
  );
  const programIdIndex = indexOf.get(PUMP_PROGRAM_ID);
  const ixData = hexToBytes(COLLECT_CREATOR_FEE_V2_DISC_HEX);

  // Legacy Message header: [numRequiredSignatures, numReadonlySigned, numReadonlyUnsigned]
  const header = Uint8Array.from([1, 0, readonlyNonSigners.length]);
  const keyCount = encodeShortVec(accountKeys.length);
  const keyBytes = accountKeys.map((k) => decodeBase58(k, 32));
  const ixCount = encodeShortVec(1);
  const ixAccLen = encodeShortVec(ixAccountIndices.length);
  const ixDataLen = encodeShortVec(ixData.length);

  const msgParts = [
    header,
    keyCount,
    ...keyBytes,
    blockhashBytes,
    ixCount,
    Uint8Array.from([programIdIndex]),
    ixAccLen,
    ixAccountIndices,
    ixDataLen,
    ixData,
  ];
  const msgLen = msgParts.reduce((s, p) => s + p.length, 0);
  const messageBytes = new Uint8Array(msgLen);
  let o = 0;
  for (const p of msgParts) {
    messageBytes.set(p, o);
    o += p.length;
  }

  // Unsigned Transaction wire format: [1 sig count, 64 zero bytes, ...messageBytes]
  const txBytes = new Uint8Array(1 + 64 + messageBytes.length);
  txBytes[0] = 1;
  txBytes.set(messageBytes, 65);

  return {
    messageBytes,
    txBytes,
    txBase64: bytesToBase64(txBytes),
    instructionDescriptor: {
      programId: PUMP_PROGRAM_ID,
      discriminatorHex: COLLECT_CREATOR_FEE_V2_DISC_HEX,
      accounts: COLLECT_CREATOR_FEE_V2_ACCOUNTS,
    },
  };
}

async function rpcPost(rpcUrl, method, params) {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const j = await res.json();
  if (j.error) throw new Error(`RPC ${method}: ${JSON.stringify(j.error)}`);
  return j.result;
}

/**
 * Check live unclaimed pump.fun creator fees ready to flush into m5bm2f...5vEVH.
 */
export async function fetchFlushableCreatorFees(rpcUrl, minFlushLamports = 1_000_000n) {
  const balRes = await rpcPost(rpcUrl, "getBalance", [
    QBTSTD_CREATOR_VAULT_PDA,
    { commitment: "confirmed" },
  ]);
  const rawLamports = BigInt(balRes?.value ?? 0);
  const flushableLamports =
    rawLamports > CREATOR_VAULT_RENT_FLOOR_LAMPORTS
      ? rawLamports - CREATOR_VAULT_RENT_FLOOR_LAMPORTS
      : 0n;
  return {
    creatorVaultPda: QBTSTD_CREATOR_VAULT_PDA,
    destinationFalconSysPda: QBTSTD_CREATOR_SYS_PDA,
    rawLamports,
    flushableLamports,
    flushableSol: (Number(flushableLamports) / 1e9).toFixed(6),
    readyToFlush: flushableLamports >= BigInt(minFlushLamports),
  };
}

/**
 * Decode $QBTSTD pump.fun bonding-curve account data and compute Milestone Ladder.
 */
export function decodeBondingCurveData(rawBytes) {
  if (!(rawBytes instanceof Uint8Array) || rawBytes.length < 81) {
    throw new Error("Invalid bonding curve account length");
  }
  const virtualTokenReserves = readU64LE(rawBytes, 8);
  const virtualSolReserves = readU64LE(rawBytes, 16);
  const realTokenReserves = readU64LE(rawBytes, 24);
  const realSolReserves = readU64LE(rawBytes, 32);
  const tokenTotalSupply = readU64LE(rawBytes, 40);
  const complete = rawBytes[48] === 1;
  const creator = encodeBase58(rawBytes.subarray(49, 81));

  // Progress % based on tokens sold off initial 793.1M realTokenReserves
  const sold =
    INITIAL_REAL_TOKEN_RESERVES > realTokenReserves
      ? INITIAL_REAL_TOKEN_RESERVES - realTokenReserves
      : 0n;
  const progressPct = complete
    ? 100
    : Math.min(100, Math.max(0, Number((sold * 10000n) / INITIAL_REAL_TOKEN_RESERVES) / 100));

  const milestones = CURVE_MILESTONES_PCT.map((pct) => ({
    pct,
    reached: progressPct >= pct,
  }));
  const nextMilestone = milestones.find((m) => !m.reached) ?? null;

  return {
    bondingCurvePda: QBTSTD_BONDING_CURVE_PDA,
    mint: QBTSTD_MINT,
    creator,
    creatorMatchesFalconPda: creator === QBTSTD_CREATOR_SYS_PDA,
    complete,
    realSolReserves,
    realSolUi: (Number(realSolReserves) / 1e9).toFixed(4),
    virtualSolReserves,
    realTokenReserves,
    tokenTotalSupply,
    progressPct: Number(progressPct.toFixed(2)),
    milestones,
    nextMilestonePct: nextMilestone ? nextMilestone.pct : null,
  };
}

export async function fetchQbtstdBondingCurveProgress(rpcUrl) {
  const res = await rpcPost(rpcUrl, "getAccountInfo", [
    QBTSTD_BONDING_CURVE_PDA,
    { encoding: "base64", commitment: "confirmed" },
  ]);
  const b64 = res?.value?.data?.[0];
  if (!b64) throw new Error("Bonding curve account not found");
  return decodeBondingCurveData(base64ToBytes(b64));
}
