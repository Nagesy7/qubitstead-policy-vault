import test from "node:test";
import assert from "node:assert/strict";
import {
  QBTSTD_MINT,
  FREEQDEX_BOOST_TIERS,
  QDEX_PROFILE_DOMAIN,
  LEGACY_FREEQDEX_PROFILE_DOMAIN,
  ACCEPTED_QDEX_PROFILE_DOMAINS,
  isAcceptedQdexProfileDomain,
  buildQdexProfilePreimage,
  QDEX_HOLDER_MIN_TOKENS, QDEX_HOLDER_MIN_ATOMIC, isQdexHolderEligible, QDEX_LOCK_PROOF_DOMAIN, CANONICAL_PQ_VAULT_PROGRAMS, CANONICAL_LOCK_PROGRAMS, CANONICAL_LP_PROGRAMS, buildQdexLockProofPreimage, classifyTrueFreeFloat,
  assertSolanaAddress,
  validateHttpsUrl,
  containsSecretKey,
  resolveProfileBadgeScheme,
  buildFreeqProfilePreimage,
  computeOrganicBaseline,
  classifyWalletBehavior,
  QDEX_WHALE_MIN_TOKENS,
  QDEX_WHALE_MIN_ATOMIC,
  QDEX_WHALE_BOOST_DOMAIN,
  QDEX_WHALE_BOOST_PERK,
  evaluateQdexWhaleBoostEligibility,
  buildQdexWhaleBoostPreimage,
  buildQdexProfileReceipt,
  classifyPoolFlowBucket,
  computeNativeSplBurnAtomic,
  evaluateOnChainRealityCheck,
  isValidSolanaAddress32,
  sumQbtstdTokenAccountsAtomic,
  evaluateQdexUsageGate,
  sanitizeProofBundle,
  QDEX_BOOST_UNLOCK_DAILY_PV,
  evaluateQdexBoostMilestone,
  computeQdexBoostMilestone,
  decodeBase58To32Bytes,
  evaluateExtractionRisk,
  QDEX_PROFILE_MAX_BODY_BYTES,
  CANONICAL_QBTSTD_PROFILE,
  validateQdexProfileUpdatePolicy,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  classifyReclaimableTokenAccounts,
  buildZeroFeeCloseAccountInstruction,
  assertZeroFeeReclaimBatchInvariant,
  batchZeroFeeReclaimInstructions,
  scoreHonestBuilderToken,
  rankHonestBuilderLeaderboard,
  SEEDED_FARMER_WATCHLIST,
  validateWatchlistSubmission,
  matchFarmerWatchlist,
  buildDevAnnouncementPreimage,
  validateDevAnnouncementPolicy,
  parsePublicSolanaAddressList,
  summarizeStakedSolExposure,
  validateRecoveryClusterIsolation,
  buildVaultRecoveryReceipt,
  verifyVaultRecoveryReceipt,
  buildOfflineDirectRpcCommands,
  looksLikeSecretValue,
  simulateV3AgentSpend,
  buildV3AgentDemoAttempts,
  parseV3SimSolToLamports,
  formatV3SimSol,
} from "../src/freeqdex-core.mjs";

test("Wave 7 FreeQ DEX: strict URL hygiene & secret-key guard fail closed", () => {
  assert.equal(validateHttpsUrl("https://qubitstead.com/banner.png", "bannerUrl", { blockSvg: true }), "https://qubitstead.com/banner.png");
  assert.throws(() => validateHttpsUrl("javascript:alert(1)", "website"));
  assert.throws(() => validateHttpsUrl("data:image/png;base64,AAAA", "bannerUrl", { blockSvg: true }));
  assert.throws(() => validateHttpsUrl("http://insecure.example/x.png", "bannerUrl"));
  assert.throws(() => validateHttpsUrl("https://evil.example/banner.svg", "bannerUrl", { blockSvg: true }));
  assert.throws(() => validateHttpsUrl("https://evil.example/a|b", "website"));

  assert.equal(containsSecretKey({ name: "QubitStead", website: "https://qubitstead.com" }), false);
  assert.equal(containsSecretKey({ secret_key: "deadbeef" }), true);
  assert.equal(containsSecretKey({ nested: { PrivateKeyHex: "1234" } }), true);
  // Depth > 8 fails closed
  let deep = { ok: true };
  for (let i = 0; i < 10; i++) deep = { next: deep };
  assert.equal(containsSecretKey(deep), true);
});

test("Wave 7 FreeQ DEX: PQ-signed vs Deployer-Ed25519 badge separation & canonical preimage", async () => {
  const pqBadge = resolveProfileBadgeScheme("pq-signed", "ml-dsa-44");
  assert.equal(pqBadge.isPostQuantum, true);
  assert.equal(pqBadge.verifierId, 1);

  const clBadge = resolveProfileBadgeScheme("deployer-ed25519", "ed25519");
  assert.equal(clBadge.isPostQuantum, false);
  assert.equal(clBadge.verifierId, null);

  assert.throws(() => resolveProfileBadgeScheme("pq-signed", "ed25519"));
  assert.throws(() => resolveProfileBadgeScheme("pq-signed", "unknown-alg"));
  assert.throws(() => resolveProfileBadgeScheme("deployer-ed25519", "falcon-512"));

  const pkHash = "a".repeat(64);
  const p = await buildFreeqProfilePreimage({
    chain: "solana-mainnet",
    mint: QBTSTD_MINT,
    badgeType: "pq-signed",
    algId: "falcon-512",
    pkHash,
    updatedAtSec: 1798500000,
    seq: "1",
    metadata: {
      name: "QubitStead",
      symbol: "QBTSTD",
      description: "Post-quantum Solana vault",
      bannerUrl: "https://qubitstead.com/og-card.png",
      website: "https://qubitstead.com",
    },
  });
  assert.equal(p.digestHex.length, 64);
  assert.match(p.canonical, /^QBTSTD:QDEX-PROFILE:v1\|chain=solana-mainnet\|mint=2WPoQ/);
  assert.equal(p.isPostQuantum, true);

  // Reject bad mint, bad seq, and secret-key injection
  await assert.rejects(() => buildFreeqProfilePreimage({ mint: "not-a-mint", badgeType: "pq-signed", algId: "falcon-512", pkHash, updatedAtSec: 1798500000 }));
  await assert.rejects(() => buildFreeqProfilePreimage({ mint: QBTSTD_MINT, badgeType: "pq-signed", algId: "falcon-512", pkHash, updatedAtSec: 1798500000, seq: "" }));
  await assert.rejects(() => buildFreeqProfilePreimage({ mint: QBTSTD_MINT, badgeType: "pq-signed", algId: "falcon-512", pkHash, updatedAtSec: 1798500000, metadata: { secretKey: "leak" } }));
});

test("Wave 7 FreeQ DEX: organic baseline & boost tier transparency", () => {
  const org = computeOrganicBaseline({ buys24h: 120, sells24h: 100, volume24hUsd: 80000, liquidityUsd: 40000 });
  assert.equal(org.grade, "Organic");
  assert.equal(org.txns24h, 220);

  const risky = computeOrganicBaseline({ buys24h: 98, sells24h: 2, volume24hUsd: 100000, liquidityUsd: 2000 });
  assert.equal(risky.grade, "Caution");
  assert.ok(risky.flags.length >= 2);
  assert.equal(FREEQDEX_BOOST_TIERS.every((t) => t.status === "preview-not-live" && t.priceUsd < t.competitorRefUsd), true);
  assert.equal(assertSolanaAddress(QBTSTD_MINT), QBTSTD_MINT);
});

test("Wave 7.1 FreeQ DEX: 3-bucket Automated Farmer vs Same-Slot Sniper vs Organic/Jito-MEV Retail classifier", () => {
  // Major Pump.fun farmer fingerprint (1,378 ATAs + multi-tx same-slot + external fee-payer + custom CPI wrapper)
  const farmer = classifyWalletBehavior({ nonZeroAtas: 1378, sameSlotTxCount: 3, externalFeePayer: true, unknownCpiWrapper: true });
  assert.equal(farmer.bucket, "automated-farmer");
  assert.equal(farmer.signals.length, 4);

  // Same-slot coordinated sniper
  const sniper = classifyWalletBehavior({ nonZeroAtas: 12, sameSlotTxCount: 1, launchSlotLinkedFunder: true });
  assert.equal(sniper.bucket, "same-slot-sniper");

  // Honest Jito MEV / separate-slot retail must NEVER be FUDed
  const retail = classifyWalletBehavior({ nonZeroAtas: 18, sameSlotTxCount: 1, externalFeePayer: false, unknownCpiWrapper: false });
  assert.equal(retail.bucket, "organic-retail");
});

test("QDex profile domain backwards-compat accepts both QDEX and legacy FREEQDEX domains", async () => {
  assert.equal(isAcceptedQdexProfileDomain(QDEX_PROFILE_DOMAIN), true);
  assert.equal(isAcceptedQdexProfileDomain(LEGACY_FREEQDEX_PROFILE_DOMAIN), true);
  assert.equal(isAcceptedQdexProfileDomain("QBTSTD:FAKE:v1"), false);
  assert.equal(ACCEPTED_QDEX_PROFILE_DOMAINS.length, 2);
  const legacyPre = await buildQdexProfilePreimage({
    mint: QBTSTD_MINT,
    badgeType: "pq-signed",
    algId: "ml-dsa-44",
    pkHash: "a".repeat(64),
    updatedAtSec: 1767000000,
    seq: 1n,
    domain: LEGACY_FREEQDEX_PROFILE_DOMAIN,
    metadata: { name: "QubitStead", symbol: "QBTSTD" },
  });
  assert.equal(legacyPre.schema, LEGACY_FREEQDEX_PROFILE_DOMAIN);
  assert.ok(legacyPre.canonical.startsWith(LEGACY_FREEQDEX_PROFILE_DOMAIN + "|"));
  await assert.rejects(() => buildQdexProfilePreimage({
    mint: QBTSTD_MINT,
    badgeType: "pq-signed",
    algId: "ml-dsa-44",
    pkHash: "a".repeat(64),
    updatedAtSec: 1767000000,
    domain: "QBTSTD:INVALID:v1",
  }));
});

test("isQdexHolderEligible enforces >= 1 $QBTSTD token forever (no dollar peg)", () => {
  assert.equal(QDEX_HOLDER_MIN_TOKENS, 1);
  assert.equal(QDEX_HOLDER_MIN_ATOMIC, 1_000_000n);
  assert.equal(isQdexHolderEligible({ balanceAtomic: 0n }).eligible, false);
  assert.equal(isQdexHolderEligible({ balanceAtomic: 999_999n }).eligible, false);
  assert.equal(isQdexHolderEligible({ balanceAtomic: 1_000_000n }).eligible, true);
  assert.equal(isQdexHolderEligible({ balanceAtomic: "1000000" }).eligible, true);
  assert.equal(isQdexHolderEligible({ balanceTokens: 0.999999 }).eligible, false);
  assert.equal(isQdexHolderEligible({ balanceTokens: 1 }).eligible, true);
  assert.equal(isQdexHolderEligible({ balanceTokens: 2500 }).eligible, true);
  assert.throws(() => isQdexHolderEligible({ balanceTokens: -1 }));
  assert.throws(() => isQdexHolderEligible({ balanceTokens: Number.NaN }));
  assert.throws(() => isQdexHolderEligible({ balanceAtomic: "-1" }));
});

test("Wave 7.4: QBTSTD:QDEX-LOCK-PROOF:v1 fails closed on cancelable or Token-2022 permanentDelegate", async () => {
  const pkHash = "b".repeat(64);
  const ok = await buildQdexLockProofPreimage({
    mint: QBTSTD_MINT,
    lockProgramId: CANONICAL_LOCK_PROGRAMS.jupiterLock,
    lockAccount: "CWpHu8gJjsa4rTmPozqL4xK8e6MrHr5oJfbkyYwc3Dsb",
    unvestedAtomic: "13946385004194",
    unlockTs: 1829835300,
    cancelable: false,
    token2022Flags: { permanentDelegate: false, transferHook: false },
    algId: "ml-dsa-44",
    pkHash,
    updatedAtSec: 1798500000,
  });
  assert.equal(ok.schema, QDEX_LOCK_PROOF_DOMAIN);
  assert.equal(ok.verifiedLocked, true);
  assert.equal(ok.failReasons.length, 0);
  assert.match(ok.canonical, /^QBTSTD:QDEX-LOCK-PROOF:v1\|/);

  const cancelBad = await buildQdexLockProofPreimage({
    mint: QBTSTD_MINT,
    lockProgramId: CANONICAL_LOCK_PROGRAMS.streamflow,
    lockAccount: "CWpHu8gJjsa4rTmPozqL4xK8e6MrHr5oJfbkyYwc3Dsb",
    unvestedAtomic: 5000000n,
    unlockTs: 1829835300,
    cancelable: true,
    algId: "falcon-512",
    pkHash,
    updatedAtSec: 1798500000,
  });
  assert.equal(cancelBad.verifiedLocked, false);
  assert.ok(cancelBad.failReasons.some((r) => r.includes("cancelable")));

  const pdBad = await buildQdexLockProofPreimage({
    mint: QBTSTD_MINT,
    lockProgramId: CANONICAL_PQ_VAULT_PROGRAMS[0],
    lockAccount: "CWpHu8gJjsa4rTmPozqL4xK8e6MrHr5oJfbkyYwc3Dsb",
    unvestedAtomic: 5000000n,
    unlockTs: 1829835300,
    cancelable: false,
    token2022Flags: { permanentDelegate: true },
    algId: "ml-dsa-65",
    pkHash,
    updatedAtSec: 1798500000,
  });
  assert.equal(pdBad.verifiedLocked, false);
  assert.ok(pdBad.failReasons.some((r) => r.includes("permanentDelegate")));
});

test("Wave 7.4: classifyTrueFreeFloat excludes LP/locks/burn from Top 10 and disables green lock on permanentDelegate", () => {
  const res = classifyTrueFreeFloat({
    totalSupplyAtomic: 1_000_000_000n,
    accounts: [
      { address: "lp1", owner: "pool", ownerProgram: CANONICAL_LP_PROGRAMS[0], amountAtomic: 500_000_000n },
      { address: "pq1", owner: "vault", ownerProgram: CANONICAL_PQ_VAULT_PROGRAMS[0], amountAtomic: 100_000_000n },
      { address: "jup1", owner: "escrow", ownerProgram: CANONICAL_LOCK_PROGRAMS.jupiterLock, amountAtomic: 50_000_000n, cancelable: false },
      { address: "sf_bad", owner: "sf", ownerProgram: CANONICAL_LOCK_PROGRAMS.streamflow, amountAtomic: 40_000_000n, cancelable: true },
      { address: "burn1", owner: "1nc1nerator11111111111111111111111111111111", ownerProgram: "11111111111111111111111111111111", amountAtomic: 50_000_000n },
      { address: "h1", owner: "wallet1", ownerProgram: "11111111111111111111111111111111", amountAtomic: 30_000_000n },
    ],
  });
  assert.equal(res.lpPct, 50);
  assert.equal(res.pqLockedPct, 10);
  assert.equal(res.verifiedLockedPct, 5);
  assert.equal(res.burnedPct, 5);
  assert.equal(res.trueFreeFloatPct, 80);
  assert.equal(res.realTop10Pct, 7);
  assert.equal(res.canShowGreenLockBadge, true);

  // Unverified Streamflow (omitted cancelable / unvestedAtomic) must fail closed into circulating
  const sfUnverified = classifyTrueFreeFloat({
    totalSupplyAtomic: 1_000_000_000n,
    accounts: [
      { address: "sf_unv", owner: "sf2", ownerProgram: CANONICAL_LOCK_PROGRAMS.streamflow, amountAtomic: 200_000_000n },
    ],
  });
  assert.equal(sfUnverified.verifiedLockedPct, 0);
  assert.equal(sfUnverified.canShowGreenLockBadge, false);
  assert.equal(sfUnverified.realTop10Pct, 20);
  assert.ok(sfUnverified.warnings.some((w) => w.includes("unverified")));

  const trap = classifyTrueFreeFloat({
    totalSupplyAtomic: 1_000_000_000n,
    token2022Flags: { permanentDelegate: true, transferHook: true },
    accounts: [
      { address: "jup1", owner: "escrow", ownerProgram: CANONICAL_LOCK_PROGRAMS.jupiterLock, amountAtomic: 200_000_000n },
    ],
  });
  assert.equal(trap.canShowGreenLockBadge, false);
  assert.equal(trap.verifiedLockedPct, 0);
  assert.ok(trap.warnings.some((w) => w.includes("permanentDelegate")));
  assert.ok(trap.warnings.some((w) => w.includes("transferHook")));
});

test("Wave 7.5: >= 10M $QBTSTD Builder/Whale boost perk anti-spoof & preimage", async () => {
  assert.equal(QDEX_WHALE_MIN_TOKENS, 10_000_000);
  assert.equal(QDEX_WHALE_MIN_ATOMIC, 10_000_000_000_000n);
  assert.equal(QDEX_WHALE_BOOST_PERK.status, "preview-not-live");
  assert.equal(QDEX_WHALE_BOOST_PERK.stackable, false);
  assert.equal(QDEX_WHALE_BOOST_PERK.durationHours, 8);

  // Path A: non-cancelable Policy-Vault v3 lock >= 10M qualifies
  const lockOk = evaluateQdexWhaleBoostEligibility({
    lockedAtomic: 13_946_385_004_194n,
    lockProgramId: CANONICAL_PQ_VAULT_PROGRAMS[0],
    cancelable: false,
  });
  assert.equal(lockOk.eligible, true);
  assert.equal(lockOk.qualificationPath, "verified-lock");

  // Path B: 14-day continuous hold >= 10M with zero inbound crossing transfers qualifies
  const holdOk = evaluateQdexWhaleBoostEligibility({
    balanceAtomic: 10_000_000_000_000n,
    continuousHoldDays: 14,
    inboundRecentCrossedThreshold: false,
  });
  assert.equal(holdOk.eligible, true);
  assert.equal(holdOk.qualificationPath, "14d-continuous-hold");

  // Anti-spoof: flash-loan / recent inbound transfer crossing 10M MUST fail closed
  const flashSpoof = evaluateQdexWhaleBoostEligibility({
    balanceAtomic: 12_000_000_000_000n,
    continuousHoldDays: 14,
    inboundRecentCrossedThreshold: true,
  });
  assert.equal(flashSpoof.eligible, false);
  assert.ok(flashSpoof.failReasons.some((r) => r.includes("anti-spoof")));

  // Anti-spoof: cancelable lock or already used this month or permanentDelegate MUST fail closed
  assert.equal(evaluateQdexWhaleBoostEligibility({
    lockedAtomic: 12_000_000_000_000n,
    lockProgramId: CANONICAL_LOCK_PROGRAMS.streamflow,
    cancelable: true,
  }).eligible, false);
  assert.equal(evaluateQdexWhaleBoostEligibility({
    balanceAtomic: 12_000_000_000_000n,
    continuousHoldDays: 20,
    usedThisMonth: 1,
  }).eligible, false);
  assert.equal(evaluateQdexWhaleBoostEligibility({
    lockedAtomic: 12_000_000_000_000n,
    lockProgramId: CANONICAL_LOCK_PROGRAMS.jupiterLock,
    cancelable: false,
    permanentDelegate: true,
  }).eligible, false);

  const pre = await buildQdexWhaleBoostPreimage({
    wallet: "CWpHu8gJjsa4rTmPozqL4xK8e6MrHr5oJfbkyYwc3Dsb",
    targetMint: QBTSTD_MINT,
    monthKey: "2026-12",
    qualificationPath: "verified-lock",
    balanceAtomic: "13946385004194",
    algId: "ml-dsa-44",
    pkHash: "c".repeat(64),
    updatedAtSec: 1798500000,
  });
  assert.equal(pre.schema, QDEX_WHALE_BOOST_DOMAIN);
  assert.equal(pre.status, "preview-not-live");
  assert.equal(pre.stackable, false);
  assert.match(pre.canonical, /^QBTSTD:QDEX-WHALE-BOOST:v1\|/);
  await assert.rejects(() => buildQdexWhaleBoostPreimage({
    wallet: "CWpHu8gJjsa4rTmPozqL4xK8e6MrHr5oJfbkyYwc3Dsb",
    targetMint: QBTSTD_MINT,
    monthKey: "2026-13",
    qualificationPath: "verified-lock",
    balanceAtomic: "13946385004194",
    pkHash: "c".repeat(64),
    updatedAtSec: 1798500000,
  }));
});

test("Wave 7.5: 1-Click $0 Profile Receipt & Live 3-Bucket Pool Flow Classifier", async () => {
  const pre = await buildFreeqProfilePreimage({
    mint: QBTSTD_MINT,
    badgeType: "pq-signed",
    algId: "ml-dsa-44",
    pkHash: "d".repeat(64),
    updatedAtSec: 1798500000,
    seq: "1",
    metadata: { name: "QubitStead\nInjected", symbol: "qbtstd" },
  });
  const receipt = buildQdexProfileReceipt({ bundle: pre });
  assert.equal(receipt.symbol, "QBTSTD");
  assert.ok(receipt.text.includes("$0 forever"));
  assert.ok(receipt.text.includes("https://qubitstead.com/qdex?mint=" + QBTSTD_MINT));
  assert.ok(receipt.text.includes("https://qubitstead.com/api/v1/qdex-card.png?mint=" + QBTSTD_MINT));
  assert.ok(!receipt.name.includes("\n"));

  assert.equal(classifyPoolFlowBucket({ buys24h: 120, sells24h: 110, volume24hUsd: 50000, liquidityUsd: 40000 }).bucket, "organic-retail");
  assert.equal(classifyPoolFlowBucket({ buys24h: 50, sells24h: 3, volume24hUsd: 10000, liquidityUsd: 20000, ageHours: 2 }).bucket, "same-slot-sniper");
  assert.equal(classifyPoolFlowBucket({ buys24h: 500, sells24h: 10, volume24hUsd: 500000, liquidityUsd: 5000 }).bucket, "automated-farmer");
});

test("Wave 7.6: native SPL supply-reduction burn detection (QBTSTD + ...pump, zero false burns on arbitrary mints)", () => {
  // Real $QBTSTD Mainnet supply: 996,420,688.350457 -> 3,579,311.649543 burned (0.36%)
  const qbtBurn = computeNativeSplBurnAtomic({
    mint: QBTSTD_MINT,
    totalSupplyAtomic: 996_420_688_350_457n,
    decimals: 6,
    mintAuthority: false,
  });
  assert.equal(qbtBurn, 3_579_311_649_543n);

  const ff = classifyTrueFreeFloat({
    mint: QBTSTD_MINT,
    decimals: 6,
    totalSupplyAtomic: 996_420_688_350_457n,
    token2022Flags: { mintAuthority: false },
    accounts: [],
  });
  assert.equal(ff.burnedPct, 0.36);
  assert.equal(ff.splBurnedAtomic, "3579311649543");
  // Must NOT double-subtract splBurnedAtomic from current supply for trueFreeFloatAtomic
  assert.equal(ff.trueFreeFloatAtomic, "996420688350457");

  // Standard Pump.fun ...pump 1B launch with revoked mint authority
  assert.equal(computeNativeSplBurnAtomic({
    mint: "UVFtEXb1WmXw1iVWdKYgy4GUJZJnQuTRNvDwZ1Ppump",
    totalSupplyAtomic: 990_000_000_000_000n,
    decimals: 6,
    mintAuthority: false,
  }), 10_000_000_000_000n);

  // Arbitrary non-1B mint, active mintAuthority, non-6 decimals, or <100M supply MUST return 0n
  assert.equal(computeNativeSplBurnAtomic({ mint: "So11111111111111111111111111111111111111112", totalSupplyAtomic: 500_000_000_000_000n, decimals: 6, mintAuthority: false }), 0n);
  assert.equal(computeNativeSplBurnAtomic({ mint: QBTSTD_MINT, totalSupplyAtomic: 996_000_000_000_000n, decimals: 6, mintAuthority: true }), 0n);
  assert.equal(computeNativeSplBurnAtomic({ mint: QBTSTD_MINT, totalSupplyAtomic: 996_000_000_000_000n, decimals: 9, mintAuthority: false }), 0n);
  assert.equal(computeNativeSplBurnAtomic({ mint: QBTSTD_MINT, totalSupplyAtomic: 50_000_000_000_000n, decimals: 6, mintAuthority: false }), 0n);
});

test("Wave 7.6: evaluateOnChainRealityCheck fail-closed on missing RPC & objective verdict tiers", () => {
  // Missing / failed RPC MUST fail closed to UNVERIFIED (never green)
  const unv = evaluateOnChainRealityCheck({ freeFloat: null, pool: { buys24h: 100, sells24h: 90 } });
  assert.equal(unv.verdict, "UNVERIFIED");
  assert.equal(unv.label, "UNVERIFIED (RPC Unavailable)");

  // Clean pair with verified lock, revoked authorities, low top10, organic flow
  const clean = evaluateOnChainRealityCheck({
    freeFloat: {
      ok: true,
      trueFreeFloatPct: 90,
      realTop10Pct: 18,
      pqLockedPct: 5,
      verifiedLockedPct: 5,
      canShowGreenLockBadge: true,
      token2022Flags: { permanentDelegate: false, transferHook: false, mintAuthority: false, freezeAuthority: false, defaultAccountFrozen: false },
    },
    pool: { buys24h: 120, sells24h: 110, volume24hUsd: 60000, liquidityUsd: 40000 },
  });
  assert.equal(clean.verdict, "CLEAN");
  assert.equal(clean.label, "No On-Chain Red Flags Detected");

  // Caution pair (no lock + 32% top 10, clean authorities)
  const caution = evaluateOnChainRealityCheck({
    freeFloat: {
      ok: true,
      trueFreeFloatPct: 100,
      realTop10Pct: 32,
      pqLockedPct: 0,
      verifiedLockedPct: 0,
      canShowGreenLockBadge: false,
      token2022Flags: { permanentDelegate: false, transferHook: false, mintAuthority: false, freezeAuthority: false, defaultAccountFrozen: false },
    },
    pool: { buys24h: 120, sells24h: 110, volume24hUsd: 60000, liquidityUsd: 40000 },
  });
  assert.equal(caution.verdict, "CAUTION");
  assert.equal(caution.label, "Caution Flags");

  // High-risk pair (permanentDelegate active)
  const high = evaluateOnChainRealityCheck({
    freeFloat: {
      ok: true,
      trueFreeFloatPct: 100,
      realTop10Pct: 15,
      pqLockedPct: 0,
      verifiedLockedPct: 0,
      canShowGreenLockBadge: false,
      token2022Flags: { permanentDelegate: true, transferHook: false, mintAuthority: false, freezeAuthority: false, defaultAccountFrozen: false },
    },
    pool: { buys24h: 120, sells24h: 110, volume24hUsd: 60000, liquidityUsd: 40000 },
  });
  assert.equal(high.verdict, "HIGH_RISK");
  assert.equal(high.label, "High-Risk Flags Detected");
});

test("Wave 7.9: isValidSolanaAddress32, sumQbtstdTokenAccountsAtomic, and fail-closed evaluateQdexUsageGate", () => {
  assert.equal(isValidSolanaAddress32(QBTSTD_MINT), true);
  assert.equal(isValidSolanaAddress32("CWpHu8gJjsa4rTmPozqL4xK8e6MrHr5oJfbkyYwc3Dsb"), true);
  assert.equal(isValidSolanaAddress32("11111111111111111111111111111111"), true);
  assert.equal(isValidSolanaAddress32("not-a-wallet"), false);
  assert.equal(isValidSolanaAddress32("0OIl" + "1".repeat(30)), false);
  assert.equal(isValidSolanaAddress32("1".repeat(31)), false);
  assert.equal(isValidSolanaAddress32("1".repeat(33)), false);

  const mkAcct = (mint, amount) => ({
    account: { data: { parsed: { info: { mint, tokenAmount: { amount } } } } },
  });

  // Sums multiple $QBTSTD accounts in BigInt and ignores spoofed/other mints
  const summed = sumQbtstdTokenAccountsAtomic([
    mkAcct(QBTSTD_MINT, "600000"),
    mkAcct("So11111111111111111111111111111111111111112", "9999999999"),
    mkAcct(QBTSTD_MINT, "400000"),
    mkAcct(QBTSTD_MINT, "not-a-number"),
  ]);
  assert.equal(summed.totalAtomic, 1_000_000n);
  assert.equal(summed.totalTokensDisplay, "1");
  assert.equal(summed.accountCount, 2);

  // Fail-closed on invalid wallet
  const badWallet = evaluateQdexUsageGate({ wallet: "bad", rpcAccounts: [mkAcct(QBTSTD_MINT, "5000000")] });
  assert.equal(badWallet.unlocked, false);
  assert.equal(badWallet.reason, "invalid-wallet");

  // Fail-closed on RPC error or null accounts
  const rpcFail = evaluateQdexUsageGate({ wallet: QBTSTD_MINT, rpcAccounts: null, rpcError: "502" });
  assert.equal(rpcFail.unlocked, false);
  assert.equal(rpcFail.reason, "rpc-unavailable");

  // Insufficient balance (< 1 $QBTSTD) stays locked
  const under = evaluateQdexUsageGate({ wallet: QBTSTD_MINT, rpcAccounts: [mkAcct(QBTSTD_MINT, "999999")] });
  assert.equal(under.unlocked, false);
  assert.equal(under.reason, "insufficient-balance");

  // Exact 1.000000 $QBTSTD across 2 accounts unlocks
  const ok = evaluateQdexUsageGate({
    wallet: "CWpHu8gJjsa4rTmPozqL4xK8e6MrHr5oJfbkyYwc3Dsb",
    rpcAccounts: [mkAcct(QBTSTD_MINT, "600000"), mkAcct(QBTSTD_MINT, "400000")],
  });
  assert.equal(ok.unlocked, true);
  assert.equal(ok.reason, "holder-verified");
  assert.equal(ok.balanceAtomic, "1000000");
});

test("Wave 7.11: optional Lean 4 proofBundle validation & fail-closed Token-2022 warning preservation", async () => {
  const validBundle = {
    repoUrl: "https://github.com/Nagesy7/qubitstead-policy-vault",
    commitSha: "7e06f3c83244f8a24f6d1a5a421adf5c651938ca",
    elfSha256: "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf",
    axiomAudit: "Lean 4.37.1 · 0 sorryAx · {propext, Classical.choice, Quot.sound}",
  };
  const clean = sanitizeProofBundle(validBundle);
  assert.equal(clean.repoUrl, "https://github.com/Nagesy7/qubitstead-policy-vault");
  assert.equal(clean.verifyCommitUrl, "https://github.com/Nagesy7/qubitstead-policy-vault/tree/7e06f3c83244f8a24f6d1a5a421adf5c651938ca");
  assert.equal(sanitizeProofBundle(null), null);

  // Reject javascript:, non-GitHub hosts, bad SHAs, traversal, and extra spoofed keys
  assert.throws(() => sanitizeProofBundle({ ...validBundle, repoUrl: "javascript:alert(1)" }));
  assert.throws(() => sanitizeProofBundle({ ...validBundle, repoUrl: "https://evil.com/org/repo" }));
  assert.throws(() => sanitizeProofBundle({ ...validBundle, repoUrl: "https://github.com/org/repo/../../etc" }));
  assert.throws(() => sanitizeProofBundle({ ...validBundle, commitSha: "not40hex" }));
  assert.throws(() => sanitizeProofBundle({ ...validBundle, elfSha256: "not64hex" }));
  assert.throws(() => sanitizeProofBundle({ ...validBundle, extraField: 1 }));

  // QBTSTD:QDEX-PROFILE:v1 binds proofBundle into metaSha256 & digestHex when present
  const preNoProof = await buildFreeqProfilePreimage({
    mint: QBTSTD_MINT, badgeType: "pq-signed", algId: "ml-dsa-44",
    pkHash: "a".repeat(64), updatedAtSec: 1798500000, seq: 1,
    metadata: { name: "QubitStead", symbol: "QBTSTD" },
  });
  const preWithProof = await buildFreeqProfilePreimage({
    mint: QBTSTD_MINT, badgeType: "pq-signed", algId: "ml-dsa-44",
    pkHash: "a".repeat(64), updatedAtSec: 1798500000, seq: 1,
    metadata: { name: "QubitStead", symbol: "QBTSTD" },
    proofBundle: validBundle,
  });
  assert.notEqual(preNoProof.digestHex, preWithProof.digestHex);
  assert.equal(preWithProof.proofBundle.commitSha, validBundle.commitSha);

  // CRITICAL FAIL-CLOSED RULE: attaching proofBundle NEVER overrides or suppresses permanentDelegate / transferHook warnings!
  const flagged = evaluateOnChainRealityCheck({
    freeFloat: {
      ok: true,
      trueFreeFloatPct: 90,
      realTop10Pct: 15,
      pqLockedPct: 0,
      verifiedLockedPct: 0,
      canShowGreenLockBadge: false,
      token2022Flags: { permanentDelegate: true, transferHook: true, mintAuthority: false, freezeAuthority: false, defaultAccountFrozen: false },
    },
    proofBundle: validBundle,
  });
  assert.equal(flagged.verdict, "HIGH_RISK", "proofBundle must NEVER suppress HIGH_RISK permanentDelegate verdict");
  assert.equal(flagged.formalProof.badgeLabel, "Formal Proof Attached (Verify)");
  assert.equal(flagged.formalProof.verifyCommitUrl, clean.verifyCommitUrl);

  // Malformed proofBundle in evaluateOnChainRealityCheck degrades safely to null without crashing
  const badProofEval = evaluateOnChainRealityCheck({
    freeFloat: {
      ok: true, trueFreeFloatPct: 90, realTop10Pct: 15, pqLockedPct: 0, verifiedLockedPct: 0, canShowGreenLockBadge: false,
      token2022Flags: { permanentDelegate: false, transferHook: true, mintAuthority: false, freezeAuthority: false, defaultAccountFrozen: false },
    },
    proofBundle: { repoUrl: "javascript:alert(1)", commitSha: "bad", elfSha256: "bad" },
  });
  assert.equal(badProofEval.formalProof, null);
  assert.equal(badProofEval.verdict, "CAUTION");
});

test("Wave 7.12: QDex live traffic milestone helper (1000/day target, clamped progress, checkoutLive hardcoded false)", () => {
  assert.equal(QDEX_BOOST_UNLOCK_DAILY_PV, 1000);

  // Fail-closed when usage-stats is unavailable or !ok
  const unavail = evaluateQdexBoostMilestone(null);
  assert.equal(unavail.available, false);
  assert.equal(unavail.checkoutLive, false);
  assert.equal(unavail.statusLabel, "Live traffic stats temporarily unavailable");

  const notOk = evaluateQdexBoostMilestone({ ok: false });
  assert.equal(notOk.available, false);
  assert.equal(notOk.checkoutLive, false);

  // Partial progress
  const mid = evaluateQdexBoostMilestone({
    ok: true,
    today: { routes: { "/qdex": 250 } },
    totals7d: { pageviews: 1840, routes: { "/qdex": 610 } },
  });
  assert.equal(mid.available, true);
  assert.equal(mid.todayQdexPv, 250);
  assert.equal(mid.weekQdexPv, 610);
  assert.equal(mid.weekSitePv, 1840);
  assert.equal(mid.progressValue, 250);
  assert.equal(mid.pct, 25);
  assert.equal(mid.milestoneReached, false);
  assert.equal(mid.checkoutLive, false);

  // Reached & over-target: progress clamped to 1000 / 100%, checkoutLive STILL false!
  const over = computeQdexBoostMilestone(2500);
  assert.equal(over.progressValue, 1000);
  assert.equal(over.pct, 100);
  assert.equal(over.milestoneReached, true);
  assert.equal(over.checkoutLive, false);
  assert.ok(over.statusLabel.includes("Milestone Reached"));

  // Negative / NaN sanitized safely to 0
  const neg = computeQdexBoostMilestone(-42);
  assert.equal(neg.todayQdexPv, 0);
  assert.equal(neg.progressValue, 0);
  assert.equal(neg.checkoutLive, false);
});

/* ── Wave 7.13: Deterministic Extraction Risk + Live KV Profile Policy & Canonical $QBTSTD ── */
test("Wave 7.13: decodeBase58To32Bytes decodes valid 32-byte Solana addresses and rejects invalid ones", () => {
  const decoded = decodeBase58To32Bytes(QBTSTD_MINT);
  assert.ok(decoded instanceof Uint8Array && decoded.length === 32);
  assert.equal(decodeBase58To32Bytes("not-a-valid-address"), null);
  assert.equal(decodeBase58To32Bytes(""), null);
});

test("Wave 7.13: evaluateExtractionRisk is 100% deterministic across HIGH / ELEVATED / LOW / UNVERIFIED", () => {
  const unv = evaluateExtractionRisk({ freeFloat: null, pool: null });
  assert.equal(unv.level, "UNVERIFIED");
  assert.match(unv.line, /Extraction Risk: UNVERIFIED/);

  const high = evaluateExtractionRisk({
    freeFloat: {
      ok: true,
      token2022Flags: { permanentDelegate: false, mintAuthority: false, freezeAuthority: false },
      realTop10Pct: 54.2,
      canShowGreenLockBadge: false,
      pqLockedPct: 0,
      verifiedLockedPct: 0,
    },
    pool: { buys24h: 1200, sells24h: 1200, volume24hUsd: 500000, liquidityUsd: 5000 },
  });
  assert.equal(high.level, "HIGH");
  assert.equal(high.tone, "bad");
  assert.match(high.line, /Extraction Risk: HIGH/);
  assert.match(high.line, /54.2%/);
  assert.match(high.line, /no verified non-cancelable dev lock/);

  const elevated = evaluateExtractionRisk({
    freeFloat: {
      ok: true,
      token2022Flags: { permanentDelegate: false, mintAuthority: false, freezeAuthority: false },
      realTop10Pct: 35.0,
      canShowGreenLockBadge: false,
      pqLockedPct: 0,
      verifiedLockedPct: 0,
    },
    pool: { buys24h: 60, sells24h: 40, volume24hUsd: 50000, liquidityUsd: 40000 },
  });
  assert.equal(elevated.level, "ELEVATED");
  assert.equal(elevated.tone, "warn");

  const low = evaluateExtractionRisk({
    freeFloat: {
      ok: true,
      token2022Flags: { permanentDelegate: false, mintAuthority: false, freezeAuthority: false },
      realTop10Pct: 18.2,
      canShowGreenLockBadge: true,
      pqLockedPct: 0,
      verifiedLockedPct: 1.4,
    },
    pool: { buys24h: 80, sells24h: 55, volume24hUsd: 45000, liquidityUsd: 60000 },
  });
  assert.equal(low.level, "LOW");
  assert.equal(low.tone, "ok");
  assert.match(low.line, /Extraction Risk: LOW/);
});

test("Wave 7.13: evaluateOnChainRealityCheck embeds extractionRisk cleanly", () => {
  const res = evaluateOnChainRealityCheck({
    freeFloat: {
      ok: true,
      token2022Flags: { permanentDelegate: false, mintAuthority: false, freezeAuthority: false, transferHook: false, defaultAccountFrozen: false },
      realTop10Pct: 22.5,
      trueFreeFloatPct: 77.5,
      canShowGreenLockBadge: true,
      pqLockedPct: 0,
      verifiedLockedPct: 1.4,
    },
    pool: { buys24h: 90, sells24h: 60, volume24hUsd: 50000, liquidityUsd: 80000 },
  });
  assert.equal(res.extractionRisk.level, "LOW");
  assert.match(res.extractionRisk.line, /Extraction Risk: LOW/);
});

test("Wave 7.13: validateQdexProfileUpdatePolicy enforces $QBTSTD lock, owner lock, seq & timestamp anti-rollback", () => {
  assert.equal(QDEX_PROFILE_MAX_BODY_BYTES, 8192);
  assert.equal(CANONICAL_QBTSTD_PROFILE.mint, QBTSTD_MINT);
  assert.equal(CANONICAL_QBTSTD_PROFILE.canonicalLocked, true);

  const now = 1800000000;
  // 1. Canonical $QBTSTD overwrite hard-blocked (403)
  const qbt = validateQdexProfileUpdatePolicy({
    incoming: { mint: QBTSTD_MINT, badgeType: "pq-signed", signerRef: "a".repeat(64), seq: "2", updatedAtSec: now },
    existing: null,
    nowSec: now,
  });
  assert.equal(qbt.ok, false);
  assert.equal(qbt.status, 403);

  // 2. Fresh publish accepted
  const mint = "So11111111111111111111111111111111111111112";
  const ownerA = "a".repeat(64);
  const ownerB = "b".repeat(64);
  const first = validateQdexProfileUpdatePolicy({
    incoming: { mint, badgeType: "pq-signed", signerRef: ownerA, seq: "1", updatedAtSec: now },
    existing: null,
    nowSec: now,
  });
  assert.equal(first.ok, true);

  // 3. Owner hijack rejected (403)
  const existing = { mint, badgeType: "pq-signed", signerRef: ownerA, seq: "1", updatedAtSec: now };
  const hijack = validateQdexProfileUpdatePolicy({
    incoming: { mint, badgeType: "pq-signed", signerRef: ownerB, seq: "2", updatedAtSec: now + 10 },
    existing,
    nowSec: now + 10,
  });
  assert.equal(hijack.ok, false);
  assert.equal(hijack.status, 403);

  // 4. Seq rollback/replay rejected (409)
  const replay = validateQdexProfileUpdatePolicy({
    incoming: { mint, badgeType: "pq-signed", signerRef: ownerA, seq: "1", updatedAtSec: now + 10 },
    existing,
    nowSec: now + 10,
  });
  assert.equal(replay.ok, false);
  assert.equal(replay.status, 409);

  // 5. Timestamp rollback rejected (409)
  const tsRollback = validateQdexProfileUpdatePolicy({
    incoming: { mint, badgeType: "pq-signed", signerRef: ownerA, seq: "2", updatedAtSec: now - 5 },
    existing,
    nowSec: now + 10,
  });
  assert.equal(tsRollback.ok, false);
  assert.equal(tsRollback.status, 409);

  // 6. Valid monotonic update by same owner accepted
  const validUpd = validateQdexProfileUpdatePolicy({
    incoming: { mint, badgeType: "pq-signed", signerRef: ownerA, seq: "2", updatedAtSec: now + 10 },
    existing,
    nowSec: now + 10,
  });
  assert.equal(validUpd.ok, true);
});

/* ── Wave 7.14: Community Giveback Pack (All 5 Features) ── */
test("Wave 7.14 #1: 0%-Fee SOL Rent Reclaimer classifier skips unsafe accounts & invariant blocks any fee/non-CloseAccount ix", () => {
  const owner = "So11111111111111111111111111111111111111112";
  const other = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const okSpl = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";
  const okT22 = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263";
  const nonZero = "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH";
  const frozen = "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa";
  const badAuth = "LocpQgucEQHbqNABEYvBvwoxCPsSbG91A1QaQhQQqjn";
  const withheld = "strmRqUCoQUgGUan5YhzUZa6KqdzwX5L6FpUxfmKg5m";
  const confTx = "CWpHu8gJjsa4rTmPozqL4xK8e6MrHr5oJfbkyYwc3Dsb";

  const mkRow = (pubkey, programId, info, lamports = 2039280) => ({
    pubkey,
    account: { owner: programId, lamports, data: { parsed: { info } } },
  });

  const res = classifyReclaimableTokenAccounts({
    owner,
    accounts: [
      mkRow(okSpl, SPL_TOKEN_PROGRAM_ID, { owner, mint: other, state: "initialized", tokenAmount: { amount: "0" } }),
      mkRow(okT22, TOKEN_2022_PROGRAM_ID, { owner, mint: other, state: "initialized", tokenAmount: { amount: "0" }, extensions: [{ extension: "transferFeeAmount", state: { withheldAmount: "0" } }] }),
      mkRow(nonZero, SPL_TOKEN_PROGRAM_ID, { owner, mint: other, state: "initialized", tokenAmount: { amount: "100" } }),
      mkRow(frozen, SPL_TOKEN_PROGRAM_ID, { owner, mint: other, state: "frozen", tokenAmount: { amount: "0" } }),
      mkRow(badAuth, SPL_TOKEN_PROGRAM_ID, { owner, mint: other, state: "initialized", closeAuthority: other, tokenAmount: { amount: "0" } }),
      mkRow(withheld, TOKEN_2022_PROGRAM_ID, { owner, mint: other, state: "initialized", tokenAmount: { amount: "0" }, extensions: [{ extension: "transferFeeAmount", state: { withheldAmount: "50" } }] }),
      mkRow(confTx, TOKEN_2022_PROGRAM_ID, { owner, mint: other, state: "initialized", tokenAmount: { amount: "0" }, extensions: [{ extension: "confidentialTransferAccount", state: {} }] }),
    ],
  });
  assert.equal(res.feePct, 0);
  assert.equal(res.reclaimable.length, 2);
  assert.equal(res.skipped.length, 5);
  assert.equal(res.totalReclaimLamports, String(2039280 * 2));

  const batches = batchZeroFeeReclaimInstructions({ owner, reclaimableAccounts: res.reclaimable });
  assert.equal(batches.length, 1);
  assert.equal(batches[0].instructions.length, 2);

  // Hard invariant must reject SystemProgram fee transfer, wrong destination, or non-opcode-9
  assert.throws(() => assertZeroFeeReclaimBatchInvariant({
    owner,
    instructions: [{ programId: "11111111111111111111111111111111", keys: [], data: new Uint8Array([2]) }],
  }), /non-token programId/);

  const badDest = buildZeroFeeCloseAccountInstruction({ tokenAccount: okSpl, owner, programId: SPL_TOKEN_PROGRAM_ID });
  badDest.keys[1].pubkey = other;
  assert.throws(() => assertZeroFeeReclaimBatchInvariant({ owner, instructions: [badDest] }), /destination MUST equal owner/);
});

test("Wave 7.14 #2: Honest Builder Leaderboard is deterministic, zero pay-to-win, and hard-caps dangerous tokens", () => {
  const clean = scoreHonestBuilderToken({
    mint: QBTSTD_MINT,
    name: "QubitStead",
    symbol: "QBTSTD",
    freeFloat: {
      ok: true,
      token2022Flags: { permanentDelegate: false, mintAuthority: false, freezeAuthority: false, transferHook: false, defaultAccountFrozen: false },
      realTop10Pct: 18,
      trueFreeFloatPct: 80,
      canShowGreenLockBadge: true,
      pqLockedPct: 1.4,
      verifiedLockedPct: 0,
    },
    pool: { buys24h: 100, sells24h: 70, volume24hUsd: 60000, liquidityUsd: 80000 },
  });
  const rugged = scoreHonestBuilderToken({
    mint: "So11111111111111111111111111111111111111112",
    name: "Bad",
    symbol: "BAD",
    freeFloat: {
      ok: true,
      token2022Flags: { permanentDelegate: true, mintAuthority: false, freezeAuthority: false, transferHook: false, defaultAccountFrozen: false },
      realTop10Pct: 10,
      trueFreeFloatPct: 90,
      canShowGreenLockBadge: true,
      pqLockedPct: 5,
      verifiedLockedPct: 0,
    },
    pool: { buys24h: 100, sells24h: 70, volume24hUsd: 60000, liquidityUsd: 80000 },
  });
  assert.equal(clean.payToWinWeight, 0);
  assert.equal(clean.score, 100);
  assert.equal(rugged.capped, true);
  assert.ok(rugged.score <= 25);
  const ranked = rankHonestBuilderLeaderboard([rugged, clean]);
  assert.equal(ranked[0].mint, QBTSTD_MINT);
});

test("Wave 7.14 #3: Public Farmer Watchlist seed & evidence-gated submission validation", () => {
  assert.equal(SEEDED_FARMER_WATCHLIST[0].address, "5ZuV8eqkvzYFVEKbLvGBdexL2tFv7E5BCd2HZpjqbdg");
  const hits = matchFarmerWatchlist(["5ZuV8eqkvzYFVEKbLvGBdexL2tFv7E5BCd2HZpjqbdg", QBTSTD_MINT]);
  assert.equal(hits.length, 1);

  const badSig = validateWatchlistSubmission({
    address: "5ZuV8eqkvzYFVEKbLvGBdexL2tFv7E5BCd2HZpjqbdg",
    evidenceTx: "not-a-64-byte-sig",
    category: "automated-farmer",
    reason: "Repeated extraction pattern observed on-chain.",
  });
  assert.equal(badSig.ok, false);

  const validSig64 = "1".repeat(64);
  const okSub = validateWatchlistSubmission({
    address: "5ZuV8eqkvzYFVEKbLvGBdexL2tFv7E5BCd2HZpjqbdg",
    evidenceTx: validSig64,
    category: "automated-farmer",
    reason: "Repeated same-slot bundle extraction verified on-chain.",
  });
  assert.equal(okSub.ok, true);
});

test("Wave 7.14 #5: QBTSTD:DEV-ANNOUNCE:v1 preimage & owner-key/anti-replay policy", async () => {
  const mint = "So11111111111111111111111111111111111111112";
  const ownerPk = "a".repeat(64);
  const now = 1800000000;
  const pre = await buildDevAnnouncementPreimage({
    mint,
    badgeType: "pq-signed",
    algId: "falcon-512",
    pkHash: ownerPk,
    issuedAtSec: now,
    seq: "1",
    message: "Liquidity lock extended 12 months.",
  });
  assert.match(pre.canonical, /^QBTSTD:DEV-ANNOUNCE:v1|/);

  const noProf = validateDevAnnouncementPolicy({ incoming: pre, existingProfile: null, nowSec: now });
  assert.equal(noProf.status, 404);

  const wrongOwner = validateDevAnnouncementPolicy({
    incoming: pre,
    existingProfile: { badgeType: "pq-signed", signerRef: "b".repeat(64) },
    nowSec: now,
  });
  assert.equal(wrongOwner.status, 403);

  const ok = validateDevAnnouncementPolicy({
    incoming: pre,
    existingProfile: { badgeType: "pq-signed", signerRef: ownerPk },
    nowSec: now,
  });
  assert.equal(ok.ok, true);

  const replay = validateDevAnnouncementPolicy({
    incoming: pre,
    existingProfile: { badgeType: "pq-signed", signerRef: ownerPk },
    existingAnnounce: { seq: "1", issuedAtSec: now },
    nowSec: now + 5,
  });
  assert.equal(replay.status, 409);
});

/* ── Wave 7.15: Staked-SOL Quantum Exposure + Multi-Wallet Trapped-Rent Anti-Seed-Phrase Guard ── */
test("Wave 7.15: parsePublicSolanaAddressList rejects seed phrases, JSON keypairs, 64B secret keys, and >10 addresses", () => {
  const seed12 = "abandon ability able about above absent absorb abstract absurd abuse access accident";
  const rSeed = parsePublicSolanaAddressList(seed12);
  assert.equal(rSeed.ok, false);
  assert.equal(rSeed.secretDetected, true);
  assert.match(rSeed.error, /never paste seed phrases/i);

  const jsonKp = "[" + Array.from({ length: 64 }, (_, i) => i).join(",") + "]";
  const rKp = parsePublicSolanaAddressList(jsonKp);
  assert.equal(rKp.ok, false);
  assert.equal(rKp.secretDetected, true);

  const secret64B = "1".repeat(64);
  const r64 = parsePublicSolanaAddressList(secret64B);
  assert.equal(r64.ok, false);
  assert.equal(r64.secretDetected, true);

  // Deduplicates valid public addresses
  const ok = parsePublicSolanaAddressList(QBTSTD_MINT + "\n" + QBTSTD_MINT + ", So11111111111111111111111111111111111111112");
  assert.equal(ok.ok, true);
  assert.equal(ok.addresses.length, 2);

  // Enforces <= 10 unique addresses cap
  const eleven = [
    QBTSTD_MINT,
    "So11111111111111111111111111111111111111112",
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
    "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
    "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH",
    "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa",
    "LocpQgucEQHbqNABEYvBvwoxCPsSbG91A1QaQhQQqjn",
    "strmRqUCoQUgGUan5YhzUZa6KqdzwX5L6FpUxfmKg5m",
    "CWpHu8gJjsa4rTmPozqL4xK8e6MrHr5oJfbkyYwc3Dsb",
    "5ZuV8eqkvzYFVEKbLvGBdexL2tFv7E5BCd2HZpjqbdg",
  ].join("\n");
  const over10 = parsePublicSolanaAddressList(eleven);
  assert.equal(over10.ok, false);
  assert.match(over10.error, /Maximum 10/);
});

test("Wave 7.15: summarizeStakedSolExposure sums staked SOL + liquid SOL and fails closed when RPC unavailable", () => {
  const unv = summarizeStakedSolExposure({ liquidLamports: 1_500_000_000, stakeAccounts: null });
  assert.equal(unv.available, false);
  assert.equal(unv.stakedSol, 0);

  const ok = summarizeStakedSolExposure({
    liquidLamports: 2_000_000_000,
    stakeAccounts: [
      { pubkey: "So11111111111111111111111111111111111111112", stateDiscriminant: 2, account: { lamports: 5_000_000_000 } },
      { pubkey: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", stateDiscriminant: 1, account: { lamports: 3_500_000_000 } },
      { pubkey: "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", stateDiscriminant: 0, account: { lamports: 9_000_000_000 } },
      { pubkey: "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263", stateDiscriminant: 3, account: { lamports: 4_000_000_000 } },
    ],
  });
  assert.equal(ok.available, true);
  assert.equal(ok.stakeAccountCount, 2);
  assert.equal(ok.stakedSol, 8.5);
  assert.equal(ok.totalExposedSol, 10.5);
  assert.equal(ok.coldStakeOpcode, "0x18");
});

/* ── Wave 7.16: Offline Direct-to-RPC Vault Recovery Kit & Hard Cluster Isolation ── */
test("Wave 7.16: validateRecoveryClusterIsolation blocks devnet<->mainnet cross-wiring, secret keys, and non-HTTPS RPC", () => {
  // Devnet cluster with Mainnet program ID -> BLOCKED
  const cross1 = validateRecoveryClusterIsolation({
    cluster: "devnet",
    programId: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa",
    rpcUrl: "https://api.devnet.solana.com",
  });
  assert.equal(cross1.ok, false);
  assert.match(cross1.errors.join(" "), /not allowlisted/);

  // Devnet cluster with Mainnet RPC URL -> BLOCKED
  const cross2 = validateRecoveryClusterIsolation({
    cluster: "devnet",
    programId: "HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP",
    rpcUrl: "https://api.mainnet-beta.solana.com",
  });
  assert.equal(cross2.ok, false);
  assert.match(cross2.errors.join(" "), /cannot target a mainnet RPC/i);

  // Mainnet cluster with Devnet RPC URL -> BLOCKED
  const cross3 = validateRecoveryClusterIsolation({
    cluster: "mainnet-beta",
    programId: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa",
    rpcUrl: "https://api.devnet.solana.com",
  });
  assert.equal(cross3.ok, false);
  assert.match(cross3.errors.join(" "), /cannot target a devnet/i);

  // Missing cluster (no silent fallback) -> BLOCKED
  const noCluster = validateRecoveryClusterIsolation({
    programId: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa",
    rpcUrl: "https://api.mainnet-beta.solana.com",
  });
  assert.equal(noCluster.ok, false);

  // Valid Mainnet v3 isolation -> OK
  const ok = validateRecoveryClusterIsolation({
    cluster: "mainnet-beta",
    programId: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa",
    rpcUrl: "https://api.mainnet-beta.solana.com",
    vaultAddress: QBTSTD_MINT,
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.programInfo.elfSha256, "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf");
});

test("Wave 7.16: buildVaultRecoveryReceipt & verifyVaultRecoveryReceipt verify canonical SHA-256 and detect tampering", async () => {
  const receipt = await buildVaultRecoveryReceipt({
    cluster: "mainnet-beta",
    programId: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa",
    rpcUrl: "https://api.mainnet-beta.solana.com",
    vaultAddress: QBTSTD_MINT,
    scheme: "falcon-512",
    pqPubkeyHashHex: "a".repeat(64),
    createdAtSec: 1767050000,
  });
  assert.equal(receipt.domain, "QBTSTD:VAULT-RECEIPT:v1");
  assert.equal(receipt.containsPrivateKeys, false);

  const v1 = await verifyVaultRecoveryReceipt(receipt);
  assert.equal(v1.ok, true);

  // Tamper with vaultAddress -> MUST FAIL
  const tampered = { ...receipt, vaultAddress: "So11111111111111111111111111111111111111112" };
  const v2 = await verifyVaultRecoveryReceipt(tampered);
  assert.equal(v2.ok, false);
  assert.match(v2.errors.join(" "), /receiptSha256/);

  // Direct-to-RPC CLI kit includes explicit cluster, program-id, and RPC URL
  const kit = buildOfflineDirectRpcCommands({
    cluster: "devnet",
    programId: "HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP",
    rpcUrl: "https://api.devnet.solana.com",
    vaultAddress: QBTSTD_MINT,
  });
  assert.equal(kit.commands.length, 4);
  assert.match(kit.commands[0].cmd, /HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP/);
  assert.match(kit.commands[0].cmd, /api.devnet.solana.com/);
});

test("Wave 7.16 r2: recovery isolation rejects shell-injection RPC URLs, embedded credentials, and pasted secrets", () => {
  const base = { cluster: "mainnet-beta", programId: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa" };
  for (const rpcUrl of [
    "https://rpc.example.com/$(id)",
    "https://rpc.example.com/a;id",
    "https://rpc.example.com/`id`",
    "https://rpc.example.com/?a=1&b=2",
    "https://rpc.example.com/a|b",
    "https://rpc.example.com/'x'",
    "https://user:pass@rpc.example.com",
  ]) {
    const r = validateRecoveryClusterIsolation({ ...base, rpcUrl });
    assert.equal(r.ok, false, rpcUrl);
  }
  assert.throws(() => buildOfflineDirectRpcCommands({ ...base, rpcUrl: "https://rpc.example.com/$(whoami)", vaultAddress: QBTSTD_MINT }));

  const seed = "abandon ability able about above absent absorb abstract absurd abuse access accident";
  const hex128 = "ab".repeat(64);
  const kp = "[" + Array.from({ length: 64 }, (_, i) => i).join(",") + "]";
  for (const secret of [seed, hex128, kp, "1".repeat(64)]) {
    const r = validateRecoveryClusterIsolation({ ...base, rpcUrl: "https://api.mainnet-beta.solana.com", destinationAddress: secret });
    assert.equal(r.ok, false);
    assert.match(r.errors[0], /Secret key or seed phrase material detected/);
  }
  const h = parsePublicSolanaAddressList(hex128);
  assert.equal(h.secretDetected, true);
});

test("Wave 7.16 r2: verifyVaultRecoveryReceipt requires explicit containsPrivateKeys === false", async () => {
  const receipt = await buildVaultRecoveryReceipt({
    cluster: "mainnet-beta",
    programId: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa",
    rpcUrl: "https://api.mainnet-beta.solana.com",
    vaultAddress: QBTSTD_MINT,
    pqPubkeyHashHex: "b".repeat(64),
    createdAtSec: 1767050000,
  });
  const { containsPrivateKeys, ...missing } = receipt;
  const r = await verifyVaultRecoveryReceipt(missing);
  assert.equal(r.ok, false);
  assert.match(r.errors.join(" "), /containsPrivateKeys/);
});

test("Wave 7.16 r4: verifyVaultRecoveryReceipt rejects receipts carrying extra secret fields or nested objects", async () => {
  const receipt = await buildVaultRecoveryReceipt({
    cluster: "mainnet-beta",
    programId: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa",
    rpcUrl: "https://api.mainnet-beta.solana.com",
    vaultAddress: QBTSTD_MINT,
    pqPubkeyHashHex: "c".repeat(64),
    createdAtSec: 1767050000,
  });
  assert.equal((await verifyVaultRecoveryReceipt(receipt)).ok, true);
  const bytes = Array.from({ length: 64 }, (_, i) => i);
  for (const extra of [
    { secretKey: bytes },
    { note: "abandon ability able about above absent absorb abstract absurd abuse access accident" },
    { backup: "ab".repeat(64) },
    { blob: "[" + bytes.join(",") + "]" },
    { nested: { anything: 1 } },
  ]) {
    const r = await verifyVaultRecoveryReceipt({ ...receipt, ...extra });
    assert.equal(r.ok, false, JSON.stringify(Object.keys(extra)));
    assert.match(r.errors[0], /Unknown receipt field/);
  }
  // Secret smuggled inside an allowlisted field is still caught by the value scan
  const smuggled = await verifyVaultRecoveryReceipt({ ...receipt, programLabel: "ab".repeat(64) });
  assert.equal(smuggled.ok, false);
  assert.match(smuggled.errors[0], /Secret key material detected/);
});

// ---------------------------------------------------------------------------
// Wave 7.17 — Local Policy-Vault v3 Rule Simulator (agent spending-limit sandbox)
// ---------------------------------------------------------------------------
const V3SIM_A = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const V3SIM_B = "11111111111111111111111111111111";
const V3SIM_C = "Sysvar1nstructions1111111111111111111111111";
const v3simPolicy = (o = {}) => ({ perTxCapLamports: 50000000n, maxWinLamports: 100000000n, maxWinOps: 10, allowlist: [V3SIM_A, V3SIM_B], ...o });

test("7.17 sim: demo script gives pass, pass, window-cap reject (ERR_VELOCITY_CAP_EXCEEDED 121)", () => {
  const p = v3simPolicy();
  const d = buildV3AgentDemoAttempts(p, [V3SIM_A, V3SIM_B]);
  assert.equal(d.ok, true);
  const r = simulateV3AgentSpend(p, d.attempts);
  assert.equal(r.ok, true);
  assert.equal(r.label, "Local Policy-Vault v3 Rule Simulator");
  assert.deepEqual(r.results.map((x) => x.ok), [true, true, false]);
  const rej = r.results[2];
  assert.equal(rej.errorName, "ERR_VELOCITY_CAP_EXCEEDED");
  assert.equal(rej.errorCode, 121);
  assert.equal(rej.rule, "windowLamports");
  assert.equal(rej.enforcedBy, "policy-vault-v3");
  assert.ok(rej.linkRefs.some((l) => l.url.startsWith("https://solscan.io/account/G23M") && /ERR_VELOCITY_CAP_EXCEEDED \(121\)/.test(l.label)));
  assert.ok(rej.linkRefs.some((l) => l.url.endsWith("formal-proofs/PolicyVaultV3.lean#L71")));
  assert.equal(r.finalState.winSpentLamports, 100000000n);
});

test("7.17 sim: per-tx cap reject on attempt 3 when the window cap is far above (ERR_CAP_EXCEEDED 109)", () => {
  const p = v3simPolicy({ maxWinLamports: 1000000000n });
  const d = buildV3AgentDemoAttempts(p, [V3SIM_A]);
  const r = simulateV3AgentSpend(p, d.attempts);
  assert.deepEqual(r.results.map((x) => x.ok), [true, true, false]);
  assert.equal(r.results[2].errorName, "ERR_CAP_EXCEEDED");
  assert.equal(r.results[2].errorCode, 109);
  assert.equal(r.results[2].rule, "perTxCap");
  assert.ok(r.results[2].linkRefs.some((l) => l.url.startsWith("https://solscan.io/account/G23M") && /0x13.*ERR_CAP_EXCEEDED \(109\)/.test(l.label)));
  // Boundary: exactly the cap passes, cap + 1 fails.
  const b = simulateV3AgentSpend(p, [{ amountLamports: 50000000n, destination: V3SIM_A }, { amountLamports: 50000001n, destination: V3SIM_A }]);
  assert.equal(b.results[0].ok, true);
  assert.equal(b.results[1].errorName, "ERR_CAP_EXCEEDED");
});

test("7.17 sim: window op-count limit rejects (ERR_VELOCITY_CAP_EXCEEDED 121)", () => {
  const p = v3simPolicy({ maxWinOps: 2 });
  const d = buildV3AgentDemoAttempts(p, [V3SIM_A]);
  const r = simulateV3AgentSpend(p, d.attempts);
  assert.deepEqual(r.results.map((x) => x.ok), [true, true, false]);
  assert.equal(r.results[2].rule, "windowOps");
  assert.equal(r.results[2].errorCode, 121);
  assert.ok(r.results[2].linkRefs.some((l) => l.url.startsWith("https://solscan.io/account/G23M") && /ERR_VELOCITY_CAP_EXCEEDED \(121\)/.test(l.label)));
});

test("7.17 sim: window resets after 9,000 slots, like lib.rs", () => {
  const p = v3simPolicy();
  const r = simulateV3AgentSpend(p, [
    { amountLamports: 50000000n, destination: V3SIM_A, slot: 100 },
    { amountLamports: 50000000n, destination: V3SIM_A, slot: 200 },
    { amountLamports: 50000000n, destination: V3SIM_A, slot: 9099 },
    { amountLamports: 50000000n, destination: V3SIM_A, slot: 9101 },
  ]);
  assert.deepEqual(r.results.map((x) => x.ok), [true, true, false, true]);
  assert.equal(r.results[2].rule, "windowLamports");
});

test("7.17 sim: window limits of 0 are off, matching lib.rs", () => {
  const p = v3simPolicy({ maxWinLamports: 0n, maxWinOps: 0 });
  const r = simulateV3AgentSpend(p, Array.from({ length: 5 }, () => ({ amountLamports: 50000000n, destination: V3SIM_A })));
  assert.ok(r.results.every((x) => x.ok));
});

test("7.17 sim: freeze (kill switch) rejects every further attempt with ERR_FROZEN 101, before cap checks", () => {
  const p = v3simPolicy();
  const d = buildV3AgentDemoAttempts(p, [V3SIM_A]);
  const r = simulateV3AgentSpend(p, [
    ...d.attempts,
    { amountLamports: 1n, destination: V3SIM_A, freezeBefore: true },
    { amountLamports: 999000000000n, destination: V3SIM_B },
    { amountLamports: 1n, destination: V3SIM_A },
  ]);
  assert.deepEqual(r.results.map((x) => x.ok), [true, true, false, false, false, false]);
  for (const x of r.results.slice(3)) {
    assert.equal(x.errorName, "ERR_FROZEN");
    assert.equal(x.errorCode, 101);
    assert.ok(x.linkRefs.some((l) => l.url.startsWith("https://solscan.io/account/G23M") && /ERR_FROZEN \(101\)/.test(l.label)));
    assert.ok(x.linkRefs.some((l) => l.url.endsWith("formal-proofs/PolicyVaultV3.lean#L76")));
  }
  const pre = simulateV3AgentSpend(v3simPolicy({ frozen: true }), d.attempts);
  assert.ok(pre.results.every((x) => x.errorName === "ERR_FROZEN"));
});

test("7.17 sim: allowlist is agent-side only and never reported as a v3 error", () => {
  const p = v3simPolicy();
  const r = simulateV3AgentSpend(p, [{ amountLamports: 1000n, destination: V3SIM_C }]);
  const x = r.results[0];
  assert.equal(x.ok, false);
  assert.equal(x.enforcedBy, "agent-side-only");
  assert.equal(x.errorName, null);
  assert.equal(x.errorCode, null);
  assert.equal(x.agentSideAllowlist, "not-listed");
  assert.deepEqual(x.linkRefs, []);
  assert.match(x.reason, /no destination allowlist/);
  // Agent-side block does not consume window budget.
  const r2 = simulateV3AgentSpend(p, [{ amountLamports: 1000n, destination: V3SIM_C }, { amountLamports: 50000000n, destination: V3SIM_A }]);
  assert.equal(r2.results[1].ok, true);
  assert.equal(r2.finalState.winOps, 1n);
  // r3: the agent refuses an unlisted destination before submitting, so even a frozen vault shows the agent-side refusal.
  const r3 = simulateV3AgentSpend(v3simPolicy({ frozen: true }), [{ amountLamports: 1000n, destination: V3SIM_C }]);
  assert.equal(r3.results[0].enforcedBy, "agent-side-only");
  assert.equal(r3.results[0].errorName, null);
});

test("7.17 sim: self-transfer to the vault is ERR_SELF_TRANSFER 122", () => {
  const r = simulateV3AgentSpend(v3simPolicy({ vaultAddress: V3SIM_B }), [{ amountLamports: 1n, destination: V3SIM_B }]);
  assert.equal(r.results[0].errorName, "ERR_SELF_TRANSFER");
  assert.equal(r.results[0].errorCode, 122);
});

test("7.17 sim: invalid inputs fail closed (negative, NaN, Infinity, floats, junk, overflow)", () => {
  for (const bad of [-1, -1n, NaN, Infinity, -Infinity, 1.5, "abc", "", "1e9", "0x10", "9".repeat(21), null, {}, []]) {
    const r = simulateV3AgentSpend(v3simPolicy({ perTxCapLamports: bad }), []);
    assert.equal(r.ok, false, "policy cap " + String(bad));
    const a = simulateV3AgentSpend(v3simPolicy(), [{ amountLamports: bad, destination: V3SIM_A }]);
    if (bad === null) {
      assert.equal(a.results[0].ok, false);
    } else {
      assert.equal(a.results[0].ok, false, "attempt " + String(bad));
      assert.equal(a.results[0].enforcedBy, "input-check");
    }
  }
  assert.equal(simulateV3AgentSpend(null, []).ok, false);
  assert.equal(simulateV3AgentSpend(v3simPolicy(), "nope").ok, false);
  assert.equal(simulateV3AgentSpend(v3simPolicy({ maxWinOps: 2n ** 32n }), []).ok, false);
  assert.equal(simulateV3AgentSpend(v3simPolicy({ frozen: "yes" }), []).ok, false);
  const badAttempt = simulateV3AgentSpend(v3simPolicy(), [null]);
  assert.equal(badAttempt.results[0].ok, false);
  // A rejected invalid attempt never counts as a spend.
  const mixed = simulateV3AgentSpend(v3simPolicy(), [{ amountLamports: -5, destination: V3SIM_A }]);
  assert.equal(mixed.finalState.winOps, 0n);
});

test("7.17 sim: SOL parsing is exact and rejects signs, exponents and NaN", () => {
  assert.equal(parseV3SimSolToLamports("0.05").value, 50000000n);
  assert.equal(parseV3SimSolToLamports("1").value, 1000000000n);
  assert.equal(parseV3SimSolToLamports("0.000000001").value, 1n);
  for (const bad of ["-0.1", "NaN", "1e3", "", " ", ".5", "0.0000000001", "Infinity"]) {
    assert.equal(parseV3SimSolToLamports(bad).ok, false, bad);
  }
  assert.equal(formatV3SimSol(50000000n), "0.05");
  assert.equal(formatV3SimSol(1000000000n), "1");
});

test("7.17 sim: secret-looking and invalid addresses are rejected", () => {
  const seed = "abandon ability able about above absent absorb abstract absurd abuse access accident";
  const keyBytes = "[" + Array.from({ length: 64 }, (_, i) => i).join(",") + "]";
  const hex128 = "ab".repeat(64);
  for (const s of [seed, keyBytes, hex128, "my private key"]) {
    assert.equal(looksLikeSecretValue(s), true, s);
    assert.equal(simulateV3AgentSpend(v3simPolicy({ allowlist: [s] }), []).ok, false, s);
    const r = simulateV3AgentSpend(v3simPolicy(), [{ amountLamports: 1n, destination: s }]);
    assert.equal(r.results[0].ok, false, s);
    assert.equal(r.results[0].enforcedBy, "input-check");
    assert.equal(parseV3SimSolToLamports(s).ok, false, s);
  }
  assert.equal(isValidSolanaAddress32("not-an-address"), false);
  assert.equal(simulateV3AgentSpend(v3simPolicy({ allowlist: ["not-an-address"] }), []).ok, false);
  assert.equal(simulateV3AgentSpend(v3simPolicy({ allowlist: "abc" }), []).ok, false);
});

test("7.17 sim: deterministic — same inputs give identical results", () => {
  const p = v3simPolicy();
  const d = buildV3AgentDemoAttempts(p, [V3SIM_A]);
  const a = simulateV3AgentSpend(p, d.attempts);
  const b = simulateV3AgentSpend(p, d.attempts);
  assert.deepEqual(a, b);
});

test("Wave 7.17 r3: source links are pinned to a commit and the agent-side allowlist refuses before on-chain checks", async () => {
  const m = await import("../src/freeqdex-core.mjs");
  assert.match(m.V3_SIM_SOURCE_COMMIT, /^[0-9a-f]{40}$/);
  assert.ok(m.V3_SIM_REPO_BLOB.endsWith("/blob/" + m.V3_SIM_SOURCE_COMMIT + "/"));
  assert.doesNotMatch(m.V3_SIM_REPO_BLOB, /\/blob\/main\//);
  const listed = "So11111111111111111111111111111111111111112";
  const unlisted = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const r = m.simulateV3AgentSpend(
    { perTxCapLamports: "50000000", maxWinLamports: "100000000", maxWinOps: "0", allowlist: [listed], frozen: true },
    [{ amountLamports: "1000", destination: unlisted }, { amountLamports: "1000", destination: listed }]
  );
  assert.equal(r.results[0].rule, "agentAllowlist");
  assert.equal(r.results[0].enforcedBy, "agent-side-only");
  assert.equal(r.results[0].errorCode, null);
  assert.match(r.results[0].reason, /agent refused to submit/);
  assert.equal(r.results[1].errorName, "ERR_FROZEN");
});
