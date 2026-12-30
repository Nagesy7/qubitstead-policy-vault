/* QubitStead Zero-Custody Read-Only MCP Server (JSON-RPC 2.0).
   Exposes read-only post-quantum verification and inspection tools for AI agents
   over stdio (`qubitstead-vault mcp`) or Streamable HTTP (`/mcp`).
   Strictly zero-custody: never accepts private keys, never signs or submits transactions.
   Developer-reviewed, not independently audited. */

import { verifyProgramOnChain, MAINNET_V3_PINNED_ELF_SHA256, MAINNET_V3_ELF_SIZE } from "./chain-verify.mjs";
import { MAINNET_V3_PROGRAM_ID } from "./constants.mjs";
import { parseDeadDropFileV2 } from "./pq-messaging.mjs";
import { DRAND_QUICKNET, roundAtTime, timeOfRound } from "./tlock-drand.mjs";
import { verifyAgentMessage, verifyDeployManifest, verifyAuctionSettlementProof, EDGENET_MLDSA44_UPGRADE_GUIDE } from "./pq-expansion-core.mjs";

export const MCP_PROTOCOL_VERSION = "2024-11-05";
export const MCP_SERVER_INFO = Object.freeze({
  name: "qubitstead-policy-vault-mcp",
  version: "1.10.1",
});

export const MCP_TOOLS = Object.freeze([
  {
    name: "verify_program",
    description: "Read-only 3-check BPF Loader ProgramData verification (executable, immutability / upgrade authority, live ELF SHA-256).",
    inputSchema: {
      type: "object",
      properties: {
        programId: { type: "string", description: "Solana program pubkey (defaults to immutable Mainnet Policy-Vault v3 G23M...)" },
        cluster: { type: "string", enum: ["mainnet-beta", "devnet", "testnet", "edgenet"] },
        expectedElfSha256: { type: "string" },
        expectedElfBytes: { type: "integer" },
      },
    },
  },
  {
    name: "verify_agent_msg",
    description: "Verify a QubitStead PQ Proof Passport (QBTSTD:AGENT-MSG:v1/v2) envelope structure, expiry, and pin.",
    inputSchema: {
      type: "object",
      required: ["envelope", "pin"],
      properties: {
        envelope: { type: "object" },
        pin: { type: "string", description: "64-hex SHA-256 pin of sender PQ public key" },
        nowTs: { type: "integer" },
      },
    },
  },
  {
    name: "verify_deploy_manifest",
    description: "Verify a QubitStead PQ deployment manifest (QBTSTD:ELF-MANIFEST:v1/v2) against expected cluster, programId, and pin.",
    inputSchema: {
      type: "object",
      required: ["manifest", "pin"],
      properties: {
        manifest: { type: "object" },
        pin: { type: "string" },
        expectCluster: { type: "string" },
        expectProgramId: { type: "string" },
      },
    },
  },
  {
    name: "verify_auction_proof",
    description: "Verify a signed QubitStead .qsproof sealed-bid auction settlement transcript.",
    inputSchema: {
      type: "object",
      required: ["proof", "pin"],
      properties: {
        proof: { type: "object" },
        pin: { type: "string" },
      },
    },
  },
  {
    name: "inspect_drop",
    description: "Inspect a QSDD02 armored .qdrop file header (mode, KEM, scrypt params, expiry, .qbs attachment presence) without decrypting.",
    inputSchema: {
      type: "object",
      required: ["fileText"],
      properties: {
        fileText: { type: "string" },
      },
    },
  },
  {
    name: "tlock_round_info",
    description: "Compute drand Quicknet round number and exact UTC unlock timestamp for cryptographic timelock capsules.",
    inputSchema: {
      type: "object",
      properties: {
        unixSec: { type: "integer", description: "Target unlock Unix timestamp in seconds" },
        round: { type: "integer", description: "Optional drand Quicknet round number" },
      },
    },
  },
]);


const FORBIDDEN_SECRET_KEYS = new Set(["secretkey", "secretkeyhex", "privatekey", "privkey", "mnemonic", "seed", "seedhex", "seedphrase", "passphrase", "sk", "skhex"]);
function containsSecretKey(obj, depth = 0) {
  if (depth > 8) return true; // fail closed on deeply nested payloads
  if (!obj || typeof obj !== "object") return false;
  if (Array.isArray(obj)) return obj.some((v) => containsSecretKey(v, depth + 1));
  for (const k of Object.keys(obj)) {
    const norm = k.toLowerCase().replace(/[_-]/g, "");
    if (FORBIDDEN_SECRET_KEYS.has(norm)) return true;
    if (containsSecretKey(obj[k], depth + 1)) return true;
  }
  return false;
}

export async function handleMcpRequest(req, opts = {}) {
  if (!req || req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return { jsonrpc: "2.0", id: req?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } };
  }
  const id = req.id ?? null;
  if (containsSecretKey(req)) return { jsonrpc: "2.0", id, error: { code: -32602, message: "zero-custody MCP rejects private keys, seeds, passphrases, or overly nested payloads" } };
  try {
    if (req.method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: MCP_SERVER_INFO,
        },
      };
    }
    if (req.method === "notifications/initialized" || req.method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }
    if (req.method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
    }
    if (req.method === "tools/call") {
      const name = req.params?.name;
      const args = req.params?.arguments || {};
      if (containsSecretKey(args)) return { jsonrpc: "2.0", id, error: { code: -32602, message: "zero-custody MCP rejects private keys, seeds, or passphrases" } };
      let result;
      if (name === "verify_program") {
        const programId = args.programId || MAINNET_V3_PROGRAM_ID;
        const isDefaultMainnet = programId === MAINNET_V3_PROGRAM_ID && (!args.cluster || args.cluster === "mainnet-beta");
        result = await verifyProgramOnChain({
          programId,
          cluster: args.cluster || "mainnet-beta",
          expectedElfSha256: args.expectedElfSha256 ?? (isDefaultMainnet ? MAINNET_V3_PINNED_ELF_SHA256 : null),
          expectedElfBytes: args.expectedElfBytes ?? (isDefaultMainnet ? MAINNET_V3_ELF_SIZE : null),
          fetch: opts.fetch || null,
        });
      } else if (name === "verify_agent_msg") {
        result = await verifyAgentMessage(args.envelope, { pin: args.pin, nowTs: args.nowTs, registry: opts.registry });
      } else if (name === "verify_deploy_manifest") {
        result = await verifyDeployManifest(args.manifest, {
          pin: args.pin,
          expectCluster: args.expectCluster,
          expectProgramId: args.expectProgramId,
          registry: opts.registry,
        });
      } else if (name === "verify_auction_proof") {
        result = await verifyAuctionSettlementProof(args.proof, { pin: args.pin, registry: opts.registry });
      } else if (name === "inspect_drop") {
        const p = parseDeadDropFileV2(String(args.fileText || ""));
        result = {
          version: p.version,
          mode: p.mode,
          expiry: p.expiry,
          kem: p.kem ? p.kem.name : null,
          scrypt: p.scrypt ? { N: p.scrypt.N, r: p.scrypt.r, p: p.scrypt.p } : null,
          hasLinkKey: Boolean(p.linkKeyBytes),
          hasQbsAttachment: Boolean(p.qbsAttachmentBytes),
          qbsAttachmentBytes: p.qbsAttachmentBytes ? p.qbsAttachmentBytes.length : 0,
        };
      } else if (name === "tlock_round_info") {
        const round = Number.isInteger(args.round) && args.round >= 1
          ? args.round
          : roundAtTime(Number.isFinite(args.unixSec) ? args.unixSec : Math.floor(Date.now() / 1000));
        result = {
          chainHash: DRAND_QUICKNET.chainHash,
          schemeId: DRAND_QUICKNET.schemeId,
          periodSec: DRAND_QUICKNET.periodSec,
          round,
          unlockUnixSec: timeOfRound(round),
          unlockIsoUtc: new Date(timeOfRound(round) * 1000).toISOString(),
          edgenetUpgradeGuide: EDGENET_MLDSA44_UPGRADE_GUIDE.repo,
        };
      } else {
        return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } };
      }
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          structuredContent: result,
        },
      };
    }
    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${req.method}` } };
  } catch (err) {
    return { jsonrpc: "2.0", id, error: { code: -32000, message: err?.message || String(err) } };
  }
}
