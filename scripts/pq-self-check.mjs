#!/usr/bin/env node
/**
 * QubitStead PQ readiness self-check (qubitstead-pq-check)
 *
 * A self-reported, reproducible self-check that a Solana JS/TS project can run on
 * its own source and, when configured, on its own transaction reader. It reports
 * post-quantum / V2 transaction readiness as a list of checks with evidence.
 *
 * The independent index for Solana post-quantum readiness is SolPQ (https://solpq.xyz).
 * This tool does not produce a SolPQ result and is not a substitute for one.
 *
 * Developer-reviewed, not independently audited.
 *
 * Usage:
 *   node scripts/pq-self-check.mjs [path] [--json] [options]
 *   qubitstead-pq-check [path] [--json] [options]
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

export const TOOL_NAME = "qubitstead-pq-check";
export const TOOL_VERSION = "1.0.0";
export const CONFIG_FILE = "pq-self-check.config.json";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const VECTOR_DIR_CANDIDATES = [
  path.join(HERE, "..", "sdk", "test", "vectors"),
  path.join(HERE, "..", "test", "vectors"),
  path.join(HERE, "vectors"),
];

const LEGACY_LIMIT = 1232;
const V2_DEFAULT_LIMIT = 8192;
const SIMD_0791_LIMIT = 12288;
const SIMD_0791 = { profile: "simd-0791" };

const SOURCE_EXT = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"]);
const SKIP_DIRS = new Set([
  "node_modules", ".git", "target", "dist", "build", "out", "coverage", ".next", ".turbo",
  ".cache", "vendor", "test", "tests", "__tests__", "__mocks__", "fixtures", "docs",
]);
const MAX_FILE_BYTES = 2 * 1024 * 1024;

export const LIMITATIONS = [
  "The size-limits, off-curve, signature, wire-version and SDK-generation checks inspect source text heuristically. They can miss limits or assumptions written in an unusual way, built at runtime, or hidden in generated or minified code, and they can flag code that is correct for legacy-only paths.",
  "Only JavaScript and TypeScript source is scanned (.js, .mjs, .cjs, .jsx, .ts, .mts, .cts, .tsx). Rust, Go, Python and other languages are not checked.",
  "Test, fixture, docs, vendor, build and dependency folders are skipped, as are *.test.*, *.spec.* and *.d.ts files and lines marked 'pq-self-check-ignore'.",
  "The round-trip, 12 KiB and malformed-prefix checks run only when a decoder and encoder (or, for malformed prefixes, a size check) are configured or auto-detected. They show how the configured reader handles the saved wires; they do not prove the reader is correct for every transaction.",
  "The ML-DSA-44 check verifies public vectors with the configured ML-DSA-44 module, or reports an informational round trip with the installed @noble/post-quantum library. A library-only result shows whether the library works, not that the project uses it, and is not counted.",
  "By default the tool only scans source text. With --trust-repo, or with an explicit --decoder, --size-check or --mldsa module, it runs project modules inside its own Node process. Use those options only on code you trust.",
  "Results are self-reported. The independent index is SolPQ (https://solpq.xyz).",
];

// ---------------------------------------------------------------- utilities

function sha256File(p) {
  return createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}

function toBytes(v, encoding) {
  if (v instanceof Uint8Array) return v;
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  if (typeof v === "string") {
    if (encoding !== "hex" && encoding !== "base64") {
      throw new Error("encoded output is a string; set the output encoding explicitly to 'hex' or 'base64' in the config or with --output/--mldsa-output");
    }
    if (encoding === "hex") {
      if (v.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(v)) throw new Error("encoded output is not valid hex");
      return new Uint8Array(Buffer.from(v, "hex"));
    }
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}(?:==)?|[A-Za-z0-9+/]{3}=?)?$/.test(v)) {
      throw new Error("encoded output is not valid base64");
    }
    const decoded = Buffer.from(v, "base64");
    const canonical = decoded.toString("base64");
    if (v !== canonical && v !== canonical.replace(/=+$/, "")) throw new Error("encoded output is not valid base64");
    return new Uint8Array(decoded);
  }
  if (v && typeof v === "object") {
    for (const k of ["wire", "bytes", "serialized", "raw"]) {
      if (v[k] instanceof Uint8Array) return v[k];
    }
  }
  return null;
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  return Buffer.from(a.buffer, a.byteOffset, a.byteLength).equals(Buffer.from(b.buffer, b.byteOffset, b.byteLength));
}

function errMsg(e) {
  const m = e instanceof Error ? e.message : String(e);
  return m.length > 200 ? m.slice(0, 200) + "..." : m;
}

function rel(root, p) {
  const r = path.relative(root, p);
  return r === "" ? "." : r.split(path.sep).join("/");
}

function gitCommit(dir) {
  try {
    const out = execFileSync("git", ["-C", dir, "rev-parse", "HEAD"], { stdio: ["ignore", "pipe", "ignore"], timeout: 10000 });
    const sha = out.toString().trim();
    return /^[0-9a-f]{40}$/.test(sha) ? sha : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- vectors

export function findVectorDir() {
  for (const d of VECTOR_DIR_CANDIDATES) {
    if (fs.existsSync(path.join(d, "solpq-wires.json"))) return d;
  }
  return null;
}

export function loadVectors(dir = findVectorDir()) {
  if (!dir) throw new Error("SolPQ vector files not found next to the tool");
  const read = (n) => JSON.parse(fs.readFileSync(path.join(dir, n), "utf8"));
  const wires = read("solpq-wires.json");
  const sizes = read("solpq-sizes.json");
  const pq = read("solpq-pq-vectors.json");
  if (!Array.isArray(wires) || !Array.isArray(sizes) || !pq || !Array.isArray(pq.vectors)) {
    throw new Error("SolPQ vector files have an unexpected shape");
  }
  const b64 = (s) => new Uint8Array(Buffer.from(s, "base64"));
  const hex = (s) => new Uint8Array(Buffer.from(s, "hex"));
  let malformed = null, malformedError = null;
  try {
    const raw = read("malformed-prefixes.json");
    if (!Array.isArray(raw) || raw.some((v) => !v || typeof v.wire !== "string")) throw new Error("unexpected shape");
    malformed = raw.map((v, i) => ({ id: v.name || "malformed-prefixes#" + (i + 1), bytes: b64(v.wire) }));
  } catch (e) { malformedError = errMsg(e); }
  return {
    dir,
    malformed,
    malformedError,
    wires: wires.map((w, i) => ({ id: "wires#" + (i + 1), format: w.format, bytes: b64(w.wire) })),
    sizes: sizes.map((s, i) => ({ id: "sizes#" + (i + 1), signers: s.signers, bytes: b64(s.wire) })),
    pq: pq.vectors.map((v) => ({ id: v.vector, expected: v.expected, bytes: hex(v.wire_hex) })),
    seeds: pq.test_seeds_hex || {},
    files: ["solpq-wires.json", "solpq-sizes.json", "solpq-pq-vectors.json", ...(malformed ? ["malformed-prefixes.json"] : [])].map((n) => ({ name: n, sha256: sha256File(path.join(dir, n)) })),
  };
}

// ---------------------------------------------------------------- source scan

function listSourceFiles(root) {
  const files = [];
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      const p = path.join(dir, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(p);
        continue;
      }
      if (!e.isFile()) continue;
      if (!SOURCE_EXT.has(path.extname(e.name))) continue;
      if (/\.(test|spec)\.[cm]?[jt]sx?$/.test(e.name) || e.name.endsWith(".d.ts") || /\.min\.[cm]?js$/.test(e.name)) continue;
      if (e.name === "pq-self-check.mjs" || e.name === "qubitstead-pq-check.mjs") continue;
      let st;
      try { st = fs.statSync(p); } catch { continue; }
      if (st.size > MAX_FILE_BYTES) continue;
      files.push(p);
    }
  }
  return files.sort();
}

/** Replace comment contents with spaces, keeping line structure and string contents. */
export function stripComments(src) {
  let out = "";
  let i = 0;
  const n = src.length;
  let state = "code";
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    if (state === "code") {
      if (c === "/" && d === "/") { state = "line"; out += "  "; i += 2; continue; }
      if (c === "/" && d === "*") { state = "block"; out += "  "; i += 2; continue; }
      if (c === '"' || c === "'" || c === "\u0060") { state = c; out += c; i++; continue; }
      out += c; i++; continue;
    }
    if (state === "line") {
      if (c === "\n") { state = "code"; out += c; } else out += " ";
      i++; continue;
    }
    if (state === "block") {
      if (c === "*" && d === "/") { state = "code"; out += "  "; i += 2; continue; }
      out += c === "\n" ? "\n" : " "; i++; continue;
    }
    // inside a string
    if (c === "\\") { out += c + (d ?? ""); i += 2; continue; }
    if (c === state) state = "code";
    if (c === "\n" && state !== "\u0060") state = "code";
    out += c; i++;
  }
  return out;
}

function loadSources(root) {
  return listSourceFiles(root).map((p) => {
    const raw = fs.readFileSync(p, "utf8");
    const rawLines = raw.split("\n");
    const code = stripComments(raw).split("\n").map((l, idx) => (rawLines[idx] && rawLines[idx].includes("pq-self-check-ignore") ? "" : l));
    const suppressions = [];
    rawLines.forEach((l, idx) => {
      if (l.includes("pq-self-check-ignore")) suppressions.push({ location: rel(root, p) + ":" + (idx + 1), line: idx + 1, comment: l.trim().slice(0, 160) });
    });
    const originalText = stripComments(raw);
    return { path: p, rel: rel(root, p), rawLines, lines: code, text: code.join("\n"), suppressions, originalText };
  });
}

function snippet(file, idx) {
  return (file.rawLines[idx] || "").trim().slice(0, 160);
}

function evidence(file, idx) {
  return { location: file.rel + ":" + (idx + 1), snippet: snippet(file, idx) };
}

function findAll(sources, regex, filter) {
  const hits = [];
  for (const f of sources) {
    for (let i = 0; i < f.lines.length; i++) {
      const line = f.lines[i];
      regex.lastIndex = 0;
      if (regex.test(line) && (!filter || filter(line, f, i))) hits.push({ file: f, idx: i });
    }
  }
  return hits;
}

function windowText(file, idx, radius) {
  return file.lines.slice(Math.max(0, idx - radius), idx + radius + 1).join("\n");
}

// ---------------------------------------------------------------- package.json

function readPackages(root) {
  const out = [];
  const candidates = [root, ...safeDirs(root).map((d) => path.join(root, d))];
  for (const d of candidates) {
    const p = path.join(d, "package.json");
    if (!fs.existsSync(p)) continue;
    try {
      out.push({ rel: rel(root, p), json: JSON.parse(fs.readFileSync(p, "utf8")) });
    } catch (e) {
      out.push({ rel: rel(root, p), error: errMsg(e) });
    }
  }
  return out;
}

function safeDirs(root) {
  try {
    return fs.readdirSync(root, { withFileTypes: true })
      .filter((e) => e.isDirectory() && !SKIP_DIRS.has(e.name) && !e.name.startsWith("."))
      .map((e) => e.name);
  } catch { return []; }
}

function depVersion(pkgs, name) {
  for (const p of pkgs) {
    if (!p.json) continue;
    for (const field of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
      const v = p.json[field] && p.json[field][name];
      if (typeof v === "string") return { version: v, location: p.rel, field };
    }
  }
  return null;
}

function majorOf(range) {
  const m = /(\d+)/.exec(String(range).replace(/^[^\d]*/, ""));
  return m ? Number(m[1]) : null;
}

// ---------------------------------------------------------------- config

const CONFIG_KEYS = new Set(["decoder", "mldsa44", "sizeCheck", "exclude"]);
const INPUT_ENCODINGS = ["bytes", "base64", "hex"];
const OUTPUT_ENCODINGS = ["bytes", "hex", "base64"];

export function validateConfig(cfg, origin) {
  if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) throw new Error(origin + ": config must be a JSON object");
  for (const k of Object.keys(cfg)) if (!CONFIG_KEYS.has(k)) throw new Error(origin + ": unknown config key '" + k + "'");
  const object = (name, allowed) => {
    const d = cfg[name];
    if (d === undefined) return null;
    if (!d || typeof d !== "object" || Array.isArray(d) || typeof d.module !== "string" || !d.module) throw new Error(origin + ": " + name + ".module must be a string");
    for (const k of Object.keys(d)) if (!allowed.includes(k)) throw new Error(origin + ": unknown " + name + " key '" + k + "'");
    for (const k of allowed) {
      if (d[k] !== undefined && typeof d[k] !== "string") throw new Error(origin + ": " + name + "." + k + " must be a string");
    }
    if (d.input !== undefined && !INPUT_ENCODINGS.includes(d.input)) throw new Error(origin + ": " + name + ".input must be 'bytes', 'base64' or 'hex'");
    if (d.output !== undefined && !OUTPUT_ENCODINGS.includes(d.output)) throw new Error(origin + ": " + name + ".output must be 'bytes', 'hex' or 'base64'");
    return d;
  };
  object("decoder", ["module", "decode", "encode", "input", "output", "version", "limit"]);
  object("mldsa44", ["module", "verify", "resign", "output"]);
  object("sizeCheck", ["module", "check", "input"]);
  if (cfg.exclude !== undefined && (!Array.isArray(cfg.exclude) || cfg.exclude.some((x) => typeof x !== "string"))) {
    throw new Error(origin + ": exclude must be an array of strings");
  }
  return cfg;
}

// ---------------------------------------------------------------- adapter loading

const UNTRUSTED = "repo code not trusted; rerun with --trust-repo";

async function importModule(root, modPath, allowed = false) {
  if (allowed !== true) throw new Error(UNTRUSTED);
  const abs = path.isAbsolute(modPath) ? modPath : path.resolve(root, modPath);
  if (!fs.existsSync(abs)) throw new Error("module not found: " + modPath);
  return { abs, mod: await import(pathToFileURL(abs).href) };
}

function pickExport(mod, name, fallbacks) {
  if (name) return typeof mod[name] === "function" ? mod[name] : null;
  for (const f of fallbacks) if (typeof mod[f] === "function") return mod[f];
  return null;
}

const AUTO_DECODERS = ["sdk/solana-v2-decoder.mjs", "solana-v2-decoder.mjs", "src/solana-v2-decoder.mjs"];
const AUTO_MLDSA = ["sdk/solana-v2-mldsa44.mjs", "solana-v2-mldsa44.mjs", "src/solana-v2-mldsa44.mjs"];

// ---------------------------------------------------------------- checks

function mk(id, title, kind, status, summary, extra = {}) {
  return { id, title, kind, status, summary, evidence: [], fix: null, ...extra };
}

// ---------------------------------------------------------------- structural source analysis

function escapeRe(s) {
  return String(s).replace(/[\W]/g, "\\$&");
}

function maskLiterals(src) {
  const a = src.split("");
  const blank = (j) => { if (a[j] !== "\n" && a[j] !== "\r") a[j] = " "; };
  let i = 0, prev = "";
  while (i < src.length) {
    const c = src[i];
    if (c === "'" || c === '"' || c === "\u0060") {
      i++;
      while (i < src.length && src[i] !== c) {
        if (src[i] === "\\") {
          blank(i++);
          if (i < src.length) blank(i++);
          continue;
        }
        if (src[i] === "\n" && c !== "\u0060") break;
        blank(i++);
      }
      if (src[i] === c) i++;
      prev = c;
      continue;
    }
    if (c === "/" && src[i + 1] !== "/" && src[i + 1] !== "*") {
      const before = src.slice(Math.max(0, i - 12), i);
      if (!prev || /[(,=:[!&|?{};+\-*%^~<>]/.test(prev) || /\b(?:return|throw|case|typeof)\s*$/.test(before)) {
        let j = i + 1, cls = false, closed = false;
        for (; j < src.length && src[j] !== "\n"; j++) {
          if (src[j] === "\\") { j++; continue; }
          if (src[j] === "[") cls = true;
          else if (src[j] === "]") cls = false;
          else if (src[j] === "/") { closed = true; break; }
        }
        if (closed) {
          for (let k = i + 1; k < j; k++) blank(k);
          i = j + 1;
          while (i < src.length && /[a-z]/i.test(src[i])) i++;
          prev = ")";
          continue;
        }
      }
    }
    if (!/\s/.test(c)) prev = c;
    i++;
  }
  return a.join("");
}

const analysisCache = new WeakMap();

function analyzeSource(f) {
  if (analysisCache.has(f)) return analysisCache.get(f);
  const text = f.text, m = maskLiterals(text), n = m.length;
  const pairs = new Map();
  const parent = new Int32Array(n + 1).fill(-1);
  const stack = [];
  for (let i = 0; i < n; i++) {
    const c = m[i];
    parent[i] = stack.length ? stack[stack.length - 1] : -1;
    if (c === "(" || c === "[" || c === "{") stack.push(i);
    else if (c === ")" || c === "]" || c === "}") {
      const o = stack[stack.length - 1];
      const want = c === ")" ? "(" : c === "]" ? "[" : "{";
      if (o !== undefined && m[o] === want) {
        stack.pop(); pairs.set(o, i); pairs.set(i, o);
        parent[i] = stack.length ? stack[stack.length - 1] : -1;
      }
    }
  }
  const lineStarts = [0];
  for (let i = 0; i < n; i++) if (m[i] === "\n") lineStarts.push(i + 1);
  function lineOf(pos) {
    let lo = 0, hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStarts[mid] <= pos) lo = mid; else hi = mid - 1;
    }
    return lo;
  }
  const ws = (i) => { while (i < n && /\s/.test(m[i])) i++; return i; };
  const back = (i) => { i--; while (i >= 0 && /\s/.test(m[i])) i--; return i; };

  function exprEnd(start, comma = false) {
    for (let i = start; i < n; i++) {
      const c = m[i];
      if (c === "(" || c === "[" || c === "{") {
        if (c === "{" && i === start) return (pairs.get(i) ?? n - 1) + 1;
        if (pairs.has(i)) { i = pairs.get(i); continue; }
      }
      if (c === ")" || c === "]" || c === "}") return i;
      if (c === ";") return i + 1;
      if (comma && c === ",") return i;
      if (c === "\n") {
        const left = m.slice(start, i).trimEnd();
        const right = m.slice(i + 1, Math.min(n, i + 160)).trimStart();
        if (left && !/(?:[=+\-*/%&|^!?:>,.(]|\breturn|\bthrow|\belse|\bawait)$/.test(left) &&
            !/^(?:[.?:+\-*/%&|^]|=>)/.test(right)) return i;
      }
    }
    return n;
  }

  function segment(pos) {
    const p = parent[pos];
    let s = pos - 1;
    for (; s >= 0 && s !== p; s--) {
      const c = m[s];
      if ((c === ")" || c === "]" || c === "}") && pairs.has(s)) {
        const o = pairs.get(s);
        if (c === ")" && /\b(?:if|for|while|switch|with)\s*$/.test(m.slice(Math.max(0, o - 10), o))) break;
        s = o; continue;
      }
      if (c === ";" || c === "," || c === "{" || c === "}") break;
      if (c === "\n") {
        const left = m.slice(lineStarts[lineOf(s)], s).trimEnd();
        const right = m.slice(s + 1, pos).trimStart();
        if (left && right && !/(?:[=+\-*/%&|^!?:>,.]|\breturn|\bawait)$/.test(left) && !/^(?:[.?:+\-*/%&|^]|=>)/.test(right)) break;
      }
    }
    let e = pos;
    for (; e < n; e++) {
      const c = m[e];
      if ((c === "(" || c === "[" || c === "{") && pairs.has(e)) { e = pairs.get(e); continue; }
      if (c === ")" || c === "]" || c === "}" || c === ";" || c === ",") break;
      if (c === "\n") {
        const left = m.slice(s + 1, e).trimEnd();
        const right = m.slice(e + 1, Math.min(n, e + 160)).trimStart();
        if (left && !/(?:[=+\-*/%&|^!?:>,.(]|\breturn|\bawait)$/.test(left) && !/^(?:[.?:+\-*/%&|^]|=>)/.test(right)) break;
      }
    }
    return { start: s + 1, end: e };
  }

  const functions = [];
  const seenStarts = new Set();
  function addFunction(name, body, ps, pe, declStart) {
    if (body < 0 || body >= n) return;
    const block = m[body] === "{";
    const start = block ? body + 1 : body;
    const end = block ? (pairs.get(body) ?? n) : exprEnd(body, true);
    if (seenStarts.has(start)) return;
    seenStarts.add(start);
    functions.push({ name: name || "", start, end, params: m.slice(ps, pe), declStart });
  }
  function nameBefore(pos) {
    const before = m.slice(Math.max(0, pos - 150), pos).replace(/\basync\s*$/, "");
    const a = /([A-Za-z_$][\w$]*)\s*(?::[^=;{}]+)?=\s*$/.exec(before) || /([A-Za-z_$][\w$]*)\s*:\s*$/.exec(before);
    return a ? a[1] : "";
  }
  function functionBody(pe) {
    const j = ws(pe + 1);
    if (m[j] === "{") return j;
    if (m[j] === ":") {
      for (let k = j + 1; k < Math.min(n, j + 160); k++) {
        if (m[k] === "{") return k;
        if (m[k] === ";" || m[k] === "=" || m[k] === "\n") return -1;
      }
    }
    return -1;
  }
  for (const a of m.matchAll(/\bfunction\b\s*\*?\s*([A-Za-z_$][\w$]*)?\s*\(/g)) {
    const p = a.index + a[0].length - 1;
    if (!pairs.has(p)) continue;
    const pe = pairs.get(p);
    addFunction(a[1] || nameBefore(a.index), functionBody(pe), p + 1, pe, a.index);
  }
  for (const a of m.matchAll(/=>/g)) {
    const arrow = a.index;
    let p = back(arrow);
    if (m[p] !== ")") {
      const line = lineStarts[lineOf(arrow)];
      const colon = m.slice(line, arrow).lastIndexOf(":");
      if (colon >= 0 && m[back(line + colon)] === ")") p = back(line + colon);
    }
    let first, ps, pe;
    if (m[p] === ")" && pairs.has(p)) { first = pairs.get(p); ps = first + 1; pe = p; }
    else {
      let k = p;
      while (k >= 0 && /[\w$]/.test(m[k])) k--;
      first = k + 1; ps = first; pe = p + 1;
    }
    addFunction(nameBefore(first), ws(arrow + 2), ps, pe, first);
  }
  const controls = new Set(["if", "for", "while", "switch", "catch", "with", "function", "return", "typeof"]);
  for (const a of m.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(/g)) {
    if (controls.has(a[1])) continue;
    const p = a.index + a[0].length - 1;
    if (!pairs.has(p)) continue;
    const pe = pairs.get(p), b = ws(pe + 1);
    if (m[b] === "{" && !/\bfunction\s*\*?\s*$/.test(m.slice(Math.max(0, a.index - 12), a.index))) {
      addFunction(a[1], b, p + 1, pe, a.index);
    }
  }
  function enclosingFunction(pos) {
    let best = null;
    for (const fn of functions) {
      if (pos >= fn.start && pos < fn.end && (!best || fn.end - fn.start < best.end - best.start)) best = fn;
    }
    return best;
  }

  const ifs = new Map();
  const ranges = [];
  function bodyRange(i) {
    i = ws(i);
    if (m[i] === "{") {
      const end = pairs.get(i) ?? n;
      return { start: i + 1, end, fullEnd: Math.min(n, end + 1) };
    }
    if (/^if\s*\(/.test(m.slice(i, i + 32))) {
      const nested = parseIf(i);
      if (nested) return { start: i, end: nested.end, fullEnd: nested.end };
    }
    const end = exprEnd(i);
    return { start: i, end, fullEnd: end };
  }
  function parseIf(i) {
    if (ifs.has(i)) return ifs.get(i);
    const p = ws(i + 2);
    if (m[p] !== "(" || !pairs.has(p)) return null;
    const pe = pairs.get(p);
    const node = { start: i, end: pe + 1, cp: p, condition: text.slice(p + 1, pe), code: m.slice(p + 1, pe), con: null, alt: null };
    ifs.set(i, node);
    node.con = bodyRange(pe + 1);
    node.end = node.con.fullEnd;
    const k = ws(node.end);
    if (/^else\b/.test(m.slice(k, k + 5))) {
      node.alt = bodyRange(k + 4);
      node.end = node.alt.fullEnd;
    }
    return node;
  }
  for (const a of m.matchAll(/(?<![\w$.])if\s*\(/g)) parseIf(a.index);
  for (const node of ifs.values()) {
    for (const r of [node.con, node.alt]) {
      if (r) ranges.push({ start: r.start, end: r.end, condition: node.condition, code: node.code, ownerStart: node.start, ownerEnd: node.end });
    }
  }
  for (const a of m.matchAll(/(?<![\w$.])switch\s*\(/g)) {
    const p = a.index + a[0].length - 1;
    if (!pairs.has(p)) continue;
    const pe = pairs.get(p), b = ws(pe + 1);
    if (m[b] === "{") {
      const end = pairs.get(b) ?? n;
      if (/\bcase\b/.test(m.slice(b, end))) {
        ranges.push({ start: b + 1, end, condition: text.slice(p + 1, pe), code: m.slice(p + 1, pe), ownerStart: a.index, ownerEnd: end, switch: true });
      }
    }
  }

  const loops = [];
  for (const a of m.matchAll(/(?<![\w$.])(for|while)\s*(?:await\s*)?\(/g)) {
    const p = a.index + a[0].length - 1;
    if (!pairs.has(p)) continue;
    const body = bodyRange(pairs.get(p) + 1);
    loops.push({ start: a.index, end: body.fullEnd, head: text.slice(p + 1, pairs.get(p)) });
  }

  function terminates(start, end, level = 0) {
    if (level > 8) return false;
    for (const a of m.slice(start, end).matchAll(/(?<![\w$.])(?:return|throw|continue|break)\b/g)) {
      const p = start + a.index;
      const prev = back(p);
      if (prev >= start && !";{}".includes(m[prev]) && !m.slice(prev + 1, p).includes("\n")) continue;
      let direct = true;
      for (let b = parent[p]; b >= 0; b = parent[b]) {
        if (b >= start) { direct = false; break; }
        if (m[b] === "{") break;
      }
      for (const node of ifs.values()) {
        if (node.start >= start && ((node.con && node.con.start === p) || (node.alt && node.alt.start === p))) direct = false;
      }
      const fn = enclosingFunction(p);
      if (direct && (!fn || fn.start <= start)) return true;
    }
    for (const node of ifs.values()) {
      if (node.start >= start && node.end <= end && node.alt && parent[node.start] === parent[ws(start)]) {
        if (terminates(node.con.start, node.con.end, level + 1) && terminates(node.alt.start, node.alt.end, level + 1)) return true;
      }
    }
    return false;
  }

  const assignments = [];
  for (const a of m.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::\s*[\w$<>\[\]| ]+?\s*)?=(?![=>])/g)) {
    const start = a.index + a[0].length;
    assignments.push({ name: a[1], start, end: Math.min(exprEnd(start, true), start + 500), pos: a.index });
  }

  const versionAliases = new Set();
  function wireCondition(code, original = code) {
    let c = code;
    // App/package versions and mere existence tests do not distinguish transaction versions.
    c = c.replace(/\b(?:app|package|pkg|client|sdk|node|npm|lib|library|build|api|tool|semver)[_-]?version\b/gi, "");
    c = c.replace(/[\w$?.]+\s*(?:!==?|===?)\s*(?:undefined|null)\b/g, "");
    if (/^\s*true\s*\|\||\|\|\s*true\s*$/.test(c)) return false;
    if (/\b(?:txVersion|wireVersion|messageVersion|transactionVersion|transactionWireVersion|msgVersion|isLegacy|isV0|isV1|isV2|legacy|LEGACY)\b/.test(c)) return true;
    if (/0x(?:81|82)\b/i.test(c)) return true;
    if (/\[\s*0\s*\]\s*\)*\s*(?:===|!==|==|!=|&)\s*(?:0x80|0x7f|128|129|130|127)\b/i.test(c)) return true;
    if (/(?:\.|\b)(?:version|wireVersion|messageVersion|format)\s*(?:===|!==|==|!=|<|>)/.test(c) &&
        (/(?:\.|\b)(?:version|wireVersion|messageVersion)\b/.test(c) || /['"](?:legacy|v0|v1|v2)['"]/.test(original))) return true;
    if (/(?:===|!==|==|!=)\s*[\w$.?]*\bversion\b/.test(c)) return true;
    for (const alias of versionAliases) {
      if (new RegExp("(?<![\\w$])" + escapeRe(alias) + "(?![\\w$])").test(c)) return true;
    }
    return false;
  }

  for (const d of m.matchAll(/\b(?:const|let|var)\s*\{([^{}]*)\}\s*=/g)) {
    for (const part of d[1].split(",")) {
      const x = /^\s*(version|txVersion|wireVersion|messageVersion)\s*(?::\s*([A-Za-z_$][\w$]*))?\s*$/.exec(part);
      if (x) versionAliases.add(x[2] || x[1]);
    }
  }
  for (const a of text.matchAll(/\b([A-Za-z_$][\w$]*)\s*(?:===|!==|==|!=)\s*['"](?:legacy|v0|v1|v2)['"]/g)) versionAliases.add(a[1]);
  for (const fn of functions) {
    for (const p of fn.params.split(",")) {
      const name = /^\s*([A-Za-z_$][\w$]*)/.exec(p);
      if (name && /^(?:version|txVersion|wireVersion|messageVersion|transactionVersion)$/.test(name[1])) versionAliases.add(name[1]);
      if (/^\s*\{[^}]*\bversion\b/.test(p)) versionAliases.add("version");
    }
  }
  for (let pass = 0; pass < 4; pass++) {
    let changed = false;
    for (const a of assignments) {
      if (versionAliases.has(a.name)) continue;
      const rhs = m.slice(a.start, a.end);
      const orig = text.slice(a.start, a.end);
      if (/=>|\bfunction\b|\.length\b|\bbyteLength\b|(?<![\w.])1_?232\b/.test(rhs)) continue;
      const source = /(?:\.|\?\.)(?:version|wireVersion|messageVersion)\b/.test(rhs) ||
        /\b(?:transactionWireVersion|getWireVersion|getTransactionVersion|detectVersion|wireVersion|getVersion)\s*\(/.test(rhs) ||
        /0x(?:81|82)\b/i.test(rhs) || wireCondition(rhs, orig);
      if (source) { versionAliases.add(a.name); changed = true; }
    }
    if (!changed) break;
  }

  const result = {
    text, m, pairs, parent, lineStarts, lineOf, functions, ifs, ranges, loops, assignments,
    enclosingFunction, terminates, segment, exprEnd, ws, wireCondition, versionAliases,
  };
  analysisCache.set(f, result);
  return result;
}

function splitTop(code, op) {
  const out = [];
  let d = 0, s = 0;
  for (let i = 0; i < code.length; i++) {
    if ("([{".includes(code[i])) d++;
    else if (")]}".includes(code[i])) d--;
    else if (d === 0 && code.startsWith(op, i)) {
      out.push({ start: s, end: i });
      i += op.length - 1;
      s = i + 1;
    }
  }
  out.push({ start: s, end: code.length });
  return out;
}

function keyedTable(f, pos) {
  const a = analyzeSource(f), m = a.m;
  const p = a.parent[pos];
  const seg = a.segment(pos);
  const before = f.text.slice(seg.start, pos);
  if (p >= 0 && m[p] === "{") {
    const key = /^\s*\[?\s*(?:['"]([^'"]+)['"]|([A-Za-z_$][\w$]*|\d+))\s*\]?\s*:\s*$/.exec(before);
    if (key) {
      const k = key[1] ?? key[2];
      const body = f.text.slice(p, (a.pairs.get(p) ?? pos) + 1);
      if (/^(?:legacy|v0|v1|v2|0x80|0x81|0x82)$/i.test(k)) {
        if (/(?<![\w.])(?:8_?192|12_?288|0x81|0x82)(?![\w.])/i.test(body) ||
            /(?:^|[,{])\s*['"]?(?:v1|v2|1|2)['"]?\s*:/.test(body)) return { start: p, end: (a.pairs.get(p) ?? pos) + 1 };
      }
      if (/^[012]$/.test(k)) {
        const keys = [...body.matchAll(/(?:^|[,{])\s*['"]?([012])['"]?\s*:/g)].map((x) => x[1]);
        if (new Set(keys).size >= 2 && /(?<![\w.])(?:8_?192|12_?288)(?![\w.])/.test(body)) return { start: p, end: (a.pairs.get(p) ?? pos) + 1 };
      }
    }
  }
  if (p >= 0 && m[p] === "[" && /^\s*['"](?:legacy|v0|v1|v2)['"]\s*,\s*$/i.test(before)) {
    const outer = a.parent[p], mapOpen = outer >= 0 ? a.parent[outer] : -1;
    if (mapOpen >= 0 && /\bnew\s+Map\s*$/.test(m.slice(Math.max(0, mapOpen - 20), mapOpen))) {
      return { start: mapOpen, end: (a.pairs.get(mapOpen) ?? pos) + 1 };
    }
  }
  return null;
}

function callSites(sources, f, fn) {
  const out = [];
  if (!fn.name) return out;
  const re = new RegExp("(?<![\\w$])" + escapeRe(fn.name) + "\\s*\\(", "g");
  for (const other of sources) {
    if (other !== f) {
      const base = path.basename(f.rel).replace(/\.[cm]?[jt]sx?$/, "");
      if (!other.text.includes(fn.name) || !other.text.includes(base)) continue;
    }
    const a = analyzeSource(other);
    for (const match of a.m.matchAll(re)) {
      const p = match.index;
      if (/\bfunction\s*\*?\s*$/.test(a.m.slice(Math.max(0, p - 15), p))) continue;
      if (other === f && p >= fn.declStart && p < fn.start) continue;
      out.push({ file: other, pos: p });
    }
  }
  return out;
}

// All structural conditions that restrict execution at pos.
function structuralGuards(f, pos) {
  const a = analyzeSource(f), m = a.m;
  const guards = [];
  const branch = (r) => ({ start: r.ownerStart, end: r.ownerEnd });

  for (const r of a.ranges) {
    if (pos >= r.start && pos < r.end) {
      guards.push({ code: r.code, text: r.condition, context: branch(r), switch: !!r.switch });
    }
  }
  for (const node of a.ifs.values()) {
    if (node.end > pos || !node.con) continue;
    let scope = true;
    for (let p = a.parent[node.start]; p >= 0; p = a.parent[p]) {
      if (!(pos > p && pos < (a.pairs.get(p) ?? -1))) { scope = false; break; }
    }
    if (!scope) continue;
    const nf = a.enclosingFunction(node.start);
    if (nf && !(nf.start <= pos && pos < nf.end)) continue;
    if (a.terminates(node.con.start, node.con.end)) {
      const fn = nf || { start: 0, end: m.length };
      guards.push({ code: node.code, text: node.condition, context: { start: fn.start, end: fn.end } });
    }
  }

  let probe = pos;
  for (let level = 0; level < 12; level++) {
    const seg = a.segment(probe);
    let start = seg.start;
    const raw = m.slice(start, seg.end);
    const lead = /^\s*(?:(?:export\s+)?(?:const|let|var)\s+[^=;]+?=(?!=)|return\b|[A-Za-z_$][\w$.]*\s*=(?![=>])|[\w$]+\s*=>)/.exec(raw);
    if (lead && start + lead[0].length <= probe) start += lead[0].length;
    const code = m.slice(start, seg.end);
    const local = pos - start;
    const context = { start: seg.start, end: seg.end };

    const ts = [], pending = [];
    for (let i = 0; i < code.length; i++) {
      const c = code[i];
      if ("([{".includes(c) && a.pairs.has(start + i) && a.pairs.get(start + i) < seg.end) {
        i = a.pairs.get(start + i) - start;
        continue;
      }
      if (c === "?") {
        if (code[i + 1] === "?") { i++; continue; }
        if (code[i + 1] === "." || code[i - 1] === "?") continue;
        const t = { q: i, colon: -1, end: code.length };
        ts.push(t); pending.push(t);
      } else if (c === ":") {
        for (let k = pending.length - 1; k >= 0; k--) {
          if (pending[k].colon < 0) { pending[k].colon = i; break; }
        }
      }
    }
    for (const t of ts) {
      if (t.colon < 0) continue;
      for (const o of ts) {
        if (o !== t && o.q < t.q && t.q < o.colon && o.colon > t.colon) t.end = Math.min(t.end, o.colon);
      }
      let cs = 0;
      for (let k = t.q - 1; k >= 0; k--) {
        if (")]}".includes(code[k]) && a.pairs.has(start + k)) { k = a.pairs.get(start + k) - start; continue; }
        if (code[k] === "?" || code[k] === ":") { cs = k + 1; break; }
      }
      if (local > t.q && local < t.end) {
        guards.push({ code: code.slice(cs, t.q), text: f.text.slice(start + cs, start + t.q), context });
      }
    }

    for (const op of ["||"]) {
      for (const part of splitTop(code, op)) {
        if (local < part.start || local >= part.end) continue;
        const ands = splitTop(code.slice(part.start, part.end), "&&");
        if (ands.length < 2) continue;
        for (const x of ands) {
          const s = part.start + x.start, e = part.start + x.end;
          if (local < s || local >= e) {
            guards.push({ code: code.slice(s, e), text: f.text.slice(start + s, start + e), context });
          }
        }
      }
    }
    const ors = splitTop(code, "||");
    if (ors.length > 1) {
      const own = ors.find((p) => local >= p.start && local < p.end);
      if (own && /</.test(code.slice(own.start, own.end)) && !/>/.test(code.slice(own.start, own.end))) {
        for (const other of ors) {
          const c = code.slice(other.start, other.end).trim();
          if (other !== own && (c.startsWith("!") || c.includes("!="))) {
            guards.push({ code: c, text: f.text.slice(start + other.start, start + other.end), context });
          }
        }
      }
    }
    const p = a.parent[probe];
    if (p < 0 || (m[p] !== "(" && m[p] !== "[")) break;
    probe = p;
  }
  return guards;
}

function resolveImport(from, spec, sources) {
  if (!spec.startsWith(".")) return null;
  const base = path.posix.normalize(path.posix.join(path.posix.dirname(from.rel), spec));
  const candidates = [base];
  const stem = base.replace(/\.(?:js|mjs|cjs)$/, "");
  for (const ext of SOURCE_EXT) {
    candidates.push(base + ext, stem + ext, base + "/index" + ext);
  }
  return sources.find((s) => candidates.includes(s.rel)) || null;
}

// Two-pass collection: constants are tracked across files, including renamed imports,
// re-exports and simple aliases.
function collectConstants(sources, initial) {
  const byFile = new Map(sources.map((f) => [f, new Map()]));
  const exports = new Map(sources.map((f) => [f, new Set()]));
  const declarations = [];
  for (const f of sources) {
    if (initial.builtin) {
      for (const name of initial.builtin) byFile.get(f).set(name, name);
    }
  }
  const add = (f, name, label) => {
    if (!name || byFile.get(f).has(name)) return false;
    byFile.get(f).set(name, label || name);
    return true;
  };
  let changed = true;
  let pass = 0;
  while (changed && pass++ < 12) {
    changed = false;
    for (const f of sources) {
      const a = analyzeSource(f);
      const names = byFile.get(f);
      for (const d of a.m.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*([^;\n]+)/g)) {
        const rhs = d[2].trim().replace(/,$/, "").replace(/\s+as\s+const$/, "");
        const alias = rhs.replace(/^\(|\)$/g, "").trim();
        const localFunction = a.enclosingFunction(d.index);
        const mutable = /^(?:let|var)\b/.test(d[0]);
        if (localFunction && mutable && !names.has(d[1])) {
          // Keep function-local limits below, scoped to that function.
          continue;
        }
        if (initial.value.test(rhs) || names.has(alias) || (alias.includes(".") && names.has(alias.split(".").pop()))) {
          if (add(f, d[1], d[1])) {
            changed = true;
            const local = !!a.enclosingFunction(d.index) && !/^[A-Z][A-Z0-9_]*$/.test(d[1]);
            declarations.push({ file: f, idx: a.lineOf(d.index), name: d[1], start: d.index, end: d.index + d[0].length, local });
          }
          if (/\bexport\s+$/.test(a.m.slice(Math.max(0, d.index - 10), d.index)) || /export\s+$/.test(a.m.slice(Math.max(0, d.index - 10), d.index))) exports.get(f).add(d[1]);
        }
      }
      // Object-style limits: const LIMITS = { MAX: 1232 }.
      for (const d of a.m.matchAll(/(?:^|[,{\s])([A-Za-z_$][\w$]*)\s*:\s*([^,;\n}]+)/gm)) {
        if (initial.value.test(d[2].trim()) && /limit|max|mtu|packet|size|len|signature|sig/i.test(d[1])) {
          const p = d.index + d[0].indexOf(d[1]);
          const obj = a.parent[p];
          if (obj >= 0 && a.m[obj] === "{") {
            const before = a.m.slice(Math.max(0, obj - 100), obj);
            const owner = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:Object\.freeze\(\s*)?$/.exec(before);
            if (owner) {
              if (add(f, owner[1] + "." + d[1], owner[1] + "." + d[1])) {
                changed = true;
                declarations.push({ file: f, idx: a.lineOf(p), name: owner[1] + "." + d[1], start: p, end: d.index + d[0].length });
              }
              if (/export\s+$/.test(before.slice(0, before.indexOf(owner[1])))) exports.get(f).add(owner[1]);
            }
          }
        }
      }
      for (const x of a.m.matchAll(/\bexport\s*\{([^}]*)\}/g)) {
        for (const part of x[1].split(",")) {
          const mm = /^\s*([\w$]+)(?:\s+as\s+([\w$]+))?\s*$/.exec(part);
          if (mm && names.has(mm[1]) && !exports.get(f).has(mm[2] || mm[1])) {
            exports.get(f).add(mm[2] || mm[1]); changed = true;
          }
        }
      }
      for (const x of f.text.matchAll(/\b(?:import|export)\s*(?:type\s+)?([^;]*?)\s*\bfrom\s*['"]([^'"]+)['"]/g)) {
        const target = resolveImport(f, x[2], sources);
        if (!target) continue;
        const clause = x[1];
        const named = /\{([^}]*)\}/.exec(clause);
        const isReexport = /^\s*export\b/.test(x[0]);
        if (named) {
          for (const part of named[1].split(",")) {
            const mm = /^\s*(?:type\s+)?([\w$]+)(?:\s+as\s+([\w$]+))?\s*$/.exec(part);
            if (!mm) continue;
            const local = mm[2] || mm[1];
            for (const [name, label] of byFile.get(target)) {
              if (name === mm[1] || name.startsWith(mm[1] + ".")) {
                const mapped = local + name.slice(mm[1].length);
                if (add(f, mapped, label)) changed = true;
                if (isReexport && !exports.get(f).has(local)) { exports.get(f).add(local); changed = true; }
              }
            }
          }
        }
        const ns = /\*\s+as\s+([\w$]+)/.exec(clause);
        if (ns) {
          for (const [name, label] of byFile.get(target)) {
            if (exports.get(target).has(name.split(".")[0])) {
              if (add(f, ns[1] + "." + name, label)) changed = true;
            }
          }
        }
      }
      // CommonJS imports.
      for (const x of f.text.matchAll(/(?:const|let|var)\s*(\{[^}]*\}|[\w$]+)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)/g)) {
        const target = resolveImport(f, x[2], sources);
        if (!target) continue;
        for (const [name] of byFile.get(target)) {
          if (!x[1].startsWith("{")) {
            if (add(f, x[1] + "." + name, name)) changed = true;
          } else {
            for (const part of x[1].slice(1, -1).split(",")) {
              const mm = /^\s*([\w$]+)(?:\s*:\s*([\w$]+))?\s*$/.exec(part);
              if (mm && (name === mm[1])) {
                if (add(f, mm[2] || mm[1], name)) changed = true;
              }
            }
          }
        }
      }
      for (const x of a.m.matchAll(/\b(?:module\.)?exports(?:\.([\w$]+)|\s*=\s*)/g)) {
        if (x[1]) {
          const end = a.exprEnd(x.index);
          const rhs = /=\s*([\w$]+)/.exec(a.m.slice(x.index, end));
          if (rhs && names.has(rhs[1])) {
            // Export aliases are represented below by importing every exported declaration.
          }
        }
      }
    }
    // CommonJS assigned exports.
    for (const f of sources) {
      for (const x of f.text.matchAll(/(?:module\.)?exports\.([\w$]+)\s*=\s*([\w$]+)/g)) {
        if (byFile.get(f).has(x[2])) {
          if (add(f, x[1], x[2])) changed = true;
        }
      }
    }
  }

  // Follow shared globals only within plain scripts, or when another file names
  // the same exported constant through an unresolved import.
  for (const f of sources) {
    const a = analyzeSource(f);
    for (const d of declarations) {
      const other = d.file;
      if (other === f || d.local || byFile.get(f).has(d.name)) continue;
      const root = d.name.split(".")[0];
      const re = new RegExp("(?<![\\w$.])" + escapeRe(d.name) + "(?![\\w$])");
      if (!re.test(a.m)) continue;
      const declaredHere = new RegExp("\\b(?:const|let|var|function|class)\\s+" + escapeRe(root) + "\\b").test(a.m);
      if (declaredHere) continue;
      const imported = new RegExp("\\bimport\\b[^;]*\\b" + escapeRe(root) + "\\b").test(a.m) ||
        (a.m.includes("require(") && new RegExp("\\b" + escapeRe(root) + "\\b").test(a.m));
      const plainScripts = !/\b(?:import|export)\b/.test(a.m) && !/\b(?:import|export)\b/.test(other.text);
      if (exports.get(other).has(root) || imported || plainScripts) {
        byFile.get(f).set(d.name, d.name);
      }
    }
  }
  return { byFile, declarations };
}

function sizeEvidence(sources, large, f, start, end) {
  const a = analyzeSource(f);
  const code = a.m.slice(start, end);
  if (/(?<![\w.])(?:8_?192|12_?288|0x81|0x82)(?![\w.])/i.test(code)) return true;
  const names = large.byFile.get(f);
  if (names) {
    for (const name of names.keys()) {
      if (new RegExp("(?<![\\w$])" + escapeRe(name) + "(?![\\w$])").test(code)) return true;
    }
  }
  // A call to a limit function keyed by the wire version is also evidence.
  const keyed = versionLimitFunctions(sources, large);
  for (const c of code.matchAll(/(?<![\w$])([A-Za-z_$][\w$]*)\s*\(/g)) {
    if (keyed.has(c[1])) return true;
  }
  return false;
}

const keyedCache = new WeakMap();
function versionLimitFunctions(sources, large) {
  if (keyedCache.has(large)) return keyedCache.get(large);
  const names = new Set();
  for (const f of sources) {
    const a = analyzeSource(f);
    for (const fn of a.functions) {
      if (!fn.name || !/\b(?:version|txVersion|wireVersion|messageVersion|transactionVersion)\b/.test(fn.params)) continue;
      const body = a.m.slice(fn.start, fn.end);
      const largeNames = [...(large.byFile.get(f) || new Map()).keys()];
      const hasLarge = /(?<![\w.])(?:8_?192|12_?288)(?![\w.])/.test(body) ||
        largeNames.some((n) => new RegExp("(?<![\\w$])" + escapeRe(n) + "(?![\\w$])").test(body));
      if (hasLarge) names.add(fn.name);
    }
  }
  // Wrappers that return another version-keyed limit.
  for (let pass = 0; pass < 3; pass++) {
    for (const f of sources) {
      const a = analyzeSource(f);
      for (const fn of a.functions) {
        if (!fn.name || names.has(fn.name)) continue;
        const body = a.m.slice(fn.start, fn.end);
        for (const c of body.matchAll(/\breturn\s+([A-Za-z_$][\w$]*)\s*\(/g)) {
          if (names.has(c[1]) && /limit|size|mtu/i.test(fn.name)) names.add(fn.name);
        }
      }
    }
  }
  keyedCache.set(large, names);
  return names;
}

function findSizeGuard(sources, large, f, pos, seen = new Set()) {
  const a = analyzeSource(f);
  const table = keyedTable(f, pos);
  if (table) return "version-keyed limit table";

  const fn = a.enclosingFunction(pos);
  const scope = fn ? { start: fn.start, end: fn.end } : null;
  const hasEvidence = (ctx) => {
    if (sizeEvidence(sources, large, f, ctx.start, ctx.end)) return true;
    // Evidence may be in another branch of the same limit/dispatch function.
    if (scope && sizeEvidence(sources, large, f, scope.start, scope.end)) return true;
    return false;
  };

  const guards = structuralGuards(f, pos).filter((g) => {
    if (a.wireCondition(g.code, g.text)) return true;
    if (g.switch && /(?:^|\.)(?:version|wireVersion|messageVersion|txVersion)$/.test(g.code.trim())) return true;
    return false;
  });

  // A branch itself must select or dispatch on a wire version. Merely branching on
  // an application version is not enough.
  for (const g of guards) {
    if (hasEvidence(g.context)) return "version-dependent branch";
  }

  // let limit = 1232; if (version === 1 || version === 2) limit = 8192;
  if (fn && /\b(?:version|txVersion|wireVersion|messageVersion|transactionVersion|format)\b/.test(fn.params)) {
    const assigned = a.assignments.find((x) => pos >= x.start && pos < x.end);
    if (assigned) {
      for (const x of a.assignments) {
        if (x === assigned || x.name !== assigned.name || x.pos <= assigned.pos || x.pos < fn.start || x.pos >= fn.end) continue;
        if (structuralGuards(f, x.pos).some((g) => a.wireCondition(g.code, g.text)) &&
            sizeEvidence(sources, large, f, x.start, x.end)) return "version-keyed limit function";
      }
    }
    // Indexed read from a version-keyed table, or a limit function returning 1232,
    // is covered by the branch checks above.
  }

  if (!fn || seen.has(fn)) return null;
  seen.add(fn);
  // A dedicated legacy/v0 decoder is version-aware only if every call to it is.
  const calls = callSites(sources, f, fn).filter((c) => !(c.file === f && c.pos >= fn.start && c.pos < fn.end));
  if (!calls.length) return null;
  const all = calls.every((c) => findSizeGuard(sources, large, c.file, c.pos, new Set(seen)));
  return all ? "function reached through version-dependent dispatch" : null;
}

function comparisonAt(a, pos, length) {
  const m = a.m;
  const before = m.slice(Math.max(0, pos - 100), pos);
  const after = m.slice(pos + length, Math.min(m.length, pos + length + 100));
  return /(?:<=|>=|<|>)\s*\(?\s*$/.test(before) && !/(?:=>|<\/)\s*$/.test(before) ||
    /^\s*\)?\s*(?:<=|>=|<|>)(?![=>])/.test(after) ||
    /(?:<=|>=|<|>)\s*$/.test(before);
}

export function checkSizeLimits(sources) {
  const flagged = [], aware = [], declared = [];
  const legacy = collectConstants(sources, { builtin: ["PACKET_DATA_SIZE"], value: /^1_?232$/ });
  const large = collectConstants(sources, { builtin: [], value: /^(?:8_?192|12_?288)$/ });
  const larger = [];

  for (const d of legacy.declarations) if (!d.local) declared.push(evidence(d.file, d.idx));

  for (const f of sources) {
    const a = analyzeSource(f);
    const localLimits = [];
    // Record function-local variables initialized with the legacy limit, including
    // ones whose names are reused independently in other functions.
    for (const d of a.m.matchAll(/\b(?:let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*([^;\n]+)/g)) {
      const fn = a.enclosingFunction(d.index);
      if (!fn) continue;
      const rhs = d[2].trim().replace(/,$/, "");
      if (/^1_?232$/.test(rhs) || legacy.byFile.get(f).has(rhs)) {
        localLimits.push({ name: d[1], fn, start: d.index, end: d.index + d[0].length });
      }
    }
    const names = [...new Set([...legacy.byFile.get(f).keys(), ...localLimits.map((x) => x.name)])].sort((x, y) => y.length - x.length);
    const parts = ["(?<![\\w.$])1_?232(?![\\w.])", ...names.map((nm) => "(?<![\\w$])" + escapeRe(nm) + "(?![\\w$])")];
    const re = new RegExp(parts.join("|"), "g");
    const lineResults = new Map();
    for (const match of a.m.matchAll(re)) {
      const pos = match.index;
      const idx = a.lineOf(pos);
      if (/^\s*(?:import\b|export\s*\{)/.test(a.m.slice(a.lineStarts[idx], pos + match[0].length))) continue;
      const localHere = localLimits.filter((x) => x.name === match[0]);
      if (localHere.length && !legacy.byFile.get(f).has(match[0])) {
        const owner = localHere.find((x) => pos >= x.fn.start && pos < x.fn.end);
        if (!owner || (pos >= owner.start && pos < owner.end)) continue;
      }
      const isDecl = legacy.declarations.some((d) => d.file === f && pos >= d.start && pos < d.end);
      if (isDecl) continue;

      const seg = a.segment(pos);
      const segmentCode = a.m.slice(seg.start, seg.end);
      const compared = comparisonAt(a, pos, match[0].length);
      const table = keyedTable(f, pos);
      const assignedLimit = /(?:\blimit\b|\bmax[\w$]*\b|\bmtu\b|[\w$]*(?:limit|mtu|maxbytes)[\w$]*)\s*(?:=|:)\s*$/i.test(a.m.slice(seg.start, pos)) ||
        /\breturn\s*$/.test(a.m.slice(seg.start, pos)) ||
        /[?:]\s*$/.test(a.m.slice(seg.start, pos)) && /\?/.test(segmentCode) ||
        /\bMath\.(?:min|max)\s*\(/.test(a.m.slice(Math.max(0, pos - 40), pos));
      if (!compared && !table && !assignedLimit) continue;

      const guard = findSizeGuard(sources, large, f, pos);
      const prev = lineResults.get(idx);
      if (!prev || !guard) lineResults.set(idx, guard || null);
      if (!guard) lineResults.set(idx, null);
    }
    for (const [idx, guard] of lineResults) {
      if (guard) aware.push({ ...evidence(f, idx), basis: guard });
      else flagged.push(evidence(f, idx));
    }

    for (const match of a.m.matchAll(/(?<![\w.])(?:8_?192|12_?288)(?![\w.])/g)) {
      const idx = a.lineOf(match.index);
      // A bare buffer size is not evidence of a larger transaction limit.
      const fn = a.enclosingFunction(match.index);
      const decl = large.declarations.find((d) => d.file === f && d.idx === idx);
      const line = a.m.slice(a.lineStarts[idx], a.lineStarts[idx + 1] ?? a.m.length);
      const declName = decl ? decl.name : "";
      const namedTxLimit = /(?:v1|v2|tx|transaction|wire|packet|mtu|simd|12kib)/i.test(declName) &&
        !/chunk|buf|buffer|cache|stream|file/i.test(declName);
      const table = keyedTable(f, match.index);
      const guards = structuralGuards(f, match.index);
      const guarded = guards.some((g) => a.wireCondition(g.code, g.text));
      const seg = a.segment(match.index);
      const comparesWire = comparisonAt(a, match.index, match[0].length) &&
        /\b(?:tx|transaction|wire|rawBytes|packet)\b/i.test(a.m.slice(seg.start, seg.end));
      if (namedTxLimit || table || guarded || comparesWire || (fn && /^(?:wireSizeLimit|transactionSizeLimit)$/.test(fn.name))) {
        if (!larger.some((e) => e.location === f.rel + ":" + (idx + 1))) {
          const value = Number(match[0].replace(/_/g, ""));
          larger.push({ ...evidence(f, idx), bytes: value });
        }
      }
      void line;
    }
  }

  const base = { declaredConstants: declared.slice(0, 10), versionAwareUses: aware.slice(0, 10), largerLimits: larger.slice(0, 10) };
  const fix = "Apply 1,232 B only to legacy and v0 transactions. Allow v1 (0x81) and v2 (0x82) up to 8,192 B by default, and up to 12,288 B only when the SIMD-0791 profile is selected. Treat unknown prefixes as legacy.";
  const values = [...new Set(larger.map((e) => e.bytes))].sort((x, y) => x - y);
  const largerText = values.length
    ? " Larger limit value(s) found: " + values.map((v) => v.toLocaleString("en-US") + " B").join(" and ") + "."
    : " No larger v1/v2 limit was found.";

  if (flagged.length) {
    return mk("size-limits", "Transaction size limits", "source heuristic", "fail",
      flagged.length + " size check(s) use the 1,232 B limit without a version-dependent branch or version-keyed limit, so v1/v2 transactions above 1,232 B may be rejected." + largerText,
      { evidence: flagged.slice(0, 20), fix, details: base });
  }
  if (aware.length && larger.length) {
    return mk("size-limits", "Transaction size limits", "source heuristic", "pass",
      aware.length + " use(s) of the 1,232 B limit found, each in a version-dependent branch, a dispatched function or a version-keyed limit." + largerText,
      { evidence: [...aware, ...larger].slice(0, 10), details: base });
  }
  if (aware.length) {
    return mk("size-limits", "Transaction size limits", "source heuristic", "warn",
      aware.length + " use(s) of the 1,232 B limit found in version-dependent code." + largerText,
      { evidence: aware.slice(0, 10), fix, details: base });
  }
  if (declared.length) {
    return mk("size-limits", "Transaction size limits", "source heuristic", "warn",
      "A 1,232 B constant is declared, but no version-dependent size comparison was found, so the tool cannot tell whether it applies to all versions." + largerText,
      { evidence: declared.slice(0, 10), fix, details: base });
  }
  return mk("size-limits", "Transaction size limits", "source heuristic", "warn",
    "No 1,232 B transaction size limit was found in the scanned source. Nothing is flagged, but the tool cannot confirm version-aware limits." + largerText,
    { fix, details: base });
}

export function checkWireVersionDetection(sources) {
  const title = "Wire version detection";
  const flagged = [], parsed = [];
  const headerRe = /\b(?:parse|read|decode|validate|verify|check|get)\w*header\w*\s*\(|\bheader\w*(?:parse|read|decode|validate)\w*\s*\(|\b(?:numRequiredSignatures|num_required_signatures|readonlySigners|readonlySigned|readonlyUnsigned|numReadonlySignedAccounts|numReadonlyUnsignedAccounts)\b|\b(?:const|let|var)\s+(?:requiredSignatures|required_signatures)\b/i;

  function namedFunctions(sourcesList, f, name) {
    const local = analyzeSource(f).functions.filter((fn) => fn.name === name);
    if (local.length) return local.map((fn) => ({ file: f, fn }));
    const out = [];
    for (const other of sourcesList) {
      if (other === f) continue;
      const base = path.basename(other.rel).replace(/\.[cm]?[jt]sx?$/, "");
      if (!f.text.includes(name) || !f.text.includes(base)) continue;
      for (const fn of analyzeSource(other).functions) if (fn.name === name) out.push({ file: other, fn });
    }
    return out;
  }

  function hasHeader(f, start, end, seen, level = 0) {
    const a = analyzeSource(f);
    const code = a.m.slice(start, end);
    if (headerRe.test(code)) return true;
    if (level >= 3) return false;
    for (const c of code.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(/g)) {
      if (["if", "for", "while", "switch", "catch", "function"].includes(c[1])) continue;
      for (const target of namedFunctions(sources, f, c[1])) {
        if (seen.has(target.fn)) continue;
        seen.add(target.fn);
        if (headerRe.test(target.fn.name + "(")) return true;
        if (hasHeader(target.file, target.fn.start, target.fn.end, seen, level + 1)) return true;
      }
    }
    return false;
  }

  for (const f of sources) {
    const a = analyzeSource(f), m = a.m;
    const re = /(?:&(?!&)\s*(?:0x80|0x7f|128|127)\b)|(?:\b(?:0x80|0x7f|128|127)\s*&(?!&))/gi;
    const done = new Set();
    for (const match of m.matchAll(re)) {
      const pos = match.index;
      const idx = a.lineOf(pos);
      if (done.has(idx)) continue;
      const fn = a.enclosingFunction(pos);
      const line = m.slice(a.lineStarts[idx], a.lineStarts[idx + 1] ?? m.length);
      const body = fn ? f.text.slice(fn.declStart, fn.end) : line;
      const near = f.lines.slice(Math.max(0, idx - 2), idx + 3).join("\n");
      const firstByte = /\[\s*0\s*\]|\.\s*at\s*\(\s*0\s*\)/.test(line);
      const versionWords = /version|legacy|prefix/i.test(fn ? fn.name : "") ||
        /\b(?:version|wireVersion|messageVersion|txVersion|legacy)\b/i.test(near) ||
        /['"]legacy['"]/.test(body);
      const compact = /\b(?:shift|compact|shortvec|short_u16|readShortVec|varint|leb)\w*/i.test(fn ? fn.name : "") ||
        /<<|>>>|>>/.test(line);
      if (compact && !firstByte) continue;
      if (!firstByte && !versionWords) continue;

      // A standalone named version function must parse the header itself or delegate to a parser.
      const start = fn ? fn.start : a.lineStarts[idx];
      const end = fn ? fn.end : (a.lineStarts[idx + 1] ?? m.length);
      let ok = hasHeader(f, start, end, new Set(fn ? [fn] : []));

      // If this helper only extracts a version, its callers may parse the header.
      if (!ok && fn && fn.name) {
        const calls = callSites(sources, f, fn);
        if (calls.length) {
          ok = calls.every((c) => {
            const cf = analyzeSource(c.file).enclosingFunction(c.pos);
            return cf && cf !== fn && hasHeader(c.file, cf.start, cf.end, new Set([cf, fn]));
          });
        }
      }
      done.add(idx);
      (ok ? parsed : flagged).push(evidence(f, idx));
    }
  }

  const details = { unparsedMaskSites: flagged.length, headerParsedMaskSites: parsed.slice(0, 10) };
  if (flagged.length) {
    return mk("wire-version-detection", title, "source heuristic", "fail",
      flagged.length + " place(s) extract a transaction version with & 0x80 or & 0x7f without parsing the transaction header.",
      { evidence: flagged.slice(0, 20), fix: "Recognize only 0x81 (v1) and 0x82 (v2), and parse and validate the v1/v2 header before applying a larger size limit. Treat other prefixes as legacy.", details });
  }
  if (parsed.length) {
    return mk("wire-version-detection", title, "source heuristic", "pass",
      parsed.length + " bit-mask version detection site(s) found; each is connected to transaction header parsing.",
      { evidence: parsed.slice(0, 10), details });
  }
  return mk("wire-version-detection", title, "source heuristic", "pass",
    "No bit-mask transaction version detection without header parsing was found in the scanned source.",
    { details });
}

function decoderInput(adapter, bytes) {
  if (adapter.input === "base64") return Buffer.from(bytes).toString("base64");
  if (adapter.input === "hex") return Buffer.from(bytes).toString("hex");
  return bytes.slice();
}

function rejectedValue(r) {
  if (r === null || r === false) return true;
  if (!r || typeof r !== "object" || ArrayBuffer.isView(r) || r instanceof ArrayBuffer) return false;
  return r.valid === false || r.ok === false || r.pass === false || r.accepted === false || r.rejected === true;
}

async function tryDecode(adapter, bytes, opts) {
  try {
    const value = await adapter.decode(decoderInput(adapter, bytes), opts);
    return { rejected: rejectedValue(value), value };
  } catch (e) {
    return { rejected: true, error: e };
  }
}

function classification(value) {
  if (!value || typeof value !== "object") return { version: undefined, limit: undefined, rejected: undefined };
  let version;
  for (const k of ["version", "wireVersion", "format"]) {
    if (value[k] !== undefined) { version = value[k]; break; }
  }
  if (value.format === "legacy" || value.format === "v0") version = value.format;
  let limit;
  for (const k of ["limit", "maxBytes", "sizeLimit", "mtu"]) {
    if (typeof value[k] === "number") { limit = value[k]; break; }
  }
  let rejected;
  if (typeof value.pass === "boolean") rejected = !value.pass;
  else if (typeof value.accepted === "boolean") rejected = !value.accepted;
  else if (typeof value.rejected === "boolean") rejected = value.rejected;
  else if (typeof value.ok === "boolean") rejected = !value.ok;
  return { version, limit, rejected };
}

function errorClassification(e) {
  const out = classification(e);
  if (!e) return out;
  const msg = errMsg(e);
  const legacy = /\blegacy(?:\s*\/\s*v0)?\b[^\n]*?\b(?:exceeds?|limit|maximum|max)\b[^\n]*?\b1,?232\b/i.test(msg);
  if (legacy) {
    if (out.version === undefined) out.version = "legacy";
    if (out.limit === undefined) out.limit = 1232;
  }
  return out;
}

const isLegacyClass = (v) => v === "legacy" || v === "v0" || v === 0 || v === "0" || v === "legacy/v0";

async function classifyProbe(adapter, size, bytes, opts, decoded) {
  let version, limit, rejected;
  const notes = [];
  if (size) {
    try {
      const input = size.inputAdapter ? decoderInput(size.inputAdapter, bytes) : bytes.slice();
      const r = size.sdkStyle
        ? await size.check(input, undefined, opts)
        : await size.check(input, opts);
      const c = classification(r);
      version = c.version; limit = c.limit; rejected = c.rejected;
      if (r === false) rejected = true;
    } catch (e) {
      const c = errorClassification(e);
      version = c.version; limit = c.limit; rejected = true;
    }
  }
  if (adapter && adapter.version) {
    try {
      const v = await adapter.version(decoderInput(adapter, bytes), opts);
      const c = v && typeof v === "object" ? classification(v) : { version: v };
      if (size && version !== undefined && c.version !== undefined && isLegacyClass(version) !== isLegacyClass(c.version)) {
        notes.push("decoder version classifier and size check disagree");
      }
      // Any non-legacy classification must fail.
      if (!isLegacyClass(c.version) || version === undefined) version = c.version;
      if (c.limit !== undefined && (limit === undefined || c.limit !== 1232)) limit = c.limit;
    } catch (e) {
      notes.push("version classifier threw: " + errMsg(e));
      version = null;
    }
  }
  if (adapter && adapter.limit && version !== undefined && version !== null) {
    try {
      const l = await adapter.limit(version, opts);
      if (limit === undefined || l !== 1232) limit = l;
    } catch (e) {
      notes.push("limit function threw: " + errMsg(e));
    }
  }
  if (decoded) {
    const c = decoded.error ? errorClassification(decoded.error) : classification(decoded.value);
    // If the decoder accepted the probe and reported a version, that classification also matters.
    if (!size && (!adapter || !adapter.version)) {
      if (version === undefined) version = c.version;
      if (limit === undefined) limit = c.limit;
    } else if (!decoded.rejected && c.version !== undefined && !isLegacyClass(c.version)) {
      version = c.version;
    }
  }
  return { version: version === undefined ? null : version, limit: limit === undefined ? null : limit, rejected, notes };
}

async function checkMalformedPrefixes(adapter, size, vectors) {
  const title = "Malformed wire prefixes";
  const id = "malformed-prefixes";
  if (!adapter && !size) {
    return mk(id, title, "runtime", "skipped", "No decoder or size check configured, so malformed wire prefixes were not tested.");
  }
  const location = adapter ? adapter.module : size.module;
  const loadError = adapter && adapter.error ? adapter.error : size && size.error ? size.error : null;
  if (loadError) return mk(id, title, "runtime", "fail", "Could not load the configured reader or size check: " + loadError, { evidence: [{ location, snippet: loadError }] });
  if (vectors.malformedError || !vectors.malformed || vectors.malformed.length !== 18) {
    return mk(id, title, "runtime", "fail", "The 18 malformed-prefix test vectors could not be loaded" + (vectors.malformedError ? ": " + vectors.malformedError : "."),
      { evidence: [{ location, snippet: "malformed-prefixes.json" }] });
  }

  const profiles = [{ name: "default", opts: {} }, { name: "simd-0791", opts: SIMD_0791 }];
  const results = [];
  let rejectedCount = 0;
  for (const v of vectors.malformed) {
    let ok = true;
    const notes = [];
    let allRejected = true;
    for (const p of profiles) {
      if (adapter) {
        const d = await tryDecode(adapter, v.bytes, p.opts);
        if (!d.rejected) {
          allRejected = false; ok = false;
          notes.push(p.name + ": decoder accepted the wire");
        }
      }
      if (size) {
        const c = await classifyProbe(null, size, v.bytes, p.opts, null);
        if (c.rejected === undefined && !adapter) {
          ok = false; allRejected = false;
          notes.push(p.name + ": size check did not report whether the wire was rejected");
        }
        if (!adapter && !c.rejected) allRejected = false;
        if (adapter && c.rejected === false && v.bytes.length > LEGACY_LIMIT) {
          ok = false;
          notes.push(p.name + ": size check accepted the oversized wire");
        }
        if (c.limit !== null && c.limit !== LEGACY_LIMIT) {
          ok = false;
          notes.push(p.name + ": size check used limit " + c.limit);
        }
        if (c.version !== null && !isLegacyClass(c.version)) {
          ok = false;
          notes.push(p.name + ": size check classified the wire as " + String(c.version));
        }
        if (!adapter) {
          if (v.bytes.length > LEGACY_LIMIT && !c.rejected) {
            ok = false; notes.push(p.name + ": oversized wire was not rejected");
          } else if (v.bytes.length <= LEGACY_LIMIT && !c.rejected) {
            // A size-only function checks length; a short malformed wire is rejected by a decoder.
            // Without a decoder, require the conservative classification for short wires.
            ok = ok && c.limit === LEGACY_LIMIT && isLegacyClass(c.version);
            if (!ok) notes.push(p.name + ": short malformed wire was not classified as legacy with a 1,232 B limit");
          }
        }
      }
    }
    if (allRejected) rejectedCount++;
    results.push({ vector: v.id, bytes: v.bytes.length, rejected: allRejected, ok, note: notes.join("; ") });
  }

  const probeBytes = new Uint8Array(3000);
  probeBytes[0] = 0x81;
  probeBytes[1] = 0x01;
  const probes = [];
  for (const p of profiles) {
    const d = adapter ? await tryDecode(adapter, probeBytes, p.opts) : null;
    const c = await classifyProbe(adapter, size, probeBytes, p.opts, d);
    const rejected = adapter
      ? d.rejected && (!size || c.rejected !== false)
      : c.rejected === true;
    const ok = rejected && isLegacyClass(c.version) && c.limit === LEGACY_LIMIT && c.notes.length === 0;
    probes.push({
      profile: p.name, bytes: probeBytes.length, prefix: "0x81 0x01",
      version: c.version, limit: c.limit, rejected, ok, notes: c.notes,
    });
  }
  const good = results.filter((r) => r.ok).length;
  const probesOk = probes.every((p) => p.ok);
  const p0 = probes[0];
  const status = good === results.length && probesOk ? "pass" : "fail";
  const vectorText = adapter
    ? good + "/" + results.length + " malformed-prefix vectors were rejected"
    : good + "/" + results.length + " malformed-prefix vectors followed the legacy size rule (" + rejectedCount + " rejected)";
  return mk(id, title, "runtime", status,
    vectorText + " under the default and SIMD-0791 profiles. 3,000 B 0x81 0x01 probe: " +
      (p0.version === null ? "classification not reported" : "classified as " + String(p0.version)) + ", " +
      (p0.limit === null ? "limit not reported" : "limit " + Number(p0.limit).toLocaleString("en-US") + " B") + ", " +
      (p0.rejected ? "rejected" : "not rejected") + (probesOk ? "." : "; the probe did not give the required legacy / 1,232 B / rejected result in every profile."),
    {
      evidence: [{ location, snippet: adapter ? "decode=" + adapter.decodeName : "size check=" + size.name }],
      fix: status === "fail"
        ? "Reject every malformed-prefix vector. Classify the 3,000 B 0x81 0x01 probe as legacy, apply the 1,232 B limit and reject it. Configure decoder.version and decoder.limit, or sizeCheck, so the tool can observe the classification."
        : null,
      details: { vectors: results, probes },
    });
}


async function roundTrip(adapter, bytes, opts) {
  const input = adapter.input === "base64" || adapter.input === "hex" ? decoderInput(adapter, bytes) : bytes;
  const decoded = await adapter.decode(input, opts);
  const encoded = toBytes(await adapter.encode(decoded, opts), adapter.output);
  return encoded;
}

async function checkV2RoundTrip(adapter, vectors) {
  const title = "V2 reader round trip";
  if (!adapter) {
    return mk("v2-round-trip", title, "runtime", "skipped",
      "No decoder/encoder configured. Add " + CONFIG_FILE + " with decoder.module, or pass --decoder <module>, to run the public wires through your reader.");
  }
  if (adapter.error) {
    return mk("v2-round-trip", title, "runtime", "fail", "Could not load the configured reader: " + adapter.error,
      { evidence: [{ location: adapter.module, snippet: adapter.error }], fix: "Check the module path and the decode/encode export names in the config." });
  }
  const results = [];
  let failed = 0;
  for (const w of vectors.wires) {
    let ok = false;
    let note = "";
    try {
      const enc = await roundTrip(adapter, w.bytes, {});
      ok = bytesEqual(enc, w.bytes);
      if (!ok) note = enc ? "re-encoded bytes differ (" + enc.length + " B vs " + w.bytes.length + " B)" : "encoder did not return bytes";
    } catch (e) {
      note = "threw: " + errMsg(e);
    }
    if (!ok) failed++;
    results.push({ vector: w.id, format: w.format, bytes: w.bytes.length, ok, note });
  }
  const v2 = results.filter((r) => r.format === "v2");
  const status = failed ? "fail" : "pass";
  return mk("v2-round-trip", title, "runtime", status,
    (results.length - failed) + "/" + results.length + " saved wires round-tripped byte for byte (" + v2.filter((r) => r.ok).length + "/" + v2.length + " V2).",
    {
      evidence: [{ location: adapter.module, snippet: "decode=" + adapter.decodeName + ", encode=" + adapter.encodeName }],
      fix: failed ? "Decode each saved wire and re-encode it; the output must equal the input. Check V2 typed signature slots (0x00 Ed25519, 0x01 ML-DSA-44) and that the reader keeps the exact signed message bytes." : null,
      details: { reader: adapter.module, vectors: results },
    });
}

async function check12k(adapter, vectors) {
  const title = "12 KiB probes (SIMD-0791 profile)";
  if (!adapter) return mk("simd-0791-12k", title, "runtime", "skipped", "No decoder/encoder configured, so the 12,288 B probes were not run.");
  if (adapter.error) return mk("simd-0791-12k", title, "runtime", "fail", "Could not load the configured reader: " + adapter.error, { evidence: [{ location: adapter.module, snippet: adapter.error }] });
  const probes = vectors.sizes.filter((s) => s.bytes.length === SIMD_0791_LIMIT);
  const results = [];
  let failed = 0;
  for (const p of probes) {
    let ok = false;
    let note = "";
    try {
      const enc = await roundTrip(adapter, p.bytes, SIMD_0791);
      ok = bytesEqual(enc, p.bytes);
      if (!ok) note = "re-encoded bytes differ";
    } catch (e) { note = "threw: " + errMsg(e); }
    if (!ok) failed++;
    results.push({ vector: p.id, signers: p.signers, bytes: p.bytes.length, ok, note });
  }
  // Informational: behaviour of the same probes under the default profile.
  const defaults = [];
  for (const p of probes) {
    let accepted = false;
    try { accepted = bytesEqual(await roundTrip(adapter, p.bytes, {}), p.bytes); } catch { accepted = false; }
    defaults.push({ vector: p.id, acceptedByDefault: accepted });
  }
  if (!probes.length) return mk("simd-0791-12k", title, "runtime", "skipped", "No 12,288 B size fixtures available.");
  return mk("simd-0791-12k", title, "runtime", failed ? "fail" : "pass",
    (probes.length - failed) + "/" + probes.length + " 12,288 B V2 fixtures round-tripped with { profile: \"simd-0791\" }.",
    {
      evidence: [{ location: adapter.module, snippet: "decode/encode called with { profile: \"simd-0791\" }" }],
      fix: failed ? "With { profile: \"simd-0791\" }, accept v1/v2 wires up to 12,288 B. Keep the default v1/v2 limit at 8,192 B and legacy/v0 at 1,232 B." : null,
      details: { probes: results, defaultProfile: defaults, note: "Default-profile results are informational: readers may accept 12,288 B by default or only with the profile." },
    });
}

async function nobleAvailable() {
  // Resolve only from the tool itself and the SDK directory that belongs to the tool.
  const bases = [fileURLToPath(import.meta.url), path.join(HERE, "..", "package.json"), path.join(HERE, "..", "sdk", "package.json")];
  for (const base of bases) {
    try {
      const req = createRequire(base);
      const mod = await import(pathToFileURL(req.resolve("@noble/post-quantum/ml-dsa.js")).href);
      if (mod.ml_dsa44) return mod.ml_dsa44;
    } catch { /* try next */ }
  }
  return null;
}

function isMissingNoble(message) {
  return /@noble\/(post-quantum|curves|hashes)/.test(message || "") && /Cannot find|not found|ERR_MODULE_NOT_FOUND/i.test(message || "");
}

async function checkMldsa(mldsa, vectors) {
  const title = "ML-DSA-44 sign and verify round trip";
  const ml = await nobleAvailable();
  if (!ml) {
    return mk("mldsa44-round-trip", title, "runtime", "skipped",
      "@noble/post-quantum is not installed next to the tool, so the ML-DSA-44 round trip was skipped (a skipped check is never a pass).",
      { fix: "Install the optional library next to the tool (npm install @noble/post-quantum) and run the self-check again." });
  }
  if (mldsa && mldsa.error && isMissingNoble(mldsa.error)) {
    return mk("mldsa44-round-trip", title, "runtime", "skipped",
      "The ML-DSA-44 module needs @noble/post-quantum, which could not be loaded, so this check was skipped (a skipped check is never a pass).",
      { evidence: [{ location: mldsa.module, snippet: mldsa.error }], fix: "Install the optional library (npm install @noble/post-quantum) and run the self-check again." });
  }
  if (mldsa && mldsa.error) {
    return mk("mldsa44-round-trip", title, "runtime", "fail", "Could not load the configured ML-DSA-44 module: " + mldsa.error,
      { evidence: [{ location: mldsa.module, snippet: mldsa.error }] });
  }
  if (mldsa) {
    const results = [];
    let failed = 0;
    for (const v of vectors.pq) {
      const opts = v.bytes.length > V2_DEFAULT_LIMIT ? SIMD_0791 : {};
      let ok = false;
      let note = "";
      try {
        const r = await mldsa.verify(v.bytes, opts);
        const valid = r === true || (r && r.valid === true);
        if (v.expected === "verify") {
          ok = valid;
          if (!ok) note = "expected verify, got " + JSON.stringify(r && typeof r === "object" ? { valid: r.valid, reason: r.reason } : r);
          if (ok && mldsa.resign) {
            // Re-signing is only checked when the module can rebuild keypairs; see details.
          }
        } else {
          ok = !valid;
          if (!ok) note = "expected reject, but the vector verified";
        }
      } catch (e) {
        ok = false;
        note = "threw: " + errMsg(e);
      }
      if (!ok) failed++;
      results.push({ vector: v.id, expected: v.expected, bytes: v.bytes.length, ok, note });
    }
    let resign = null;
    if (mldsa.resign && mldsa.keypairFromSeed && mldsa.decode) {
      const single = vectors.pq.find((v) => v.id === "mldsa44_single_v2");
      try {
        const kp = await mldsa.keypairFromSeed(new Uint8Array(Buffer.from(vectors.seeds.mldsa44_signer_1, "hex")));
        const again = toBytes(await mldsa.resign(single.bytes, [kp], {}), mldsa.output);
        resign = { vector: single.id, identical: bytesEqual(again, single.bytes) };
      } catch (e) {
        resign = { vector: single.id, identical: false, note: errMsg(e) };
      }
      if (!resign.identical) failed++;
    }
    return mk("mldsa44-round-trip", title, "runtime", failed ? "fail" : "pass",
      "Project ML-DSA-44 verifier: " + results.filter((r) => r.ok).length + "/" + results.length + " public PQ vectors gave the expected result" + (resign ? "; deterministic re-sign " + (resign.identical ? "matched" : "did not match") + " the saved wire" : "") + ".",
      {
        evidence: [{ location: mldsa.module, snippet: "verify=" + mldsa.verifyName + (mldsa.resign ? ", resign=" + mldsa.resignName : "") }],
        fix: failed ? "Verify every typed signature slot of a V2 transaction (ML-DSA-44 with the signer address as context, Ed25519 over the same message bytes) and reject forged, tampered or wrong-key vectors." : null,
        details: { mode: "project module", vectors: results, resign },
      });
  }
  // Library-only round trip.
  const seed = new Uint8Array(Buffer.from(vectors.seeds.mldsa44_signer_1 || "01".repeat(32), "hex"));
  const msg = vectors.pq[0] ? vectors.pq[0].bytes.slice(0, 256) : new TextEncoder().encode("qubitstead pq self-check");
  let ok = false;
  let note = "";
  try {
    const { secretKey, publicKey } = ml.keygen(seed);
    const sig = ml.sign(msg, secretKey);
    const good = ml.verify(sig, msg, publicKey);
    const bad = new Uint8Array(sig); bad[0] ^= 1;
    let badOk = false;
    try { badOk = ml.verify(bad, msg, publicKey); } catch { badOk = false; }
    ok = good === true && badOk === false && sig.length === 2420 && publicKey.length === 1312;
    if (!ok) note = "verify=" + good + ", tampered verify=" + badOk + ", sig=" + sig.length + " B, pk=" + publicKey.length + " B";
  } catch (e) { note = "threw: " + errMsg(e); }
  return mk("mldsa44-round-trip", title, "runtime", "info",
    ok ? "Library round trip only (info, not counted): @noble/post-quantum signed and verified an ML-DSA-44 message and rejected a tampered signature. No project ML-DSA-44 module was configured, so project code was not exercised."
       : "Library round trip failed (info, not counted): " + note,
    {
      evidence: [{ location: "@noble/post-quantum/ml-dsa.js", snippet: "ml_dsa44 keygen/sign/verify" }],
      fix: ok ? null : "Check the installed @noble/post-quantum version (0.4.0 or later).",
      details: { mode: "library only", counted: false, libraryRoundTrip: ok ? "succeeded" : "failed" },
    });
}

function closingParen(a, open) {
  return a.pairs.has(open) ? a.pairs.get(open) : open;
}

function pdaDerivationSite(f, pos, args) {
  const a = analyzeSource(f);
  const fn = a.enclosingFunction(pos);
  for (const loop of a.loops) {
    if (pos < loop.start || pos >= loop.end) continue;
    const body = f.text.slice(loop.start, loop.end);
    if (/\bbump\b/i.test(loop.head) || /\bbump\b/i.test(body)) {
      // PDA searches select off-curve candidates. Do not exempt a loop that rejects them.
      const seg = a.segment(pos);
      const local = f.text.slice(seg.start, Math.min(loop.end, seg.end + 120));
      const rejectsOffCurve = /!\s*(?:[\w$]+\.)*isOn\w*\s*\(/.test(local) && /\bthrow\b|\breturn\s+false\b/.test(local);
      if (!rejectsOffCurve) return true;
    }
  }
  if (fn && /^(?:createProgramAddress|createProgramAddressSync|derivePda|deriveProgramAddress)$/i.test(fn.name)) {
    // Canonical PDA creation rejects on-curve candidates, not off-curve addresses.
    const seg = a.segment(pos);
    const s = f.text.slice(seg.start, seg.end);
    if (!/!/.test(s.replace(/!==?/g, "")) && !/(?:===?)\s*false/.test(s)) return true;
  }
  void args;
  return false;
}

export function checkOffCurve(sources) {
  const title = "Off-curve PDA/ATA handling";
  const rejects = [], ambiguous = [], exempt = [];
  const push = (arr, f, pos) => {
    const e = evidence(f, analyzeSource(f).lineOf(pos));
    if (!arr.some((x) => x.location === e.location && x.snippet === e.snippet)) arr.push(e);
  };

  for (const f of sources) {
    const a = analyzeSource(f), m = a.m;
    const curveNames = new Set(["isOnCurve", "isOnEd25519Curve", "isOnCurveCheck", "isOnEdwardsCurve"]);
    for (const x of m.matchAll(/\b(?:isOnCurve|isOnEd25519Curve|isOnCurveCheck)\s+as\s+([\w$]+)/g)) curveNames.add(x[1]);
    const re = new RegExp("(?<![\\w$])(?:[A-Za-z_$][\\w$]*\\s*(?:\\?\\.|\\.)\\s*)*(?:" + [...curveNames].map(escapeRe).join("|") + ")\\b", "g");

    for (const match of m.matchAll(re)) {
      const pos = match.index;
      const before = m.slice(Math.max(0, pos - 100), pos);
      if (/\bfunction\s*\*?\s*$/.test(before)) continue;
      const idx = a.lineOf(pos);
      const lineStart = a.lineStarts[idx];
      if (/^\s*(?:import\b|export\s*\{)/.test(m.slice(lineStart, a.lineStarts[idx + 1] ?? m.length))) continue;
      let open = a.ws(pos + match[0].length);
      if (m[open] !== "(") {
        // References such as filter(isOnCurve) or aliases of the predicate.
        const prev = m[pos - 1];
        if (prev === "." ) continue;
        const seg = a.segment(pos);
        const s = m.slice(seg.start, seg.end);
        if (/^\s*(?:const|let|var)\s+[\w$]+\s*=\s*[\w$.]+\s*;?\s*$/.test(s)) {
          const am = /^\s*(?:const|let|var)\s+([\w$]+)/.exec(s);
          if (am) curveNames.add(am[1]);
        }
        if (!/^\s*(?:import|export)\b/.test(s)) push(ambiguous, f, pos);
        continue;
      }
      const end = closingParen(a, open);
      const args = f.text.slice(open + 1, end);
      if (pdaDerivationSite(f, pos, args)) { push(exempt, f, pos); continue; }

      const suffix = m.slice(end + 1, Math.min(m.length, end + 60));
      const negated = /(?:^|[^\w$])!\s*\(*\s*$/.test(before) ||
        /^\s*\)?\s*(?:===?|!==?)\s*(?:false|0)\b/.test(suffix) ||
        /(?:\bfalse\s*===?\s*)$/.test(before);
      const mustBeOnCurve = /^\s*\)?\s*===?\s*true\b/.test(suffix) || /^\s*\)?\s*!==?\s*false\b/.test(suffix);
      const inAssert = /\b(?:assert(?:\.\w+)?|invariant|ensure|requireOnCurve)\s*\(\s*\(*\s*$/.test(before);

      // Find an enclosing assertion or if-condition.
      let enclosingAssert = false, enclosingIf = null, enclosingReturn = false;
      for (let p = a.parent[pos]; p >= 0; p = a.parent[p]) {
        const pre = m.slice(Math.max(0, p - 40), p);
        if (/\b(?:assert(?:\.\w+)?|invariant|ensure)\s*$/.test(pre)) enclosingAssert = true;
        if (/\bif\s*$/.test(pre)) {
          for (const node of a.ifs.values()) if (node.cp === p) enclosingIf = node;
          break;
        }
        if (m[p] === "{") break;
      }
      const seg = a.segment(pos);
      const stmt = m.slice(seg.start, seg.end);
      if (/\breturn\b/.test(m.slice(seg.start, pos))) enclosingReturn = true;

      // Follow a stored predicate result to later uses in the same function.
      const stored = /^\s*(?:const|let|var)\s+([\w$]+)\s*=/.exec(stmt);
      let storedReject = false, diagnostic = false;
      if (stored) {
        const name = stored[1];
        const fn = a.enclosingFunction(pos);
        const from = seg.end, to = fn ? fn.end : m.length;
        const later = m.slice(from, to);
        const nre = escapeRe(name);
        storedReject = new RegExp("(?:!\\s*" + nre + "\\b|\\b" + nre + "\\s*===?\\s*false|\\bassert(?:\\.\\w+)?\\s*\\(\\s*" + nre + "\\b)").test(later);
        if (new RegExp("\\b(?:offCurve|off_curve)\\w*\\s*=[^;\\n]*!\\s*" + nre, "i").test(later) ||
            new RegExp("\\b" + nre + "\\b").test(later) && /\boff[-_]?curve\b/i.test(later) && !/\bthrow\b/.test(later.slice(0, 1200)) &&
            !storedReject) diagnostic = true;
        // A value used only to classify addresses is not a rejection.
        if (storedReject && !diagnostic) {
          const uses = [...later.matchAll(new RegExp("(?<![\\w$])" + nre + "(?![\\w$])", "g"))];
          const rejectingUses = uses.some((u) => {
            const p = from + u.index;
            const ss = a.segment(p);
            const text = m.slice(ss.start, ss.end);
            if (/\b(?:assert|invariant)\b/.test(text)) return true;
            for (const node of a.ifs.values()) {
              if (p > node.cp && p < (a.pairs.get(node.cp) ?? -1)) {
                const body = m.slice(node.con.start, node.con.end);
                return /\bthrow\b|\breturn\s+(?:false|null)\b|\breject\b/.test(body);
              }
            }
            return false;
          });
          if (!rejectingUses) {
            storedReject = false;
            if (/\boff[-_]?curve\b/i.test(later)) diagnostic = true;
          }
        }
      }

      let branchReject = false, branchAllowsOffCurve = false;
      if (enclosingIf) {
        const body = m.slice(enclosingIf.con.start, enclosingIf.con.end);
        branchReject = /\bthrow\b|\breturn\s+(?:false|null|undefined)\b|\breject\s*\(|\bcontinue\b/.test(body) ||
          /\breturn\b/.test(body) && negated;
        branchAllowsOffCurve = !negated && /!\s*[\w$.?]*\s*$/.test("");
      }
      // Explicitly requiring an off-curve value rejects on-curve values instead.
      if (enclosingIf && !negated && /^\s*[\w$.?]+\s*\([\s\S]*\)\s*$/.test(enclosingIf.code.trim()) && branchReject) {
        branchAllowsOffCurve = true;
      }

      if (diagnostic) { push(exempt, f, pos); continue; }
      if (branchAllowsOffCurve) { push(exempt, f, pos); continue; }
      if (inAssert || enclosingAssert || mustBeOnCurve || storedReject || (negated && (branchReject || enclosingIf || enclosingReturn)) ||
          (enclosingReturn && !/!\s*$/.test(before) && /^/.test(stmt)) ) {
        push(rejects, f, pos);
      } else {
        push(ambiguous, f, pos);
      }
    }

    // Noble point decoding also enforces that bytes represent a curve point.
    for (const match of m.matchAll(/\b(?:ExtendedPoint|EdwardsPoint|Point|ed25519\.Point|ed25519\.ExtendedPoint)\s*\.\s*(?:fromHex|fromBytes)\s*\(/g)) {
      const pos = match.index;
      const open = pos + match[0].length - 1;
      const end = closingParen(a, open);
      const args = f.text.slice(open + 1, end);
      const fn = a.enclosingFunction(pos);
      if (pdaDerivationSite(f, pos, args)) { push(exempt, f, pos); continue; }
      if (/addr|account|owner|recipient|wallet|signer|key/i.test(args) || (fn && /addr|account|owner|recipient|wallet|signer/i.test(fn.name))) {
        push(rejects, f, pos);
      } else {
        push(ambiguous, f, pos);
      }
    }
  }

  const derives = findAll(sources, /findProgramAddress|createProgramAddress|getProgramDerivedAddress|getAssociatedTokenAddress|findAssociatedTokenPda|associatedTokenProgram|ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL|typed-signer|deriveMldsa44Address/);
  const offCurveAware = sources.flatMap((f) => {
    const a = analyzeSource(f);
    const out = [];
    a.m.split("\n").forEach((line, i) => { if (/off[-_ ]?curve/i.test(line)) out.push({ file: f, idx: i }); });
    return out;
  });
  const fix = "Do not require signer or account addresses to be on the Ed25519 curve. PDAs, associated token accounts and SIMD-0759 ML-DSA-44 signer addresses are off-curve by design.";
  const details = { rejectedOffCurveSites: rejects.length, unclassifiedCurveUses: ambiguous.length, exemptCurveUses: exempt.slice(0, 10) };
  if (rejects.length) {
    return mk("off-curve-addresses", title, "source heuristic", "fail",
      rejects.length + " place(s) require addresses or keys to be on the Ed25519 curve." +
      (ambiguous.length ? " " + ambiguous.length + " additional curve check(s) need review." : ""),
      { evidence: [...rejects, ...ambiguous].slice(0, 20), fix, details });
  }
  if (ambiguous.length) {
    return mk("off-curve-addresses", title, "source heuristic", "warn",
      ambiguous.length + " curve check(s) were found outside a recognized PDA derivation; the tool cannot tell whether they reject off-curve addresses.",
      { evidence: ambiguous.slice(0, 20), fix, details });
  }
  if (derives.length || offCurveAware.length || exempt.length) {
    const kinds = [];
    if (derives.length) kinds.push("PDA/ATA derivation");
    if (offCurveAware.length) kinds.push("code referring to off-curve values");
    return mk("off-curve-addresses", title, "source heuristic", "pass",
      (kinds.length ? "Found " + kinds.join(" and ") + ". " : "") +
      "No check rejecting off-curve addresses was found" +
      (exempt.length ? "; " + exempt.length + " curve check(s) are used for PDA derivation, typed-signer bump search or address classification." : "."),
      { evidence: [...derives.slice(0, 5), ...offCurveAware.slice(0, 3)].map((h) => evidence(h.file, h.idx)).concat(exempt.slice(0, 2)), details });
  }
  return mk("off-curve-addresses", title, "source heuristic", "warn",
    "No PDA/ATA derivation and no curve checks found, so the tool cannot tell how off-curve addresses are handled.",
    { fix, details });
}

function signatureWords(s) {
  return /(?:^|[^A-Za-z])(?:sig|sigs|signature|signatures|SIG|SIGS|SIGNATURE|SIGNATURES)(?:$|[^a-z])/.test(
      String(s).replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2").toLowerCase()
    ) || /\b(?:ED25519_SIG_LEN|SIG_LEN|SIGNATURE_LENGTH)\b/.test(String(s));
}

function schemeCondition(code, text) {
  if (/\bed25519\w*/i.test(code)) return true;
  if (/['"]ed25519['"]/i.test(text) && /===|!==|==|!=|\bcase\b|\.includes\s*\(/.test(code + text)) return true;
  if (/\b(?:scheme|schemeByte|schemeId|scheme_id|signatureScheme|sigScheme|signatureType|sigType)\b/.test(code) &&
      /(?:===|!==|==|!=|\bscheme\b)/.test(code)) return true;
  if (/\b(?:version|format)\b/.test(code) && /(?:legacy|v0)/i.test(text)) return true;
  return false;
}

function signatureSiteScoped(sources, f, pos, seen = new Set()) {
  const a = analyzeSource(f);
  const guards = structuralGuards(f, pos);
  for (const g of guards) {
    if (schemeCondition(g.code, g.text)) return true;
    if (g.switch && /scheme|sig.*type|signatureType/i.test(g.code)) return true;
  }
  const seg = a.segment(pos);
  // The same line may name an Ed25519-specific operation or constant.
  const idx = a.lineOf(pos);
  const line = f.text.slice(a.lineStarts[idx], a.lineStarts[idx + 1] ?? f.text.length);
  const codeLine = a.m.slice(a.lineStarts[idx], a.lineStarts[idx + 1] ?? f.text.length);
  if (/\b\w*ed25519\w*\b/i.test(codeLine)) return true;
  if (['"ed25519"', "'ed25519'"].some((s) => line.includes(s)) && /===|!==|\bcase\b|&&/.test(codeLine)) return true;
  void seg;

  const fn = a.enclosingFunction(pos);
  if (!fn || seen.has(fn)) return false;
  seen.add(fn);
  {
    const before = a.m.slice(fn.start, pos);
    const after = a.m.slice(pos, fn.end);
    const count = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:[\w$]+\.)?(?:compactU16|readShortVec|readCompactU16|shortvec)\s*\([^)]*\)/i.exec(before);
    if (count && signatureWords(count[1]) && /\b(?:parseMessageAt|parseLegacyMessage|decodeLegacyMessage|readLegacyMessage)\s*\(/.test(after)) {
      const loop = a.loops.find((l) => pos >= l.start && pos < l.end);
      if (loop && new RegExp("(?<![\\w$])" + escapeRe(count[1]) + "(?![\\w$])").test(loop.head)) return true;
    }
  }
  if (/ed25519/i.test(fn.name) && !/ml.?dsa/i.test(fn.name)) return true;
  const calls = callSites(sources, f, fn).filter((c) => !(c.file === f && c.pos >= fn.start && c.pos < fn.end));
  if (calls.length && calls.every((c) => {
    const ca = analyzeSource(c.file);
    return structuralGuards(c.file, c.pos).some((g) => schemeCondition(g.code, g.text) || ca.wireCondition(g.code, g.text)) ||
      signatureSiteScoped(sources, c.file, c.pos, new Set(seen));
  })) return true;

  // A legacy-only parser is limited to legacy signatures.
  if (/legacy/i.test(fn.name) && !calls.length) return false;
  return false;
}

export function checkSignatureAbstraction(sources) {
  const title = "Signature abstraction (no fixed 64-byte assumption)";
  const constants = collectConstants(sources, { builtin: [], value: /^(?:64|0x40)$/ });
  const fixed = [], scoped = [], typed = [];
  const typedRe = /ml[-_]?dsa|(?<![\w$])MLDSA\w*|\btyped[-_ ]?signer|\btimedSlots\b|(?:\.|\b)(?:schemeId|scheme_id|schemeByte)\b|\b[\w$]+\.scheme\b|\bfalcon[-_]?512\b|\bXMSS\b/i;

  for (const f of sources) {
    const a = analyzeSource(f), m = a.m;
    const decls = constants.declarations.filter((d) => d.file === f);
    const sigConsts = [...constants.byFile.get(f).entries()]
      .filter(([name, label]) => signatureWords(name) || signatureWords(label))
      .map(([name]) => name);
    const lengths = ["64", "0x40", ...sigConsts.map(escapeRe)];
    const L = "(?:(?:" + lengths.join("|") + "))";
    const endL = "(?![\\w$.])";
    const startL = "(?<![\\w$.])";
    const patterns = [
      { re: new RegExp("([\\w$?.\\[\\]]+?)\\s*\\.\\s*(?:length|byteLength)\\s*(?:!==|===|!=|==|<=|>=|<|>)\\s*" + L + endL, "g"), kind: "length" },
      { re: new RegExp(startL + L + "\\s*(?:!==|===|!=|==|<=|>=|<|>)\\s*([\\w$?.\\[\\]]+\\s*\\.\\s*(?:length|byteLength))", "g"), kind: "length" },
      { re: new RegExp("\\b(?:new\\s+)?(?:Uint8Array|Uint8ClampedArray|ArrayBuffer|Array)\\s*\\(\\s*" + L + "\\s*\\)", "g"), kind: "allocation" },
      { re: new RegExp("\\bBuffer\\s*\\.\\s*alloc(?:Unsafe)?\\s*\\(\\s*" + L + "\\s*(?:,[^)]*)?\\)", "g"), kind: "allocation" },
      { re: new RegExp("([\\w$?.\\[\\]]+?)\\s*\\.\\s*(?:subarray|slice|substring)\\s*\\(\\s*0\\s*,\\s*" + L + "\\s*\\)", "g"), kind: "slice" },
      { re: new RegExp("([\\w$?.\\[\\]]+?)\\s*\\.\\s*(?:subarray|slice)\\s*\\([^,()\\n]+,\\s*[^,()\\n]*\\+\\s*" + L + "\\s*\\)", "g"), kind: "slice" },
      { re: new RegExp("([\\w$]+)\\s*\\+=\\s*" + L + endL, "g"), kind: "increment" },
      { re: new RegExp("([\\w$]+)\\s*=\\s*\\1\\s*\\+\\s*" + L + endL, "g"), kind: "increment" },
      { re: new RegExp("\\.\\s*(?:take|read|readBytes)\\s*\\(\\s*" + L + "\\s*\\)", "g"), kind: "read" },
    ];
    const sites = new Map();

    for (const p of patterns) {
      for (const match of m.matchAll(p.re)) {
        const pos = match.index;
        const idx = a.lineOf(pos);
        const line = m.slice(a.lineStarts[idx], a.lineStarts[idx + 1] ?? m.length);
        const fn = a.enclosingFunction(pos);
        const usesConst = sigConsts.some((c) => new RegExp("(?<![\\w$])" + escapeRe(c) + "(?![\\w$])").test(match[0]));
        let relevant = usesConst || signatureWords(match[0]) || signatureWords(line);
        if (!relevant && p.kind !== "length") {
          // Look at immediate neighboring statements for a generic buffer later used as a signature.
          const neighbors = [];
          for (let k = Math.max(0, idx - 1); k <= idx + 1 && k < f.lines.length; k++) {
            const st = a.lineStarts[k];
            if (a.enclosingFunction(a.ws(st)) === fn) neighbors.push(a.m.slice(st, a.lineStarts[k + 1] ?? m.length));
          }
          relevant = signatureWords(neighbors.join("\n")) || !!(fn && signatureWords(fn.name));
        }
        if (!relevant && p.kind === "length" && fn && signatureWords(fn.name) && /^(?:bytes|data|value|buf|buffer|input|raw|b)\b/i.test(match[1] || "")) relevant = true;
        if (!relevant) continue;

        // Base64 and hashing buffers split data into 64-byte chunks without describing signatures.
        if (!usesConst && !signatureWords(match[0]) && /\b(?:base64|b64|hash|sha256|block)\b/i.test(line)) continue;
        if (!sites.has(idx)) sites.set(idx, pos);
      }
    }

    // A declaration of a generic 64-byte signature constant is itself an assumption.
    for (const d of decls) {
      if (!signatureWords(d.name)) continue;
      const used = [...m.matchAll(new RegExp("(?<![\\w$])" + escapeRe(d.name) + "(?![\\w$])", "g"))]
        .some((x) => x.index < d.start || x.index >= d.end);
      if (!sites.has(d.idx) && (!used || /^(?:SIGNATURE_LENGTH|SIGNATURE_SIZE|SIG_LENGTH|SIG_SIZE|SIGNATURE_BYTES)$/i.test(d.name))) {
        sites.set(d.idx, d.start);
      }
    }

    for (const [idx, pos] of [...sites.entries()].sort((x, y) => x[0] - y[0])) {
      const line = f.lines[idx];
      const decl = decls.find((d) => d.idx === idx && signatureWords(d.name));
      let isScoped = false;
      if (decl) {
        if (/ed25519/i.test(decl.name)) isScoped = true;
        else {
          // A generic constant is safe only when every use in the project is scheme-scoped.
          const uses = [];
          for (const other of sources) {
            if (!constants.byFile.get(other).has(decl.name) && other !== f) continue;
            const oa = analyzeSource(other);
            for (const u of oa.m.matchAll(new RegExp("(?<![\\w$])" + escapeRe(decl.name) + "(?![\\w$])", "g"))) {
              if (constants.declarations.some((d) => d.file === other && u.index >= d.start && u.index < d.end)) continue;
              const ol = other.lines[oa.lineOf(u.index)];
              if (/^\s*(?:import\b|export\s*\{)/.test(ol)) continue;
              uses.push({ other, pos: u.index });
            }
          }
          isScoped = uses.length > 0 && uses.every((u) => signatureSiteScoped(sources, u.other, u.pos));
        }
      } else {
        isScoped = signatureSiteScoped(sources, f, pos);
      }
      const e = evidence(f, idx);
      if (isScoped) scoped.push(e);
      else {
        const fn = a.enclosingFunction(pos);
        const context = fn ? f.text.slice(fn.start, fn.end) : line;
        fixed.push({ ...e, typedContext: typedRe.test(context) });
      }
    }

    // Positive evidence must be actual scheme-dependent parsing or handling in a function.
    for (const fn of a.functions) {
      const body = f.text.slice(fn.start, fn.end);
      const code = m.slice(fn.start, fn.end);
      const handlesScheme =
        /(?:\.scheme|\bschemo\b|\bschemeByte|\bschemeId|\bscheme_id|\bsignatureScheme|\bsignatureType)\s*(?:===|!==|==|!=)/.test(code) ||
        /\bswitch\s*\(\s*[\w$.]*(?:scheme|schemeByte|schemeId|signatureScheme)\s*\)/i.test(code) ||
        /\bMLDSA\w*(?:SIG|SIGN)\w*\b/i.test(code) && /(?:\.slice|\.subarray|\.length|\.byteLength)/.test(code) ||
        /\b(?:ml_dsa44|mldsa44|MLDSA44)\w*\s*\.\s*(?:sign|verify)\s*\(/i.test(code) ||
        /\b(?:mldsa44\w*|signMldsa\w*|verifyMldsa\w*)\s*\(/i.test(code);
      if (!handlesScheme || !typedRe.test(body)) continue;
      const lines = body.split("\n");
      let off = 0;
      for (const l of lines) {
        if (typedRe.test(l)) {
          typed.push(evidence(f, a.lineOf(fn.start + off)));
          break;
        }
        off += l.length + 1;
      }
    }
  }

  const details = {
    unscopedFixedSignatureSites: fixed.length,
    scopedFixedSignatureSites: scoped.slice(0, 10),
  };
  const fix = "Read each signature slot by its scheme: 64 B for Ed25519, 2,420 B for ML-DSA-44 (plus the 1,312 B public key and bump in V2 typed slots).";
  const scopedText = scoped.length ? " " + scoped.length + " fixed 64-byte site(s) are explicitly tied to Ed25519, a selected scheme or a version-specific path." : "";
  if (fixed.length) {
    const mixed = fixed.some((x) => x.typedContext);
    return mk("signature-abstraction", title, "source heuristic", mixed ? "fail" : "warn",
      fixed.length + " place(s) assume a fixed 64-byte signature without selecting the signature scheme." + scopedText +
      " This may reject ML-DSA-44 and other larger signatures.",
      { evidence: fixed.slice(0, 20).map(({ location, snippet }) => ({ location, snippet })), fix, details });
  }
  if (typed.length) {
    return mk("signature-abstraction", title, "source heuristic", "pass",
      "Scheme-dependent signature handling found in " + typed.length + " function(s); no unscoped fixed 64-byte signature assumption was found." + scopedText,
      { evidence: [...typed.slice(0, 5), ...scoped.slice(0, 5)], details });
  }
  if (scoped.length) {
    return mk("signature-abstraction", title, "source heuristic", "warn",
      scoped.length + " fixed 64-byte signature site(s) found, each tied to Ed25519, a selected scheme or a version-specific path; no handling of larger signature schemes was found.",
      { evidence: scoped.slice(0, 10), fix, details });
  }
  return mk("signature-abstraction", title, "source heuristic", "warn",
    "No signature-length handling found, so the tool cannot tell whether signatures are scheme-aware.",
    { fix: "When reading signatures, dispatch on the signature scheme instead of assuming 64 bytes.", details });
}

export function checkModernSdk(sources, pkgs) {
  const title = "SDK generation in use";
  const kitDeps = [], web3 = [];
  for (const p of pkgs) {
    if (!p.json) continue;
    for (const field of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
      const deps = p.json[field];
      if (!deps || typeof deps !== "object") continue;
      for (const [name, version] of Object.entries(deps)) {
        if (name === "@solana/kit" || /^@solana\/(transactions|transaction-messages)$/.test(name)) {
          kitDeps.push({ location: p.rel, snippet: name + " " + String(version) + " (" + field + ")" });
        }
        if (name === "@solana/web3.js") web3.push({ location: p.rel, snippet: name + " " + String(version) + " (" + field + ")", major: majorOf(version) });
      }
    }
  }

  const kitImports = [], oldImports = [], newWeb3Imports = [], wire = [];
  for (const f of sources) {
    const a = analyzeSource(f);
    for (const x of f.text.matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)['"](@solana\/[^'"]+)['"]/g)) {
      const pos = x.index;
      // Ignore matches that are wholly inside another string.
      const quote = f.text.indexOf(x[1], pos) - 1;
      if (a.m[quote] !== f.text[quote]) continue;
      const e = evidence(f, a.lineOf(pos));
      if (/^@solana\/(?:kit|transactions|transaction-messages)(?:\/|$)/.test(x[1])) kitImports.push(e);
      if (x[1] === "@solana/web3.js") {
        const owner = pkgs.find((p) => p.rel !== "package.json" && f.rel.startsWith(p.rel.replace(/package\.json$/, ""))) ||
          pkgs.find((p) => p.rel === "package.json");
        const versions = web3.filter((w) => !owner || w.location === owner.rel);
        if (versions.length && versions.every((w) => w.major !== null && w.major >= 2)) newWeb3Imports.push(e);
        else oldImports.push(e);
      }
    }
    for (const x of a.m.matchAll(/\b0x(?:81|82)\b/gi)) {
      const pos = x.index;
      const seg = a.segment(pos);
      const s = a.m.slice(seg.start, seg.end);
      // Require the literal to participate in wire-prefix selection, not merely exist.
      const compared = /(?:===|!==|==|!=)\s*0x(?:81|82)\b|\b0x(?:81|82)\b\s*(?:===|!==|==|!=)|\bcase\s+0x(?:81|82)\b/i.test(s);
      const wireOperand = /\[\s*0\s*\]|\b(?:prefix|first|firstByte|wireVersion|txVersion|messageVersion)\b/i.test(s) ||
        a.ranges.some((r) => r.switch && pos >= r.start && pos < r.end && /prefix|version|first/i.test(r.code));
      const writtenPrefix = /\[\s*0\s*\]\s*=\s*0x(?:81|82)\b/i.test(s) ||
        /(?:Uint8Array\.of|Buffer\.from)\s*\(\s*\[?\s*0x(?:81|82)\b/i.test(s);
      if ((compared && wireOperand) || writtenPrefix) {
        const e = evidence(f, a.lineOf(pos));
        if (!wire.some((w) => w.location === e.location)) wire.push(e);
      }
    }
  }

  const parts = [];
  if (kitDeps.length) parts.push("@solana/kit or modular transaction SDK declared");
  if (kitImports.length) parts.push("@solana/kit or modular transaction SDK imported in " + kitImports.length + " place(s)");
  if (web3.some((w) => w.major !== null && w.major >= 2)) parts.push("web3.js v2 or later declared");
  if (newWeb3Imports.length) parts.push("web3.js v2 or later imported");
  if (web3.some((w) => w.major === null || w.major < 2)) parts.push("web3.js v1 or an unknown web3.js version declared");
  if (oldImports.length) parts.push("web3.js v1 (or unspecified version) imported in " + oldImports.length + " place(s)");
  const details = {
    kitDependencies: kitDeps, web3Dependencies: web3.map(({ location, snippet }) => ({ location, snippet })),
    kitImports: kitImports.slice(0, 10), legacyWeb3Imports: oldImports.slice(0, 10), wireVersionHandling: wire.slice(0, 10),
  };
  const sdkText = parts.length ? parts.join("; ") + ". " : "No @solana/kit or web3.js dependency or import found. ";
  const fix = "If the project handles v1/v2 transactions, use a reader that recognizes 0x81 and 0x82 and validates their headers. SDK dependency names alone do not establish wire-version support.";
  if (wire.length) {
    return mk("modern-sdk", title, "source heuristic", "pass",
      sdkText + "Wire-prefix handling with 0x81/0x82 found in " + wire.length + " place(s); this is a source heuristic only.",
      { evidence: [...wire, ...kitImports, ...newWeb3Imports, ...oldImports].slice(0, 10), details });
  }
  return mk("modern-sdk", title, "source heuristic", "warn",
    sdkText + "No actual v1/v2 wire-prefix handling was found, so support for v1/v2 transactions is not established.",
    { evidence: [...kitDeps, ...web3.map(({ location, snippet }) => ({ location, snippet })), ...kitImports, ...newWeb3Imports, ...oldImports].slice(0, 10), fix, details });
}


function detailEvidence(c) {
  if (!c.details || typeof c.details !== "object") return [];
  const out = [];
  for (const v of Object.values(c.details)) {
    if (Array.isArray(v)) for (const e of v) if (e && typeof e === "object" && typeof e.location === "string") out.push(e);
  }
  return out;
}

function resultLabel(c) {
  if (c.kind !== "runtime") {
    if (c.status === "no-issue") return "no issue found (heuristic)";
    if (c.status === "fail") return "flagged (heuristic)";
    if (c.status === "warn") return "warning (heuristic)";
  }
  return c.status;
}

function suppressionText(report) {
  const list = report.suppressions || [];
  const out = ["Suppressions: " + list.length + " line(s) marked pq-self-check-ignore."];
  for (const x of list) {
    out.push("- " + x.location + " (" + (x.checks.length ? x.checks.join(", ") : "no check result changed") + "): " + x.comment);
  }
  return out;
}

const PARENT_NOTE = "This report describes the tool commit, which is the parent of the commit that stores this report and its checksums.";

// ---------------------------------------------------------------- runner

async function loadDecoderAdapter(root, cfg, flags, trust) {
  let spec = null;
  let auto = false;
  if (flags.decoder) spec = { module: flags.decoder, decode: flags.decode, encode: flags.encode, input: flags.input, output: flags.output };
  else if (trust && cfg && cfg.decoder) spec = { ...cfg.decoder };
  else if (trust) {
    const found = AUTO_DECODERS.find((p) => fs.existsSync(path.join(root, p)));
    if (found) { spec = { module: found }; auto = true; }
  }
  if (!spec) return null;
  if (flags.input !== undefined) spec.input = flags.input;
  if (flags.output !== undefined) spec.output = flags.output;
  try {
    const { mod } = await importModule(root, spec.module, Boolean(trust || flags.decoder));
    const decodeName = spec.decode || ["decodeSolanaTransaction", "decodeTransaction", "decode"].find((n) => typeof mod[n] === "function");
    const encodeName = spec.encode || ["encodeSolanaTransaction", "encodeTransaction", "encode"].find((n) => typeof mod[n] === "function");
    const decode = pickExport(mod, spec.decode, ["decodeSolanaTransaction", "decodeTransaction", "decode"]);
    const encode = pickExport(mod, spec.encode, ["encodeSolanaTransaction", "encodeTransaction", "encode"]);
    if (!decode) return { module: spec.module, error: "decode export not found" + (spec.decode ? " (" + spec.decode + ")" : "") };
    if (!encode) return { module: spec.module, error: "encode export not found" + (spec.encode ? " (" + spec.encode + ")" : "") };
    const version = pickExport(mod, spec.version, ["transactionWireVersion", "getWireVersion", "getTransactionVersion"]);
    const limit = pickExport(mod, spec.limit, ["wireSizeLimit", "transactionSizeLimit"]);
    if (spec.version && !version) return { module: spec.module, error: "version export not found (" + spec.version + ")" };
    if (spec.limit && !limit) return { module: spec.module, error: "limit export not found (" + spec.limit + ")" };
    return { module: spec.module, auto, decode, encode, decodeName, encodeName, input: spec.input || "bytes", output: spec.output, version, limit };
  } catch (e) {
    return { module: spec.module, error: errMsg(e) };
  }
}

async function loadSizeCheck(root, cfg, flags, decoder, trust) {
  let spec = trust && cfg && cfg.sizeCheck ? { ...cfg.sizeCheck } : null;
  if (flags["size-check"]) spec = { module: flags["size-check"], check: flags["size-check-export"] };
  let sdkStyle = false;
  if (!spec && trust && decoder && decoder.auto && decoder.module === "sdk/solana-v2-decoder.mjs" &&
      fs.existsSync(path.join(root, "sdk", "pq-expansion-core.mjs"))) {
    spec = { module: "sdk/pq-expansion-core.mjs", check: "checkTxBytes" };
    sdkStyle = true;
  }
  if (!spec) return null;
  try {
    const { mod } = await importModule(root, spec.module, Boolean(trust || flags["size-check"]));
    const names = ["checkSize", "checkTransactionSize", "checkWireSize", "check"];
    const name = spec.check || names.find((n) => typeof mod[n] === "function");
    const check = pickExport(mod, spec.check, names);
    if (!check) return { module: spec.module, error: "size check export not found" + (spec.check ? " (" + spec.check + ")" : "") };
    return { module: spec.module, name, check, sdkStyle, inputAdapter: { input: spec.input || "bytes" } };
  } catch (e) {
    return { module: spec.module, error: errMsg(e) };
  }
}

async function loadMldsaAdapter(root, cfg, flags, trust, decoder) {
  let spec = null;
  if (flags.mldsa) spec = { module: flags.mldsa };
  else if (trust && cfg && cfg.mldsa44) spec = cfg.mldsa44;
  else if (trust) {
    const auto = AUTO_MLDSA.find((p) => fs.existsSync(path.join(root, p)));
    if (auto) spec = { module: auto };
  }
  if (!spec) return null;
  try {
    const { mod } = await importModule(root, spec.module, Boolean(trust || flags.mldsa));
    const verifyName = spec.verify || ["verifyTransactionV2", "verifyV2", "verify"].find((n) => typeof mod[n] === "function");
    const verify = pickExport(mod, spec.verify, ["verifyTransactionV2", "verifyV2", "verify"]);
    if (!verify) return { module: spec.module, error: "verify export not found" + (spec.verify ? " (" + spec.verify + ")" : "") };
    const resignName = spec.resign || ["resignTransactionV2"].find((n) => typeof mod[n] === "function");
    const resign = pickExport(mod, spec.resign, ["resignTransactionV2"]);
    let decode = null;
    if (trust) {
      try { decode = (await importModule(path.dirname(path.resolve(root, spec.module)), "./solana-v2-decoder.mjs", true)).mod.decodeSolanaTransaction; } catch { decode = null; }
    } else if (typeof mod.decodeSolanaTransaction === "function") {
      decode = mod.decodeSolanaTransaction;
    } else if (decoder && typeof decoder.decode === "function") {
      decode = decoder.decode;
    }
    return {
      module: spec.module, verify, verifyName, resign: resign || null, resignName,
      keypairFromSeed: typeof mod.mldsa44KeypairFromSeed === "function" ? mod.mldsa44KeypairFromSeed : null,
      decode,
      output: flags["mldsa-output"] !== undefined ? flags["mldsa-output"] : spec.output,
    };
  } catch (e) {
    return { module: spec.module, error: errMsg(e) };
  }
}

function checkExecutionFlags(flags = {}, options = {}) {
  const trust = flags["trust-repo"] === true || options.trustRepo === true;
  const staticOnly = flags["static-only"] === true || options.staticOnly === true;
  const explicit = ["decoder", "size-check", "mldsa"].filter((k) => flags[k] !== undefined);
  for (const k of explicit) {
    if (typeof flags[k] !== "string" || !flags[k]) throw new Error("--" + k + " needs a value");
  }
  const config = options.config || flags.config;
  if (staticOnly && (trust || explicit.length || config)) {
    throw new Error("--static-only cannot be combined with --trust-repo, --config, --decoder, --size-check or --mldsa");
  }
  if (config && !trust) throw new Error("--config requires --trust-repo; use it only on code you trust");
  return { trust, staticOnly, explicit };
}

export async function runSelfCheck(targetPath, options = {}) {
  const root = path.resolve(targetPath || ".");
  if (!fs.existsSync(root)) throw new UsageError("path does not exist: " + targetPath);
  if (!fs.statSync(root).isDirectory()) throw new UsageError("path is not a directory: " + targetPath);

  const flags = options.flags || {};
  let mode;
  try { mode = checkExecutionFlags(flags, options); } catch (e) { throw new UsageError(errMsg(e)); }
  const trust = mode.trust;
  let executionNote;
  if (trust) executionNote = "Runtime mode: --trust-repo; the scanned repository is trusted, so its configuration and modules may be loaded.";
  else if (mode.explicit.length) executionNote = "Runtime mode: explicit modules only (" + mode.explicit.map((k) => "--" + k).join(", ") + "); the scanned repository's configuration and auto-detected modules were not loaded.";
  else executionNote = "Runtime mode: static-only" + (mode.staticOnly ? " (--static-only)" : " (default)") + "; " + UNTRUSTED + ".";

  let cfg = null;
  let cfgPath = null;
  if (trust) {
    const requested = options.config || flags.config;
    cfgPath = requested ? path.resolve(requested) : path.join(root, CONFIG_FILE);
    if (requested && !fs.existsSync(cfgPath)) throw new UsageError("config file not found: " + requested);
    if (fs.existsSync(cfgPath)) {
      let parsed;
      try { parsed = JSON.parse(fs.readFileSync(cfgPath, "utf8")); } catch (e) { throw new UsageError(rel(root, cfgPath) + ": invalid JSON (" + errMsg(e) + ")"); }
      try { cfg = validateConfig(parsed, rel(root, cfgPath)); } catch (e) { throw new UsageError(e.message); }
    }
  }

  const vectors = loadVectors();
  let sources = loadSources(root);
  if (cfg && cfg.exclude && cfg.exclude.length) {
    sources = sources.filter((s) => !cfg.exclude.some((x) => s.rel === x || s.rel.startsWith(x.replace(/\/$/, "") + "/")));
  }
  const pkgs = readPackages(root);
  const adapter = await loadDecoderAdapter(root, cfg, flags, trust);
  const size = await loadSizeCheck(root, cfg, flags, adapter, trust);
  const mldsa = await loadMldsaAdapter(root, cfg, flags, trust, mode.explicit.length && !trust ? adapter : null);

  const heuristics = [
    ["size-limits", (src) => checkSizeLimits(src)],
    ["off-curve-addresses", (src) => checkOffCurve(src)],
    ["signature-abstraction", (src) => checkSignatureAbstraction(src)],
    ["modern-sdk", (src) => checkModernSdk(src, pkgs)],
    ["wire-version-detection", (src) => checkWireVersionDetection(src)],
  ];
  const heuristicResults = new Map(heuristics.map(([id, fn]) => [id, fn(sources)]));

  const suppressions = [];
  for (const f of sources) {
    const originalLines = (f.originalText || "").split("\n");
    for (const item of f.suppressions || []) {
      // Restore this one line to determine which source checks it affected.
      const lines = f.lines.slice();
      lines[item.line - 1] = originalLines[item.line - 1];
      const restored = { ...f, lines, text: lines.join("\n") };
      const trialSources = sources.map((x) => x === f ? restored : x);
      const affected = [];
      for (const [id, fn] of heuristics) {
        const current = heuristicResults.get(id);
        const trial = fn(trialSources);
        const onLine = (c) => [...(c.evidence || []), ...detailEvidence(c)].some((e) => e && e.location === item.location);
        if (onLine(current) || onLine(trial) || current.status !== trial.status) affected.push(id);
      }
      suppressions.push({ location: item.location, comment: item.comment, checks: affected });
    }
  }
  for (const [id, c] of heuristicResults) {
    const related = suppressions.filter((x) => x.checks.includes(id));
    if (related.length) {
      c.suppressions = related.map(({ location, comment }) => ({ location, comment }));
      c.summary += " " + related.length + " suppressed line(s) affect this check: " + related.map((x) => x.location).join(", ") + ".";
      // Do not report a check with related suppressions as an unqualified no-issue-found.
      if (c.status === "pass") c.status = "warn";
    }
  }

  const untrusted = (id, title) => mk(id, title, "runtime", "skipped", UNTRUSTED + ".", { fix: "Rerun with --trust-repo only if you trust the scanned repository.", skipReason: "untrusted" });
  const readerDisabled = !trust && !flags.decoder;
  const prefixDisabled = !trust && !flags.decoder && !flags["size-check"];
  const mldsaDisabled = !trust && !flags.mldsa;

  for (const c of heuristicResults.values()) {
    if (c.status === "pass") c.status = "no-issue";
  }

  const checks = [];
  checks.push(heuristicResults.get("size-limits"));
  checks.push(readerDisabled ? untrusted("v2-round-trip", "V2 reader round trip") : await checkV2RoundTrip(adapter, vectors));
  checks.push(readerDisabled ? untrusted("simd-0791-12k", "12 KiB probes (SIMD-0791 profile)") : await check12k(adapter, vectors));
  checks.push(mldsaDisabled ? untrusted("mldsa44-round-trip", "ML-DSA-44 sign and verify round trip") : await checkMldsa(mldsa, vectors));
  checks.push(heuristicResults.get("off-curve-addresses"));
  checks.push(heuristicResults.get("signature-abstraction"));
  checks.push(heuristicResults.get("modern-sdk"));
  checks.push(prefixDisabled ? untrusted("malformed-prefixes", "Malformed wire prefixes") : await checkMalformedPrefixes(adapter, size, vectors));
  checks.push(heuristicResults.get("wire-version-detection"));

  const counts = { pass: 0, "no-issue": 0, fail: 0, warn: 0, skipped: 0, info: 0 };
  for (const c of checks) counts[c.status]++;
  const verified = checks.filter((c) => c.kind === "runtime" && c.status !== "info");
  const heuristic = checks.filter((c) => c.kind !== "runtime");
  const skippedVerified = verified.filter((c) => c.status === "skipped");
  const verifiedChecks = {
    passed: verified.filter((c) => c.status === "pass").length,
    failed: verified.filter((c) => c.status === "fail").length,
    skipped: skippedVerified.length,
    total: verified.length,
  };
  const sourceHeuristics = {
    noIssueFound: heuristic.filter((c) => c.status === "no-issue").length,
    flagged: heuristic.filter((c) => c.status === "fail" || c.status === "warn").length,
    skipped: heuristic.filter((c) => c.status === "skipped").length,
  };
  let verifiedText = "Verified checks: " + verifiedChecks.passed + "/" + verifiedChecks.total + " passed";
  if (skippedVerified.length) {
    const reasons = [...new Set(skippedVerified.map((c) => {
      if (c.skipReason === "untrusted") return UNTRUSTED;
      if (c.id === "mldsa44-round-trip") return "@noble/post-quantum not available to the tool";
      if (c.summary.startsWith("No 12,288 B size fixtures")) return "no 12 KiB fixtures available";
      return "no reader configured";
    }))];
    const skippedText = verifiedChecks.skipped + " skipped (" + reasons.join("; ") + ")";
    if (verifiedChecks.passed === 0) {
      verifiedText = "Verified checks: 0 passed, " + verifiedChecks.failed + " failed, " + skippedText;
    } else {
      verifiedText += (verifiedChecks.failed ? ", " + verifiedChecks.failed + " failed" : "") + ", " + skippedText;
    }
  }
  const heuristicText = "Source heuristics: " + sourceHeuristics.noIssueFound + " no issue found, " +
    sourceHeuristics.flagged + " flagged, " + sourceHeuristics.skipped + " skipped";
  const summary = verifiedText + "; " + heuristicText;

  return {
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    kind: "self-check",
    selfReported: true,
    reproducible: true,
    reviewStatus: "Developer-reviewed, not independently audited",
    independentIndex: { name: "SolPQ", url: "https://solpq.xyz" },
    scannedPath: options.displayPath || (targetPath ? String(targetPath) : "."),
    commit: gitCommit(root),
    timestamp: new Date().toISOString(),
    execution: {
      mode: trust ? "trusted-repo" : mode.explicit.length ? "explicit-modules" : "static-only",
      note: executionNote,
    },
    config: cfg ? rel(root, cfgPath) : null,
    filesScanned: sources.length,
    summary,
    verifiedChecks,
    sourceHeuristics,
    counts,
    checks,
    vectors: {
      malformedPrefixes: "sdk/test/vectors/malformed-prefixes.json (QubitStead regression vectors)",
      source: "https://github.com/vardekxyz/solana-pq-readiness/tree/main/compat",
      license: "MIT",
      copyright: "Copyright (c) 2026 solana-pq-readiness contributors",
      files: vectors.files,
    },
    suppressionCount: suppressions.length,
    suppressions,
    ...(options.parentCommitReport ? { commitScope: "parent", commitNote: PARENT_NOTE } : {}),
    limitations: LIMITATIONS,
  };
}

export class UsageError extends Error {}

export function formatHuman(report) {
  const L = [];
  L.push("QubitStead PQ readiness self-check v" + report.tool.version + " (self-reported, reproducible)");
  L.push("Independent index: SolPQ, https://solpq.xyz");
  L.push(report.reviewStatus);
  L.push("");
  L.push("Scanned: " + report.scannedPath + " (" + report.filesScanned + " source files)");
  L.push("Commit:  " + (report.commit || "not a git checkout"));
  if (report.commitNote) L.push(report.commitNote);
  L.push("Time:    " + report.timestamp);
  if (report.config) L.push("Config:  " + report.config);
  if (report.execution) L.push(report.execution.note);
  L.push("");
  const tag = { pass: "PASS", fail: "FAIL", warn: "WARN", skipped: "SKIP", info: "INFO" };
  const heuristicTag = { "no-issue": "NO ISSUE FOUND", fail: "FLAGGED", warn: "WARN", skipped: "SKIP" };
  for (const c of report.checks) {
    L.push("[" + (c.kind === "runtime" ? tag[c.status] : heuristicTag[c.status]) + "] " + c.id + " - " + c.title + " (" + c.kind + ")");
    L.push("       " + c.summary);
    for (const e of c.evidence.slice(0, 6)) L.push("       at " + e.location + (e.snippet ? "  " + e.snippet : ""));
    if (c.fix) L.push("       fix: " + c.fix);
  }
  L.push("");
  L.push(report.summary);
  L.push("");
  L.push(...suppressionText(report));
  L.push("");
  L.push("Vectors: public SolPQ compatibility files, MIT License, " + report.vectors.copyright + ".");
  L.push("What this self-check cannot detect:");
  for (const l of report.limitations) L.push("  - " + l);
  return L.join("\n");
}

export function formatMarkdown(report) {
  const L = [];
  L.push("# PQ readiness self-check report");
  L.push("");
  L.push("Self-reported, reproducible self-check generated by \x60" + report.tool.name + "\x60 v" + report.tool.version + ". The independent index for Solana post-quantum readiness is [SolPQ](https://solpq.xyz).");
  L.push("");
  L.push(report.reviewStatus + ".");
  L.push("");
  L.push("- Scanned path: \x60" + report.scannedPath + "\x60");
  L.push("- Commit scanned: \x60" + (report.commit || "not a git checkout") + "\x60");
  if (report.commitNote) L.push("- " + report.commitNote);
  L.push("- Generated: " + report.timestamp);
  L.push("- Source files scanned: " + report.filesScanned);
  if (report.execution) L.push("- " + report.execution.note);
  L.push("- **" + report.summary + "**");
  L.push("");
  L.push("| Check | Type | Result | Summary |");
  L.push("|---|---|---|---|");
  for (const c of report.checks) L.push("| " + c.id + " | " + c.kind + " | " + resultLabel(c) + " | " + c.summary.replace(/\|/g, "\\|") + " |");
  L.push("");
  for (const c of report.checks) {
    L.push("## " + c.id + ": " + c.title);
    L.push("");
    L.push("Result: **" + resultLabel(c) + "**. " + c.summary);
    if (c.evidence.length) {
      L.push("");
      L.push("Evidence:");
      for (const e of c.evidence) L.push("- \x60" + e.location + "\x60" + (e.snippet ? " - \x60" + e.snippet.replace(/\x60/g, "'") + "\x60" : ""));
    }
    if (c.fix) { L.push(""); L.push("Suggested fix: " + c.fix); }
    L.push("");
  }
  L.push("## Suppressions");
  L.push("");
  const suppressionLines = suppressionText(report);
  L.push(suppressionLines[0]);
  if (suppressionLines.length > 1) {
    L.push("");
    L.push(...suppressionLines.slice(1));
  }
  L.push("");
  L.push("## Vectors and attribution");
  L.push("");
  L.push("Runtime checks use the public SolPQ compatibility vectors from " + report.vectors.source + ", MIT License, " + report.vectors.copyright + ". See [sdk/test/vectors/NOTICE-solpq.md](../sdk/test/vectors/NOTICE-solpq.md).");
  L.push("");
  for (const f of report.vectors.files) L.push("- \x60" + f.name + "\x60 sha256 \x60" + f.sha256 + "\x60" + (f.name === "malformed-prefixes.json" ? " (QubitStead regression vectors, not an upstream SolPQ file)" : ""));
  L.push("");
  L.push("## What this self-check cannot detect");
  L.push("");
  for (const l of report.limitations) L.push("- " + l);
  L.push("");
  return L.join("\n");
}

const HELP = "Usage: pq-self-check [path] [options]\n\n" +
  "Self-reported, reproducible PQ / V2 transaction readiness self-check for Solana JS/TS projects.\n" +
  "Independent index: SolPQ (https://solpq.xyz). Developer-reviewed, not independently audited.\n\n" +
  "Options:\n" +
  "  --json                 print the JSON report\n" +
  "  --markdown             print a Markdown report\n" +
  "  --out <file>           also write the report (JSON if the name ends in .json, else Markdown)\n" +
  "  --static-only          scan source text only (default); no repo config or repo modules are loaded\n" +
  "  --trust-repo           load the scanned repo config and modules; only use on code you trust\n" +
  "  --config <file>        config file (default: <path>/" + CONFIG_FILE + "); requires --trust-repo\n" +
  "  --decoder <module>     decoder/encoder module, relative to <path>; opts in to importing it\n" +
  "  --decode <export>      decode export name\n" +
  "  --encode <export>      encode export name\n" +
  "  --input <bytes|base64|hex> input form passed to decode (default bytes)\n" +
  "  --output <bytes|hex|base64> encoding returned by encode; required for string output\n" +
  "  --size-check <module>  module exporting a size check: check(bytes, opts) -> { version, limit, pass }\n" +
  "  --size-check-export <export> size check export name\n" +
  "  --mldsa <module>       ML-DSA-44 verify module, relative to <path>; opts in to importing it\n" +
  "  --mldsa-output <bytes|hex|base64> encoding returned when the ML-DSA-44 module re-signs\n" +
  "  --parent-commit-report mark the saved report as describing the current commit, the parent of the report commit\n" +
  "  --strict               exit 1 if any check fails\n" +
  "  --help                 show this help\n" +
  "  --version              show the tool version\n";

export function parseArgs(argv) {
  const flags = {};
  const positional = [];
  const takesValue = new Set(["out", "config", "decoder", "decode", "encode", "input", "output", "mldsa", "mldsa-output", "size-check", "size-check-export"]);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      const k = eq > 0 ? a.slice(2, eq) : a.slice(2);
      if (takesValue.has(k)) {
        const v = eq > 0 ? a.slice(eq + 1) : argv[++i];
        if (v === undefined) throw new UsageError("--" + k + " needs a value");
        flags[k] = v;
      } else if (["json", "markdown", "strict", "help", "version", "parent-commit-report", "trust-repo", "static-only"].includes(k)) {
        if ((k === "trust-repo" || k === "static-only") && eq > 0) throw new UsageError("--" + k + " does not take a value");
        flags[k] = true;
      } else {
        throw new UsageError("unknown option --" + k);
      }
    } else positional.push(a);
  }
  if (positional.length > 1) throw new UsageError("expected at most one path");
  if (flags.input !== undefined && !INPUT_ENCODINGS.includes(flags.input)) throw new UsageError("--input must be bytes, base64 or hex");
  for (const k of ["output", "mldsa-output"]) {
    if (flags[k] !== undefined && !OUTPUT_ENCODINGS.includes(flags[k])) throw new UsageError("--" + k + " must be bytes, hex or base64");
  }
  if (flags.json && flags.markdown) throw new UsageError("--json and --markdown cannot be combined");
  try { checkExecutionFlags(flags); } catch (e) { throw new UsageError(errMsg(e)); }
  return { flags, target: positional[0] };
}

export async function main(argv = process.argv.slice(2)) {
  let parsed;
  try {
    parsed = parseArgs(argv);
  } catch (e) {
    process.stderr.write("pq-self-check: " + errMsg(e) + "\n\n" + HELP);
    return 2;
  }
  const { flags, target } = parsed;
  if (flags.help) { process.stdout.write(HELP); return 0; }
  if (flags.version) { process.stdout.write(TOOL_VERSION + "\n"); return 0; }
  let report;
  try {
    report = await runSelfCheck(target || ".", { config: flags.config, flags, displayPath: target || ".", parentCommitReport: !!flags["parent-commit-report"] });
  } catch (e) {
    process.stderr.write("pq-self-check: " + errMsg(e) + "\n");
    return 2;
  }
  const text = flags.json ? JSON.stringify(report, null, 2) : flags.markdown ? formatMarkdown(report) : formatHuman(report);
  process.stdout.write(text + "\n");
  if (flags.out) {
    const body = flags.out.endsWith(".json") ? JSON.stringify(report, null, 2) : formatMarkdown(report);
    fs.writeFileSync(flags.out, body + "\n");
  }
  return flags.strict && report.counts.fail > 0 ? 1 : 0;
}

const invoked = process.argv[1] ? pathToFileURL(path.resolve(process.argv[1])).href : "";
if (invoked === import.meta.url || (process.argv[1] && fs.existsSync(process.argv[1]) && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url))) {
  main().then((code) => { process.exitCode = code; });
}
