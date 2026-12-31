#!/usr/bin/env node
// npm bin entry for the PQ readiness self-check. The implementation is scripts/pq-self-check.mjs.
import { main } from "../../scripts/pq-self-check.mjs";
main().then((code) => { process.exitCode = code; });
