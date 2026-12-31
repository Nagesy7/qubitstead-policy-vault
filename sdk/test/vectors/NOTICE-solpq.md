# SolPQ compatibility vectors: attribution and licence

The files below are unmodified copies of the public compatibility vectors published by the
SolPQ project in [vardekxyz/solana-pq-readiness](https://github.com/vardekxyz/solana-pq-readiness/tree/main/compat):

| File here | Upstream file | SHA-256 |
|---|---|---|
| `solpq-wires.json` | `compat/wires.json` | `332bc9d86ecb85739c98d856a79aab8208536d83c753bf2ed61c23489ab58e15` |
| `solpq-sizes.json` | `compat/sizes.json` | `e356f920d90654435125b2464b21e6e6a14e831f6ae1808e11531d90305161c9` |
| `solpq-invalid.json` | `compat/invalid.json` | `591126961a98caad54ca75139cdbbf449112622e8de7fc791f22e2dfc4177cfa` |
| `solpq-pq-vectors.json` | `compat/pq-vectors.json` | `cc5f766b5a1432b82c18b50c4206ba2fa868692c2d8603ba90824269a85da0a4` |

Upstream licence: MIT (checked against the upstream `LICENSE` at commit `2e4a03cf7b37a48195f99aa2678037f6256b2043`).
The MIT licence permits redistribution when the copyright notice and permission notice are included,
which is why the full upstream licence text is reproduced below.

The PQ vector seeds are public test-vector seeds only, never for production.

`malformed-prefixes.json` in this directory is a separate set of QubitStead regression vectors. It is not one of the upstream SolPQ files listed above.

These vectors are used by the SDK tests and by the PQ readiness self-check
([scripts/pq-self-check.mjs](../../../scripts/pq-self-check.mjs)). Self-check results are
self-reported and reproducible. The independent index for Solana post-quantum readiness is
[SolPQ](https://solpq.xyz). Including these vectors does not imply endorsement by SolPQ or Vardek.

## Upstream licence text

```
MIT License

Copyright (c) 2026 solana-pq-readiness contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
