# Milestone 1 — Standalone Customer-Inspectable Receipt Bundle

This directory is a self-contained demonstration bundle for
`shadergate-receipt-v1`. It contains an Ed25519 public key, an empty
revocation list, a signed receipt, and the artifact whose hash is pinned.

Files:

- `artifact.wgsl` — WGSL artifact with the valid version constant
  `const OPENCODE_VERSION: u32 = 10102u;`.
- `public.pem` — Ed25519 SPKI public key used to verify the receipt.
- `revocations.json` — JSON list of revoked kid values (empty for the valid test).
- `receipt.json` — canonical JSON receipt with artifact, execution, and
  verification evidence plus a base64 Ed25519 signature over the canonical
  payload (all fields except `signature`).
- `verify-receipt.mjs` — zero-dependency verifier (node:crypto and node:fs only).
- `generate-receipt.mjs` — executes a real command, hashes stdout/stderr, and signs the bundle.

Verify:

```bash
node verify-receipt.mjs .
```

From the repository root:

```bash
node examples/milestone1-receipt/verify-receipt.mjs examples/milestone1-receipt
```

Regenerate (executes the specified command; private key is not written):

```bash
node generate-receipt.mjs -- npm test
```

Non-claims: this receipt proves artifact integrity, recorded execution
output, and Ed25519 signature provenance only. It does not prove formal
correctness, perform AST parsing or semantic analysis, or attest to security
beyond the listed static lexical checks.
