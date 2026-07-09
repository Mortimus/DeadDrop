# TODO

## 1) Support Payloads Up To 100MB Via Multi-File Packaging

Goal:
- Allow payload delivery up to Cloudflare Drop's practical total limit by splitting payload data across multiple uploaded files instead of embedding everything in a single `index.html`.

Why:
- Current per-file limit is 5 MiB.
- Single-file embedded payloads can exceed this quickly.

Proposed approach:
- Chunk payload into fixed-size encrypted parts (for example 4 MiB target per part to stay below limit with metadata overhead).
- Emit a manifest file describing:
  - payload checksum
  - total size
  - ordered chunk list
  - per-chunk checksum
  - encryption metadata (salt/nonce strategy)
- Upload `index.html` + chunk files + manifest in template mode.
- Update client logic to:
  - download chunks in order
  - verify each chunk checksum
  - reassemble payload bytes
  - verify final payload SHA-256 before save

Open design questions:
- Single nonce/key stream per payload vs per-chunk encryption metadata
- Parallel chunk fetch count and retry policy
- Resume support for interrupted downloads
- Naming scheme and IOC minimization for chunk file paths

Acceptance criteria:
- Payloads up to 100MB can be delivered reliably.
- No file exceeds 5 MiB.
- End-to-end SHA-256 verification succeeds before download starts.

## 2) Move Download/Decryption Logic To WASM

Goal:
- Replace most in-page JavaScript decryption/reassembly logic with a WASM module for performance, maintainability, and harder static signature analysis.

Why:
- Complex crypto/chunk assembly is easier to reason about in typed code.
- Potential speed improvements for large payload reassembly.
- Cleaner UI script with less sensitive logic exposed directly in JS.

Proposed approach:
- Implement decryption + integrity verification pipeline in Go (or Rust) and compile to WASM.
- Expose a small JS bridge for:
  - passing passphrase + metadata
  - progress callbacks
  - final Blob handoff for download
- Keep current Web Crypto fallback path behind feature detection.

Open design questions:
- Go WASM runtime size trade-offs vs Rust WASM output size
- Streaming interfaces between JS and WASM for large payloads
- Browser compatibility and fallback behavior

Acceptance criteria:
- WASM path can decrypt and verify payloads correctly.
- Feature parity with existing JS path.
- Graceful fallback when WASM is unavailable.
