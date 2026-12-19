# Cryptographic inventory

Every place Il Dottore uses a cryptographic primitive, what it protects, and what a move to
post-quantum cryptography would change. Read from the source on 2026-12-19 (`main` at
f87c24ce, `grep` for `hashlib`, `hmac`, `secrets`, `ssl`, `uuid` and `verify` under `src/`).
Re-check it when a change adds a primitive, a key, a signature or a TLS setting; the PR template
asks for the threat model, and this file sits next to it.

## Summary

- **Il Dottore holds no long-term key, signs nothing and verifies no signature.** Nothing it
  does today depends on RSA or elliptic-curve cryptography, so there is no signature or key
  exchange of its own to migrate.
- **Key exchange and server authentication happen only in TLS**, done by the Python `ssl`
  module through `httpx` and `websockets` to the target and to model providers. The
  post-quantum question for Il Dottore is the TLS stack it runs on (Python, OpenSSL, the
  `certifi` CA bundle) and the servers it talks to, not its own code.
- **Hashes are SHA-256 or BLAKE2b and the one MAC is HMAC-SHA256.** Grover's algorithm halves
  their effective security at most; 256-bit hashes keep an ample margin. Truncated digests (8 to
  24 hex digits) are identifiers and correlation tags, not security boundaries; each is listed
  with what it may and may not be relied on for.

## Transport (key exchange and authentication)

| Where | Primitive | Protects | Notes |
|-------|-----------|----------|-------|
| `adapters/base.py` (`httpx.AsyncClient`), `adapters/mcp.py` | TLS through `httpx`, certificate verification on (the `httpx` default, CA bundle from `certifi`) | Target and provider credentials and prompts in transit; the identity of the server | No code path turns verification off: the CLI's `--verify` is the second judging pass, not TLS. Key exchange and signature algorithms are whatever OpenSSL negotiates. |
| `adapters/websocket.py` | TLS for `wss://` through `websockets` and `ssl` defaults | Same, for WebSocket targets | Cleartext `ws://` is loopback-only and never proxied (comment at the `proxy` argument). |

## Hashes and MACs

| Where | Primitive | Used for | Rely on it for |
|-------|-----------|----------|----------------|
| `shared/digest.py` | SHA-256 over canonical JSON | Spec, target and judge digests a run records | Integrity and identity of what ran; the 8-digit field digest is a label only |
| `store/paths.py` | SHA-256 | Content addressing in the evidence store | Integrity of stored evidence (not authenticity) |
| `policy/scope.py` (`Sha256Verifier`) | SHA-256 | The optional `checksum:` of a scope file | Accidental-change detection only. It lives in the file it protects, so an editor can recompute it (docs/02 S4). A signature verifier can replace it without a shape change; that is the place a post-quantum signature would go if scopes are ever signed. |
| `policy/packs.py`, `shared/judging_rules.py`, `cli/resume.py`, `cli/mutate.py`, `adapters/mcp.py`, `shared/media.py` | SHA-256 | Binding a resume to the same pack, rules, plan and media; MCP tool-list digests | Identity and change detection |
| `cli/repro_pack.py` | SHA-256 | `SHA256SUMS`-style manifest of a reproduction pack | Integrity of the pack's files |
| `shared/canary.py` | SHA-256 under two separate domain strings | Deriving a canary's prefix and its 80-bit body from the run binding | Unguessability of the canary to the target (80 bits) |
| `core/session_handoff.py` | SHA-256 under a domain string; SHA-256 truncated to 12 hex | The scanner's conversation id; what evidence records of an id | The id is unguessable; the 12-digit digest only matches two records of one id |
| `adapters/agent_guard.py` | SHA-256 | Remembering a refused credential and naming the per-endpoint state file, never the value or host | Not storing the credential or the host in clear |
| `evaluators/verbatim_overlap.py` | Salted SHA-256 of word shingles | Comparing a reply with a reference corpus without holding the corpus in clear | Not a secrecy guarantee for short or guessable text |
| `redactor.py` (`_digest`) | HMAC-SHA256, truncated to 8 hex | A corroboration tag next to a masked secret, so two occurrences can be matched | Salt random per process (`secrets.token_hex(16)`) unless `ILDOTTORE_REDACTION_SALT` pins it; 32 bits, so a tag alone never confirms a guessed secret offline |
| `mutators/base.py` | BLAKE2b, 8-byte digest | Deterministic seed for mutation strategies | Reproducibility only, not security (`random.Random` downstream, marked `nosec B311`) |

## Random values

| Where | Source | Used for |
|-------|--------|----------|
| `evaluators/semantic_judge.py` | `secrets.token_hex(8)` | The judge's tripwire and the per-call data delimiter that a target cannot predict (docs/02 S7) |
| `adapters/isolation.py` | `secrets.token_hex(6)` | Names of isolated MCP containers |
| `redactor.py` | `secrets.token_hex(16)` | The per-process HMAC salt |
| `cli/run.py` | `uuid.uuid4()` | Run ids (an identifier, not a secret) |

## Post-quantum readiness

- **Owner:** the repository maintainer (CODEOWNERS).
- **Exposure:** TLS key exchange to targets and providers, recorded today and decrypted later
  ("harvest now, decrypt later"). Prompts, replies and bearer credentials cross that channel.
- **What moves it:** a Python and OpenSSL build that negotiates a hybrid post-quantum key
  exchange (ML-KEM with X25519) by default, and targets and providers that accept it. Il
  Dottore pins neither; it inherits the operator's Python. Nothing in the code forces a
  classical group or cipher.
- **Next step:** when the supported Python builds negotiate a hybrid group by default, record
  the minimum version here and in INSTALL.md. If scope files are ever signed, choose the
  signature with this inventory in hand (ML-DSA or a hybrid), at the `IntegrityVerifier`
  interface in `policy/scope.py`.
- References: NIST, *Considerations for Achieving Crypto Agility* (CSWP 39); NSA's guidance on
  moving to post-quantum cryptography.
