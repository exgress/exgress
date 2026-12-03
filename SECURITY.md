# Security Policy

`exgress` sits on the credential and policy boundary for AI agent sandboxes. We
take security reports seriously and appreciate responsible disclosure.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` / `main` | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or
pull requests.**

Use GitHub's private vulnerability reporting workflow to open a Security
Advisory directly on this repository:

- **GitHub Security Advisories:**
  `https://github.com/exgress/exgress/security/advisories/new`

Include as much of the following as you can:

- Affected version (`exgress version`), commit SHA, or container digest.
- Minimal configuration (`exgress.yaml`) and reproduction steps (or a failing Go
  test).
- Expected fail-closed behavior vs. observed behavior and security impact.

### Response Timeline

- **Acknowledgement:** within 48 hours.
- **Initial triage & severity assessment:** within 5 business days.
- **Fix & coordinated disclosure:** we will work with you to validate a fix,
  publish a patched release, and credit you in the advisory (unless you prefer
  to remain anonymous).

## Security Model & Guarantees

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design contract.
The core security invariants are:

1. **External trust boundary:** `exgress` never runs inside the sandbox microVM.
   Every forwarded request must carry a cryptographically verified vendor OIDC
   token (`aud == forward_url`, valid signature against JWKS, unexpired,
   `team_id ∈ allowed_teams`). There is no unauthenticated forwarding path.
2. **Fail-closed everywhere:** Unmapped hosts/paths/methods, bodies over 256KB,
   malformed JSON, missing extracted arguments, OIDC failures, evaluator
   timeouts/errors, and unresolvable credential placeholders all deny with a
   receipt. There is no fail-open toggle (`shadow: true` is the only
   monitor-only mode, and every shadow decision is receipt-recorded).
3. **Upstream & routing hardening:**
   - Mapping and upstream `Host` are derived solely from the firewall-attested
     SNI (`vercel-forwarded-host`).
   - Upstream `scheme` (default `https`) and `port` are pinned per mapping;
     mismatched forwarded headers deny as `upstream_mismatch`.
   - Dot-segment paths (`.` / `..`, raw or percent-encoded) are denied before
     mapping.
   - Upstream `3xx` redirects are relayed to the sandbox unchanged and **never**
     followed by the gateway (preventing redirect-based credential leaks).
   - Client-forwarding headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`,
     etc.) and `vercel-*` headers are stripped upstream.
4. **Secrets hygiene (and Go runtime honesty clause):**
   - Credentials are resolved and injected **only after an `allow` verdict** (or
     in explicit `shadow` mode).
   - Resolved secrets never touch disk, logs, receipts, or policy hook requests.
   - Every byte slice owned by `exgress` is zeroed on every exit path, including
     panics.
   - HTTP/2 HPACK dynamic header indexing is disabled
     (`MaxEncoderHeaderTableSize: 1`) so pooled upstream connections do not
     retain injected headers across requests.
   - *Runtime honesty:* Go strings are immutable and cannot be zeroed, so
     `net/http`'s internal header copies and the AWS SDK's `SecretString` remain
     in heap memory until garbage collection. Our guarantee is *not retained in
     pools, not written to disk, not logged, not receipted, and never sent
     anywhere except the mapped upstream* — not cryptographic heap erasure.
5. **Tamper-evident receipts:** Every decision is written to an append-only
   SHA-256 hash-chained JSONL log with periodic and graceful-shutdown Ed25519
   batch checkpoint signatures, verifiable offline via `exgress verify`. Under
   an ungraceful crash (`SIGKILL`), at most `receipts_sign_batch_size - 1`
   trailing records may remain unsigned; operators requiring per-decision disk
   durability should configure `receipts_sync: always`.

## Scope

### In Scope

- OIDC / JWKS signature, expiry, audience, or team allowlist bypasses.
- Path normalization, traversal, or mapping bypasses.
- Domain fronting, SSRF, scheme/port downgrade, or redirect-based credential
  exfiltration.
- Secret material leaking into logs, receipts, error responses, hook payloads,
  disk, or pooled connections.
- Any path that passes traffic without a policy verdict (fail-open bug).
- Receipt hash-chain canonicalization bugs or Ed25519 signature verification
  bypasses.
- Release binary or container image supply-chain issues.

### Out of Scope

- Compromise of the host or container runtime executing `exgress`.
- Compromise of the upstream API or the external policy evaluator itself.
- Vercel Sandbox's documented behavior under a catch-all (`*`) network policy
  where domain-less traffic (e.g., raw IP / TLS without SNI) is not forwarded
  (mitigated in [templates/vercel/](templates/vercel/) by using restrictive
  domain allowlists without `*`).
- Denial of service against an un-rate-limited public gateway endpoint.

## Verifying Releases & Artifacts

### Release binaries (GitHub Releases)

Verify the downloaded archive against the release's `checksums.txt`:

```sh
sha256sum -c checksums.txt --ignore-missing
```

Verify the GitHub SLSA build provenance attestation:

```sh
gh attestation verify exgress_<version>_linux_amd64.tar.gz --repo exgress/exgress
```

### Container images (GHCR)

Multi-arch distroless images (`linux/amd64`, `linux/arm64`) are published to
`ghcr.io/exgress/exgress` with build provenance attestations:

```sh
gh attestation verify oci://ghcr.io/exgress/exgress:v<version> --repo exgress/exgress
```

### Audit receipts (offline)

Verify receipt chain integrity and Ed25519 batch signatures offline using only
the signing public key:

```sh
exgress verify receipts.jsonl -key signing.pub.pem
```
