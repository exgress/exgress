# AGENTS.md

Instructions for AI agents working in this repository.

## Understanding the repository

Read `docs/ARCHITECTURE.md` first. It is the build contract for this codebase — the system model, package responsibilities, core flows, and deployment posture — and the fastest way to build correct context. Any change that alters what it describes must update it in the same PR.

`docs/egress-inc1-prd.md` is the internal requirements source (distribution rules in its header): FR numbers are commit and test references, and its milestones define what each increment must ship.

Status: M1–M4 complete (2026-12-03) — the decision path, action path (credential injection, upstream forwarding, response relay), evidence path (SHA-256 hash-chained receipts, Ed25519 batch signatures, `exgress verify`, `exgress keygen`, graceful drain), and proof/launch deliverables (R-series Go benchmarks, `exgress version`, VHS terminal demo, `ROADMAP.md`, `SECURITY.md`) are shipped and tested; GoReleaser + GHCR multi-arch release workflows are configured and validated locally pending the first release tag. ARCHITECTURE.md is the living contract: keep it honest in both directions as later increments land.

## Non-negotiable invariants

These are architectural commitments, not preferences. A change that violates any of them is wrong even if every test passes.

- **Fail-closed.** Every failure path — unmapped request, oversized body, failed OIDC verification, evaluator timeout, unresolvable credential placeholder, upstream outage — denies (or, for an upstream outage, answers `502`) with a receipt that explains why. There is no code path that passes traffic without a verdict, and no fail-open mode. Shadow mode is the only way traffic passes a would-have denial, and every such decision is receipt-recorded.
- **No semantic logic.** No ontology, no baselines, no NLI, no policy semantics in this repository beyond the deliberately basic built-in rules. Verdicts come from the built-in static rules or the policy hook (`docs/hook-spec.md`). This is a deliberate scope boundary, not an accident.
- **The hook is the only contract.** Nothing in this repository imports from, links to, or references any vendor's packages. The evaluator is a URL.
- **Secrets hygiene.** Resolved secrets exist in memory only; they are never written to disk, logs, receipts, or hook requests, and every byte slice the gateway controls is zeroed after each request, on every exit path. Go strings cannot be zeroed, so the stdlib's own copies (net/http header values, the AWS SDK's SecretString) persist until GC — comments must say this where it applies, not claim erasure. A credential is injected only after an allow verdict.
- **Vendor isolation.** Only `internal/adapter/<vendor>` imports vendor types. The adapter boundary emits vendor-neutral request records plus identity context; everything downstream is shared with future adapters.
- **Upstream identity is the mapped destination.** The upstream `Host` is the forwarded SNI; scheme and port come from the mapping (`upstream_scheme`, default https; `upstream_port`), and a forwarded value that disagrees denies as `upstream_mismatch`. Redirects are relayed, never followed; dot-segment paths are denied at the vendor boundary; client-forwarding headers (`X-Forwarded-For` …) are stripped upstream.
- **Determinism.** Same request bytes plus same policy snapshot yield the same verdict, and receipts capture everything required to replay one.

## Build and test

Go toolchain, stdlib-first. Dependencies are limited to a JWT/JWKS library, a YAML parser, and `aws-sdk-go-v2`; adding any other dependency is a design decision that updates ARCHITECTURE.md, not a convenience. Canonical checks: `go build ./...`, `go vet ./...`, `gofmt -l .`, and `go test ./...` — table-driven, with golden tests on verdict paths and the denial body schema.

## Review guidelines (pull requests)

Reviews contain only findings that matter. One short paragraph per finding — no headers, no bullet lists, no tables, no diagrams, no emojis, no severity tags. If there are no real issues to flag, post no review at all. These rules are strict; they override any defaults.

## Review scope

Focus on: any path that can pass traffic without a verified identity or a policy verdict; race conditions in receipt chaining and credential zeroing; error handling that swallows a deny; OIDC verification gaps; secret material reaching logs, receipts, or hook payloads; resource leaks in connection pools; config parsing that silently accepts unknown or malformed entries.

Skip: style nits (`gofmt` and `golangci-lint` cover those), test-coverage commentary, dependency choices already ratified above, and anything the PRD classifies as out of scope for the current increment.
