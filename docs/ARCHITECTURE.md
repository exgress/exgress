# exgress Architecture

[](#exgress-architecture)

This document explains what this repository implements, what each package does, and how a request flows through the system. It is the fastest way to build a mental model of the codebase.

**Status:** M1–M4 complete (2026-12-03). Shipped and tested: server, vercel adapter (OIDC/JWKS), mapping + extraction, built-in rules, hook client (native and OPA dialects), credential resolution and injection (static env + AWS Secrets Manager), upstream forwarding with response relay, SHA-256 hash-chained JSONL receipts with Ed25519 batch signatures, shadow mode, graceful drain, `exgress serve`, `exgress verify`, `exgress keygen`, `exgress version`, R-series benchmarks + replay determinism proofs (`internal/bench`, `docs/benchmarks.md`), reproducible VHS terminal demo (`docs/demo/`), `ROADMAP.md`, and `SECURITY.md`. GoReleaser + GHCR multi-arch release workflows are configured and validated locally (`goreleaser check` + `docker build`; live tag publish pending `v0.1.0`). Not yet shipped: Docker/K8s MITM adapter and other vendors (inc 2; see [ROADMAP.md](../ROADMAP.md)). This document is the contract: any change that alters what is described here must update it in the same PR.

Keep this document updated. Any change that alters what is described here — a new package, a moved responsibility, a changed flow — must update this file in the same PR.

## What this repository implements

[](#what-this-repository-implements)

exgress is a standalone, open-source egress gateway for AI agent sandboxes. It attaches to the egress seam a sandbox platform already provides (increment 1: the Vercel Sandbox firewall's `forwardURL` forwarding) and turns it into a policy-enforced, credential-injecting, fully-audited egress path. The sandbox never holds a real secret; no request reaches an upstream API without a policy verdict; every decision — allow, deny, or shadow — lands in a replayable receipt.

Three core design ideas:

- **The data plane, not the decision.** exgress receives traffic, verifies vendor identity, maps requests to policy arguments, injects credentials, forwards upstream, and records receipts. The verdict itself comes from a policy evaluator over an open, versioned hook ([docs/hook-spec.md](hook-spec.md)): either exgress's built-in static rules, or an external evaluator — an [OPA](https://www.openpolicyagent.org/) server running your Rego ([template](../templates/opa/)), or any service that implements the hook — selected by one configuration URL. No policy semantics beyond the deliberately basic built-in rules live in this repository.
- **Fail-closed everywhere.** An unmapped host/path/method, an oversized body, an unverifiable OIDC token, an evaluator timeout, an unresolvable credential placeholder — each denies the request with a receipt explaining why, never silently passes traffic. There is no fail-open mode in this repository; a deployment that cannot tolerate fail-closed uses shadow mode, which is receipt-recorded.
- **Every decision leaves a receipt.** The receipt is the unit of evidence: chain id, monotonic sequence number, per-(session, tool) attempt counter, SHA-256 hash chain (`prev_hash` / `hash`), request digest, extracted arguments, verdict, fired rule, policy version and snapshot id, agent identity, shadow flag, latency, and upstream status. Receipts are append-only JSONL with periodic and shutdown Ed25519 batch signatures and offline verification by the same binary that writes them (`exgress verify`).

Vendor extensibility is architectural, not incidental: the vercel adapter is the first implementation of a boundary (identity verification + request normalization) that later adapters — E2B (SOCKS5), Daytona (`outboundProxyUrl`), Docker/K8s (generic MITM) — implement without touching the core pipeline. Increment-2 adapters are new packages under `internal/adapter/`, not changes to the core.

Out of scope for this repository, permanently or by increment: stateful cross-action invariants, semantic entailment, HITL workflows, DLP, multi-tenant control plane. See the [PRD](egress-inc1-prd.md) §7 for the full list.

## System overview

[](#system-overview)

```mermaid
flowchart TB
    SB["Sandbox (Vercel) — agent code, placeholder credentials only"]
    VF["Vercel firewall — SNI match, TLS termination, forwardURL rule"]

    subgraph EX["exgress gateway — single static binary"]
        SRV["server — HTTP transport"]
        ADP["vercel adapter — OIDC verify, header parsing"]
        CORE["core — mapping, argument extraction, fail-closed guards"]
        POL["policy — hook client + built-in rules"]
        CRE["credentials — placeholder resolution"]
        FWD["forwarder — upstream relay, keep-alive pool"]
        RCP["receipts — JSONL sink"]
    end

    EV["policy evaluator — built-in rules OR an external hook (OPA, …)"]
    UP["upstream API — Stripe, Salesforce, internal REST/GraphQL"]

    SB -->|"HTTPS"| VF
    VF -->|"original request + OIDC token"| SRV
    SRV --> ADP
    ADP --> CORE
    CORE --> POL
    POL -->|"hook request"| EV
    EV -->|"verdict"| POL
    POL -->|"allow"| CRE
    CRE --> FWD
    FWD --> UP
    UP -->|"response"| FWD
    FWD -->|"relay response"| SRV
    POL -->|"deny 403 + corrective action"| SRV
    SRV -->|"response or 403"| VF
    VF -->|"response or 403"| SB
    RCP -.->|"observes every decision"| SRV
```

## Packages

[](#packages)

| Package | Purpose |
|---|---|
| `cmd/exgress` | CLI entrypoint: `exgress serve`, `exgress verify`, `exgress keygen`, `exgress version` |
| `internal/server` | HTTP transport; pipeline orchestration; response rendering |
| `internal/adapter/vercel` | Vercel identity verification and request normalization |
| `internal/core` | Mapping config, argument extraction, fail-closed guards, shared types |
| `internal/policy` | Hook client (spec v0.1, native + OPA dialects) + built-in static-rules evaluator |
| `internal/credentials` | `Provider` interface; static environment and AWS Secrets Manager providers; placeholder resolution |
| `internal/forwarder` | Upstream request reconstruction, keep-alive connection pool, response relay |
| `internal/receipts` | Append-only SHA-256 hash-chained JSONL sink, Ed25519 batch signing, restart recovery, offline verification |
| `internal/bench` | R-series Go benchmarks (`testing.B` + `n >= 10k` percentile harness) and receipt replay determinism tests |
| `templates/vercel` | Copy-paste `networkPolicy` JSON and integration snippets |
| `templates/opa` | Rego policy implementing the hook verdict schema |
| `examples/local-demo` | Zero-cloud Docker Compose quickstart (ephemeral EdDSA OIDC issuer + mock upstream) |
| `docs/` | This document, `hook-spec.md` (evaluator protocol), `recipes.md`, `benchmarks.md`, `demo/` (VHS tape + GIF), and internal PRD |

### CLI — cmd/exgress

[](#cli)

- **`exgress serve`:** starts the gateway. Loads mapping config, credential providers, and optional Ed25519 signing key, opens (and resumes/verifies if non-empty) the receipts sink, and serves HTTP/1.1 with graceful `SIGINT`/`SIGTERM` draining. The forward URL must be public HTTPS because the Vercel firewall forwards to it, and its exact value is load-bearing — the vendor OIDC token's `aud` claim is pinned to it.
- **`exgress verify`:** offline command. Reads a receipts file plus an Ed25519 public key PEM (`-key`), recomputes every record's canonical SHA-256 hash, checks sequence continuity and `prev_hash` chaining, verifies every Ed25519 batch signature, and fails closed on tampering, gaps, reordering, key mismatches, or unsigned trailing records (unless `-allow-unsigned-tail` is passed for a live file, or `-chain-only` is passed for unsigned hash-chain inspection). Used in CI and by auditors; no network access required.
- **`exgress keygen`:** generates a standard PKCS#8 Ed25519 private key PEM (`0600`) and PKIX public key PEM (`0644`), compatible with `openssl genpkey -algorithm ED25519`. Supports `-if-missing` for idempotent container init steps.
- **`exgress version`:** prints build version, git commit, build timestamp, Go toolchain version, and `GOOS/GOARCH` (supporting `-json`). Release artifacts stamp metadata via `-ldflags`; `go install` builds fall back to Go's embedded module/VCS build info.

### Server — internal/server

[](#server)

- **Transport:** stdlib `net/http`, HTTP/1.1 (the Vercel firewall's `forwardURL` requirement), no web framework. The Vercel firewall forwards the original request **as-is**: it arrives with the original method, path, and Host — not at the `forwardURL`'s path, which pins only the OIDC `aud` claim (verified live against the real firewall, 2026-11-29; an earlier revision that registered the pipeline under the forwardURL's path 404'd real forwarded traffic before any verdict). The vendor pipeline is therefore registered as a catch-all (`/`, with `GET /healthz` exempt): vendor identity is carried by the per-request OIDC token, not the request path, the adapter fails closed on requests without it, and the mapping stage fails closed on unmapped hosts/paths — so no request is answered without a verdict and a receipt.
- **Body handling:** requests are read up to `MAX_BODY_BYTES = 262144` (256KB). Beyond the cap the request is denied fail-closed rather than buffered.
- **Pipeline order:** verify identity → normalize request → map → extract arguments → policy verdict → (allow) resolve credentials → forward upstream → receipt. Every deny exit writes its receipt before responding; shadow mode is a policy-stage behavior, not a separate path.
- **Response relay:** upstream responses, including streaming-like large bodies, are relayed to the sandbox unchanged; exgress never rewrites response bodies.

### Vercel adapter — internal/adapter/vercel

[](#vercel-adapter)

- **Identity verification (FR-2):** every request must carry `vercel-sandbox-oidc-token`. The adapter verifies the JWT signature against Vercel's JWKS (cached in memory with a short TTL), checks `exp`, enforces `aud == forward_url`, and enforces `team_id ∈ allowed_teams`. Any failure returns `401` and writes a receipt; there is no unauthenticated forwarding path anywhere in the gateway.
- **Request normalization:** the forwarded request arrives as the original, plus `vercel-forwarded-host` (the SNI), `-scheme`, `-port`, and `-path` headers. The adapter produces the canonical request record the core maps: method, host, path, query, the client's headers, body digest.
- **Mapping identity is the forwarded SNI (anti-fronting by construction):** requests are mapped — and forwarded upstream — by `vercel-forwarded-host`: the SNI the firewall matched against its allowlist. Live-verified against the real firewall (2026-11-29): the forwarded request's `Host` header is rewritten to the forwardURL's host, so the sandbox client's inner `Host` never crosses the seam. It therefore can never influence mapping or the upstream destination, which is what closes the domain-fronting gap the Vercel firewall documents for its own matching — a client may present an allowlisted SNI with a different inner `Host`, but at exgress the traffic still only ever maps and forwards to the SNI's hostname. The upstream `Host` header is set to the SNI, never taken from the request.
- **Vendor isolation:** no other package imports Vercel types. The adapter's output is a vendor-neutral request record plus an identity context; everything downstream of it is shared with future adapters.

### Core pipeline — internal/core

[](#core-pipeline)

- **Mapping config:** declarative YAML: `(host, path pattern, method)` → `tool_name` + argument extraction (JSON pointers into the JSON body and query) + optional `inject_headers`. Unmapped requests are denied fail-closed with a remediation hint naming the unmatched host/path.
- **Argument extraction:** bodies are parsed once, arguments extracted per config, and only the extracted arguments leave the gateway (hook requests carry digests, not raw bodies — the privacy default). Oversized or malformed JSON denies fail-closed.
- **Credential configuration:** a placeholder in an injected header value is written `${exgress.secrets.NAME}`, where NAME is a key in the provider maps; the delimiters are configurable (`placeholder_open`/`placeholder_close`, both or neither). `credentials.static.env` maps secret names to environment variables; `credentials.aws_secrets_manager` maps secret names to ARNs. A mapping's `inject_headers` lists the upstream header values, which may embed exactly one placeholder each. Validation fails startup on a placeholder no provider maps, a stray or malformed delimiter, an invalid header name, or two names that differ only by case.

### Policy — internal/policy

[](#policy)

- **Hook client:** when `evaluator_url` is set, verdicts come from the external evaluator over hook spec v0.1 (HTTPS POST, bearer token `evaluator_token`, 250ms hard timeout, config-tunable). Timeout or transport error denies fail-closed; the receipt records that an evaluator outage, not a policy rule, produced the deny.
- **Built-in rules:** standalone mode (no `evaluator_url`) evaluates static rules defined in the same mapping config: per-call numeric caps (`numeric_max`, `numeric_min`) and required arguments (`required`) over extracted values. Deterministic, unit-tested, and deliberately basic. Anything richer — header matchers, cross-request state, semantics — belongs in an external evaluator over the hook.
- **Verdict handling:** an allow carries `rule`, `policy_version`, and `snapshot_id` from the evaluator and passes them to the receipt; a deny additionally carries `reason` and `corrective_action`, which the server renders as the structured 403 body. Response schema is identical in both modes, so the sandbox-side agent experience does not depend on which evaluator is configured.

### Credentials — internal/credentials

[](#credentials)

- **Placeholder resolution:** header values configured under `inject_headers` may contain one `${exgress.secrets.NAME}` placeholder (delimiters configurable). Resolution happens only after an allow verdict; injection rewrites only the configured headers, and the sandbox's own value for those headers is removed whether or not a placeholder resolves. An unresolvable placeholder denies fail-closed with a remediation hint naming the placeholder — a malformed or half-configured one never reaches the wire as literal text.
- **Providers:** static environment (read once at startup; startup fails if a listed variable is unset) and AWS Secrets Manager (lazy fetch, cached with a TTL; a cold fetch is single-flight so concurrent requests share one AWS call, a failed fetch is remembered for seconds — not the value TTL — so a transient throttle cannot pin a credential as unavailable, and a replaced cache entry is zeroed). The `Provider` interface is the seam for BYO-vault implementations: new providers, not core changes.
- **Secret hygiene:** secrets live in memory only, are never logged, never enter receipts, never appear in hook requests, and every byte slice the gateway controls is zeroed after the request — on every exit path, panics included. The honesty clause: Go strings cannot be zeroed, so net/http's own copy of an injected header value, and the SDK's string copy of an AWS secret, persist until the runtime collects them. The transport is configured so nothing retains them beyond that (see Forwarder). The guarantee is "not retained, not logged, not receipted, not sent anywhere but the mapped upstream" — not "erased from memory". There is no code path that writes a resolved secret to disk.

### Forwarder — internal/forwarder

[](#forwarder)

- **Upstream reconstruction:** the upstream URL is rebuilt from the forwarded SNI, the mapping's pinned scheme and port, and the path — never from the request's `Host` header. The upstream `Host` header is the SNI. A mapping pins `upstream_scheme` (https by default; http is an explicit opt-in) and an optional `upstream_port`; a forwarded scheme or port that disagrees is denied as `upstream_mismatch`, so sandbox code cannot downgrade the connection to cleartext or move it to another port on the same host.
- **Path integrity:** the raw forwarded path is denied at the vendor boundary if it contains a `.` or `..` segment, raw or percent-encoded — mapping matches on the raw path, so `/v1/refunds/../v1/charges` would match the refunds mapping while any normalizing edge serves `/v1/charges` under it.
- **Header hygiene:** `vercel-*` forwarding headers, hop-by-hop headers, the inbound `Host` and `Content-Length` are never forwarded. Client-forwarding headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`, …) are stripped so sandbox code cannot assert a source address to an internal upstream — the classic IP-allowlist bypass. Injected headers replace the sandbox's value for that name outright, case-insensitively.
- **No redirect following:** a 3xx from the upstream is its answer and is relayed as-is, `Location` included. The client never follows one — a mapped upstream answering 302 must not be able to send the gateway's credential to an arbitrary destination (reproduced on the wire during review; regression-tested).
- **Connection pool:** one `http.Transport` per gateway with keep-alive and idle-connection reuse, so the upstream leg does not pay a TLS handshake per request. The HTTP/2 encoder's dynamic table is disabled (`MaxEncoderHeaderTableSize: 1`): with the default table the connection indexes header values and re-sends later requests as tiny references — measured ~85 bytes per request — which keeps an injected credential in the pooled connection's memory, across requests, out of reach of the zeroing the gateway does. The cost is a few bytes per request.
- **Response relay:** status, headers, and body are copied to the sandbox response unchanged. An upstream connection failure or timeout returns `502 upstream_unavailable` and a receipt; it never becomes an allow-shaped response. A sandbox that disconnects mid-response is receipted with the policy verdict and upstream status, not as an upstream failure — for a completed non-idempotent call, that distinction is the evidence.

### Receipts — internal/receipts

[](#receipts)

- **Schema:** strictly additive JSONL lines tagged with `"type": "receipt"` or `"type": "signature"`. Each decision receipt carries `chain_id`, monotonic `seq` (1-based), per-`(session, tool)` `attempt` counter, `prev_hash` (`GenesisHash` for `seq == 1`, prior record's `hash` thereafter), canonical SHA-256 `hash`, request digest (SHA-256 over method/host/path/query/body), extracted arguments, verdict, fired rule, `policy_version` + `snapshot_id`, identity (vendor, team, project, sandbox), shadow flag, decision latency, receipt id, and — for forwarded requests — `upstream_status`. No raw bodies, no secrets — by construction, not by redaction.
- **Canonical hashing:** each record's `hash` is `SHA-256("exgress.receipt.v1\n" || canonicalJSON(record without "hash"))`, parsed strictly with duplicate-key rejection and `json.Number` preservation so writer and offline verifier hash identical bytes across any arguments or future additive fields.
- **Ed25519 batch signing:** when `receipts_signing_key_path` or `receipts_signing_key_env` is configured, a `"type": "signature"` checkpoint record is appended every `receipts_sign_batch_size` records (default 100) and on `Flush`/`Close`. The signature covers a domain-separated canonical tuple `(chain_id, batch_seq, from_seq, to_seq, record_count, first_hash, last_hash, signed_at, key_id, algorithm)` and fsyncs the file (`receipts_sync: batch` default, or `always` for per-record fsync). The writer keeps a private copy of the signing key and zeroes it on `Close`.
- **Restart recovery:** opening an existing non-empty receipts file scans and verifies the existing chain (and existing signatures against the configured signing key), then resumes `chain_id`, `seq`, `prev_hash`, `batch_seq`, `attempt` counters, and any ungraceful-crash unsigned tail. A corrupted file or a mismatched signing key fails startup rather than appending onto a broken audit log.

### Templates — templates/vercel

[](#templates)

- Copy-paste `networkPolicy` JSON for the Vercel firewall: a restrictive allowlist (no catch-all `*` — domain-less traffic passes unforwarded under a catch-all, an inherited Vercel caveat), one `forwardURL` rule per domain under policy, and the forward URL the OIDC `aud` pins to. The README snippet a developer pastes is the entire sandbox-side integration.

## Data stores

[](#data-stores)

| Store | Owner package | What lives there |
|---|---|---|
| Mapping/policy config (YAML file) | `internal/core`, `internal/policy` | Host/path/method → tool mappings, argument pointers, built-in rules, injected-header templates |
| Receipts JSONL (append-only file, rotated) | `internal/receipts` | Every hash-chained decision record + Ed25519 batch checkpoint signatures |
| JWKS cache (in-memory, TTL) | `internal/adapter/vercel` | Vercel OIDC signing keys |
| Credentials (in-memory only) | `internal/credentials` | Resolved secrets, zero-disk by construction |
| Upstream connection pool (in-memory) | `internal/forwarder` | Keep-alive conns to upstream APIs |

## Deployment modes

[](#deployment-modes)

exgress runs as a long-running server; it is not a function. The vendor seam requires only a public, HTTP/1.1-capable HTTPS endpoint with a stable URL — which a single static Go binary provides on any host — so the server shape is a design choice, not a limitation.

- **Remote, always:** the gateway never runs inside the sandbox microVM. Everything inside the VM is untrusted — an agent with root can read environment variables, kill daemons, and rewrite configuration — so the decision point must sit outside the trust boundary. The Vercel firewall (host layer) forwards matched traffic one hop further out to exgress; identity crosses that hop cryptographically (per-request OIDC verification), not by network locality.
- **Supported targets:** any host running the static binary — a container on Railway (reference SaaS deploy, PRD §11.1), the same container inside a customer VPC (BYOC), a Docker host, a Kubernetes pod, or a single VM. No orchestrator is required. M1 ships a Dockerfile and docker-compose.yml in the repo root so deploy-as-server is a one-command path; M4 ships goreleaser artifacts (linux/amd64, linux/arm64) and `go install github.com/exgress/exgress/cmd/exgress@latest` support. The Open Policy Agent distribution model is the reference: one Go binary, self-hosted everywhere, commercial control plane behind it.
- **Stable URL is load-bearing:** the vendor OIDC token's `aud` claim pins to the deployment's public URL. A deployment picks its address once; moving a gateway means updating the sandbox `networkPolicy` and the `aud` it implies.
- **Function runtimes — explicitly deferred:** serverless functions break three load-bearing behaviors: (1) receipts are append-only, hash-chained JSONL on a persistent filesystem, which function runtimes do not provide; (2) cold starts re-fetch the Vercel JWKS and rebuild upstream keep-alive pools, defeating the p99 latency targets that depend on warm state; and (3) per-invocation timeouts and instances are a poor fit for long or large upstream responses. A function mode (receipts to object storage, signing keys to a KMS) is a possible later deployment mode to bolt on — it is not the product's shape.

## Core flows

[](#core-flows)

### Forwarded request, allow path

[](#forwarded-request-allow-path)

```mermaid
sequenceDiagram
    participant SB as Sandbox (Vercel)
    participant VF as Vercel firewall
    participant EX as exgress
    participant EV as Policy evaluator
    participant UP as Upstream API

    SB->>VF: HTTPS request, placeholder credential
    VF->>EX: forwarded request — original method/path/Body, vercel-forwarded-* headers, OIDC token
    EX->>EX: verify OIDC — JWKS, exp, aud, team allowlist
    EX->>EX: map by forwarded SNI, extract arguments — 256KB cap
    EX->>EV: hook request — identity, request digest, arguments
    EV-->>EX: allow — rule, policy_version, snapshot_id
    EX->>EX: resolve ${exgress.secrets.*} placeholder
    EX->>UP: forward upstream — credential injected, Host = SNI, keep-alive pool
    UP-->>EX: response
    EX->>EX: write receipt — with upstream status
    EX->>VF: relay response unchanged
    VF-->>SB: response reaches agent code
```

### Denial and corrective retry

[](#denial-and-corrective-retry)

```mermaid
sequenceDiagram
    participant SB as Sandbox (Vercel)
    participant VF as Vercel firewall
    participant EX as exgress
    participant EV as Policy evaluator

    SB->>VF: POST api.stripe.com/v1/refunds — amount 12000, placeholder key
    VF->>EX: forwarded request + OIDC token
    EX->>EV: hook request — identity, mapped arguments
    EV-->>EX: deny — rule, reason, corrective_action
    EX-->>VF: 403 policy_violation + corrective_action + receipt id
    VF-->>SB: 403 reaches the agent
    Note over SB: agent reads the corrective action and retries in bounds
    SB->>VF: retry — amount 4500
    VF->>EX: forwarded retry + OIDC token
    EX->>EV: hook request
    EV-->>EX: allow
    Note over EX: credential injected, forwarded upstream, response relayed, receipt written
```

The denial body is designed for the agent's retry loop, not for a human: `code`, `rule`, `reason`, `corrective_action`, `policy_version`, `receipt`. Work continues inside the bounds; the two receipts (deny + allow) reconstruct the whole exchange.

### Shadow mode

[](#shadow-mode)

- **Behavior:** the policy stage evaluates normally — external evaluator or built-in rules — but the verdict is recorded, not enforced. Every request is forwarded with credentials injected as if allowed; the receipt carries the *would-have* verdict and rule.
- **Behavior when upstream fails:** an upstream failure in shadow mode returns `502 upstream_unavailable`, exactly as in enforce mode.
- **Purpose:** the monitor-mode diagnostic. A team deploys exgress in shadow mode, runs real agent traffic, and reads exactly which calls the policy would have blocked and why — before enforcement can block anything.
- **No silent upgrade:** switching shadow → enforce is a config change with a startup log line; the receipts file records the mode per decision, so the shadow period is itself auditable evidence.

- **Startup:** load and validate the mapping config (unknown keys are hard errors — fail-closed applies to configuration too); build credential providers (the static provider reads its environment variables now and fails startup if one is unset); load the optional Ed25519 signing key; open the receipts sink (verifying and resuming any existing non-empty chain — a receipts or key failure is a startup failure, not a warning); fetch and cache the Vercel JWKS lazily on first use, with refresh on unknown `kid` and every five minutes; serve. No traffic is accepted without a verified identity and a receipts sink.

### Graceful shutdown and drain semantics

[](#graceful-shutdown-and-drain-semantics)

- **Graceful stop (`SIGINT` / `SIGTERM`):** `exgress serve` stops accepting new connections and calls `http.Server.Shutdown` with a `shutdown_timeout_seconds` budget (default `15s`). In-flight requests complete evaluation, upstream forwarding/relay, and receipt append inside that window. Once handlers return, `receipts.Writer.Close` signs any pending unsigned receipts in a final Ed25519 batch checkpoint, calls `fsync`, zeroes its copy of the signing key, and closes the file; credential providers then run `Release()` to zero cached secrets.
- **Ungraceful crash (`SIGKILL` / power loss):** at most `receipts_sign_batch_size - 1` trailing receipts may remain unsigned on disk (and under `receipts_sync: batch`, the tail since the last batch fsync depends on OS page-cache durability; operators requiring per-decision durability set `receipts_sync: always`). Offline `exgress verify` flags any unsigned tail explicitly unless `-allow-unsigned-tail` is passed, and restarting `exgress` against the same file recovers the tail and signs it in the next batch checkpoint.

## Decision-path latency budget

[](#decision-path-latency-budget)

The end-to-end path adds a Vercel-leg hop this repository does not control, so gateway legs are measured and reported separately in [docs/benchmarks.md](benchmarks.md) (`internal/bench`, `n = 10,000` loopback samples). The decision path itself — OIDC verify + map + hook round-trip + evaluator — targets p50 < 8ms, p99 < 25ms with gateway and evaluator in the same region; measured gateway overhead on `darwin/arm64` is 0.15–0.24ms p50 and 2.7–3.0ms p99 (with p99 dominated by the batch-100 `fsync` on Ed25519 checkpoint signing).

| Leg | Budget note |
|---|---|
| OIDC verify | JWKS-cached; no network in steady state (~34µs p50) |
| Map + extract | in-memory config lookup, single body parse (~0.8µs p50) |
| Hook round-trip | same-region HTTPS, keep-alive; ~60µs loopback / ~1–3ms same-region |
| Evaluator (external) | transport dominates |
| Credential resolution | cached providers; AWS SM cold fetch amortized |
| Upstream forward | keep-alive pool (~56µs p50 loopback); excludes upstream's own time |
| Receipt write | append + SHA-256 hash chain (~24µs p50); Ed25519 batch signature + `fsync` amortized every `receipts_sign_batch_size` records |

Further reading: [benchmarks.md](benchmarks.md) for measured R-series percentiles and reproduction commands; [hook-spec.md](hook-spec.md) for the evaluator protocol; [ROADMAP.md](../ROADMAP.md) and [SECURITY.md](../SECURITY.md) for release scope and disclosure policy.
