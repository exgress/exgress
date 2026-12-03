# exgress R-Series Benchmarks

This document reports the measured gateway-leg latencies for `exgress` and shows
how to reproduce them locally.

## Methodology & Scope

- **What is measured:** The `exgress` gateway's own overhead per pipeline leg
  and full in-process HTTP handler round trips (`R1`–`R11`) with real RS256 OIDC
  verification (JWKS cached), JSON mapping & extraction, policy evaluation
  (built-in, native hook, OPA Data API hook), static credential resolution +
  zeroing, pooled HTTP keep-alive forwarding, and SHA-256 hash-chained JSONL
  receipts with Ed25519 batch signing (`receipts_sign_batch_size: 100`,
  `receipts_sync: batch`).
- **What is NOT included:** Wide-area network RTT, the sandbox vendor's firewall
  forwarding hop (e.g. Vercel Sandbox `forwardURL`), remote evaluator compute
  time, or real upstream API latency (e.g. `api.stripe.com`). In production,
  end-to-end latency equals `vendor firewall hop + exgress overhead + evaluator RTT + upstream API time`.
- **Single-instance measurement:** Sequential per-leg sampling (`n = 10,000`,
  `warmup = 200` excluded from samples). This is not a multi-client
  stress-at-scale benchmark.
- **Verification:** Every `TestRSeriesPercentiles` run closes the receipt writer
  and verifies the entire generated hash chain and Ed25519 batch signatures
  offline via `receipts.VerifyFile`. `TestReceiptReplayDeterminism` verifies
  byte-identical verdict replay across built-in, native hook, and OPA hook
  evaluators.

## Reference Run (2026-12-03)

- **Hardware:** Apple M1 Pro (10 CPUs, `darwin/arm64`)
- **Runtime:** `go1.27.4`
- **Samples:** `n = 10,000` per leg (`warmup = 200`)

### Per-Leg Percentiles (`TestRSeriesPercentiles`)

| ID | Leg | p50 | p95 | p99 | p99.9 | max | mean |
|---|---|---|---|---|---|---|---|
| R1 | OIDC verify (RS256, JWKS cached) | 34.0µs | 43.2µs | 72.8µs | 214.5µs | 414.2µs | 36.2µs |
| R2 | Map + JSON argument extraction | 0.8µs | 1.2µs | 3.7µs | 25.3µs | 117.7µs | 0.9µs |
| R3 | Built-in rules evaluate | <0.1µs | <0.1µs | <0.1µs | 0.2µs | 26.4µs | <0.1µs |
| R4 | Hook round-trip (native, loopback keep-alive) | 60.3µs | 118.7µs | 233.2µs | 425.6µs | 1.843ms | 71.0µs |
| R5 | Hook round-trip (OPA Data API, loopback keep-alive) | 62.0µs | 131.6µs | 263.8µs | 465.6µs | 1.341ms | 74.5µs |
| R6 | Credential resolve + upstream forward (loopback) | 56.2µs | 178.1µs | 277.7µs | 574.6µs | 9.193ms | 75.3µs |
| R7 | Receipt append (SHA-256 chain + Ed25519 batch=100) | 23.8µs | 60.8µs | 892.0µs | 4.414ms | 6.278ms | 69.3µs |
| R8 | Full pipeline — allow (built-in + inject + forward + receipt) | 151.8µs | 415.2µs | 2.793ms | 4.431ms | 15.833ms | 228.6µs |
| R9 | Full pipeline — deny (built-in 403 + receipt) | 76.5µs | 211.6µs | 3.035ms | 4.562ms | 6.788ms | 130.4µs |
| R10 | Full pipeline — shadow (would-deny forwarded + receipt) | 160.1µs | 432.5µs | 2.753ms | 4.537ms | 6.114ms | 235.7µs |
| R11 | Full pipeline — allow (native hook + inject + forward + receipt) | 239.0µs | 577.0µs | 2.721ms | 4.589ms | 6.330ms | 322.6µs |

### Why p99 sits at ~2.7–3.0ms in R8–R11

With `receipts_sign_batch_size: 100` and `receipts_sync: batch`, 1 in every 100
decisions triggers an Ed25519 batch checkpoint signature and `fsync` to disk.
Because 1-in-100 lands directly at the 99th percentile, `fsync` dominates p99
(~2.7ms on local APFS SSD) while steady-state p50 stays under 0.25ms. Operators
who prefer lower p99 latency at the cost of a slightly larger unsigned tail on
`SIGKILL` can raise `receipts_sign_batch_size` (for example, `500` moves batch
`fsync` into p99.8); operators requiring per-decision crash durability set
`receipts_sync: always`.

### Allocations & Throughput (`go test -bench=. -benchmem`)

| Benchmark | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `BenchmarkR1_OIDCVerify` | 36,542 | 5,300 | 74 |
| `BenchmarkR2_MapAndExtract` | 935 | 793 | 13 |
| `BenchmarkR3_BuiltinEval` | 19.4 | 0 | 0 |
| `BenchmarkR4_HookNativeRTT` | 72,236 | 13,720 | 141 |
| `BenchmarkR5_HookOPARTT` | 73,588 | 15,086 | 155 |
| `BenchmarkR6_InjectAndForward` | 71,699 | 47,413 | 122 |
| `BenchmarkR7_ReceiptAppendSigned` | 68,960 | 15,040 | 293 |
| `BenchmarkR8_PipelineAllow` | 219,319 | 84,524 | 657 |
| `BenchmarkR9_PipelineDeny` | 129,757 | 37,133 | 572 |
| `BenchmarkR10_PipelineShadow` | 228,230 | 90,013 | 700 |
| `BenchmarkR11_PipelineHookAllow` | 316,257 | 104,594 | 863 |

### Comparison Against Design Budgets

| Budget (ARCHITECTURE.md) | Target | Measured (loopback) | Notes |
|---|---|---|---|
| Decision-path latency (gateway + same-region evaluator) | p50 < 8ms, p99 < 25ms | p50 0.15–0.24ms, p99 2.7–3.0ms | Leaves >20ms p99 headroom for same-region network RTT + evaluator logic |
| Upstream forwarding overhead | p99 < 10ms added | p50 56µs, p99 0.28ms | Pooled keep-alive; excludes upstream's own response time |
| Shadow mode overhead vs allow | negligible | +8µs p50 (160µs vs 152µs) | Same pipeline, receipt records `shadow: true` |

## Reproduce

Run the full `n = 10,000` percentile report:

```sh
EXGRESS_BENCH_REPORT=1 go test -v -run TestRSeriesPercentiles ./internal/bench
```

Override the sample count (e.g. `n = 25,000`):

```sh
EXGRESS_BENCH_N=25000 go test -v -run TestRSeriesPercentiles ./internal/bench
```

Run standard Go `testing.B` benchmarks with memory allocations:

```sh
go test -run=^$ -bench=. -benchmem ./internal/bench
```

Run byte-identical receipt replay verification (built-in, native hook, and OPA):

```sh
go test -v -run TestReceiptReplayDeterminism ./internal/bench
```
