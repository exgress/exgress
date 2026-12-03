# Local Quickstart (Zero Cloud)

Run the full `exgress` enforcement path locally with one Docker Compose command
— no Vercel account, no public tunnel, and no live API keys required.

## Run it

```sh
cd examples/local-demo
docker compose up --build --abort-on-container-exit --exit-code-from demo
```

To clean up containers and the demo receipts volume afterward:

```sh
docker compose down -v
```

## What runs

Nothing is mocked inside `exgress` itself — there are no demo bypass flags:

- **`mock-idp`** generates an ephemeral Ed25519 OIDC keypair (serving
  `/.well-known/jwks.json` and minting real signed `EdDSA` OIDC tokens carrying
  the `aud`, `team_id`, `project_id`, and `sandbox_id` claims `exgress`
  verifies in production) and creates an ephemeral Ed25519 receipt-signing
  keypair in the shared volume if one is not already present (no private keys
  checked into git).
- **`exgress`** runs the real hardened distroless image with
  [`exgress.yaml`](exgress.yaml), holds the real demo secret
  (`EXGRESS_STRIPE_SECRET_KEY=sk_live_demo_real_key_never_in_sandbox`), and
  signs receipt batches with Ed25519 (`receipts_sign_batch_size: 3`).
- **`mock-stripe`** mimics `api.stripe.com`: it rejects the sandbox's
  placeholder key (`sk_test_placeholder_in_sandbox`) with `401` and only
  returns `200` when `exgress` strips the placeholder and injects the real key.
- **`demo`** runs [`demo.sh`](demo.sh) and sends three requests, then verifies
  the signed receipt chain offline:
  1. `POST /v1/payouts` on the allowlisted host → **`403 unmapped`**
     (prompt-injection abuse of an unmapped endpoint on an allowed host).
  2. `POST /v1/refunds` for `$12,000` → **`403 policy_violation`** with a
     structured `corrective_action` telling the agent the `$5,000` cap.
  3. `POST /v1/refunds` for `$4,500` → **`200 OK`** from `mock-stripe`,
     confirming the real credential was injected only after the allow verdict.
  4. `exgress verify` validates the SHA-256 hash chain and Ed25519 batch
     signature offline using only the public key.

## Experiment interactively

Start just the services in the background and run [`demo.sh`](demo.sh) (or your
own `curl` calls) from your shell:

```sh
docker compose up -d --build mock-idp mock-stripe exgress
./demo.sh
```
