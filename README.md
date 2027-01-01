# stripe-connect-marketplace

[![CI](https://github.com/mueezahmed455/stripe-connect-marketplace/actions/workflows/ci.yml/badge.svg)](https://github.com/mueezahmed455/stripe-connect-marketplace/actions/workflows/ci.yml)

Zero-dependency TypeScript core for Stripe Connect marketplace payment primitives, running directly on Node 24's native erasable TypeScript support.

## What's Implemented

- **Stripe webhook HMAC verification (`src/webhook.ts`)**: Signs and verifies `Stripe-Signature` headers (`t=<unix>,v1=<hmac_sha256_hex>` over `${t}.${rawBody}`) using `crypto.timingSafeEqual`, replay-tolerance checks for stale and future timestamps, and multiple `v1=` signatures for key rotation.
- **Exact minor-unit split math (`src/split.ts`)**: `BigInt` fee-split calculation (`gross`, `platformFeeBps`, `stripeFeeBps`, `stripeFeeFixed`) with half-up basis-point rounding, conservation check (`platformNet + sellerPayout + processorFee === gross`), rejection when fees exceed gross, and cumulative refund-reversal proration that prevents partial-refund rounding drift.
- **Marketplace engine (`src/marketplace.ts`)**:
  - Connected-account onboarding FSM (`pending -> restricted | active -> disabled`, with `restricted <-> active` transitions and terminal `disabled`).
  - Idempotent webhook reconciliation (deduplicates by `event.id`, rejects conflicting payload SHA-256 hashes for the same `event.id`).
  - Payout gate blocking transfers to any non-`active` account or exceeding available balance.
  - Full and partial refund reversal accounting.

## Scope Note

This repository implements the pure cryptographic verification, integer accounting, onboarding state machine, and in-memory webhook reconciliation logic. Live Stripe HTTP API calls and persistent Postgres storage are out of scope here and intended as future adapters.

## Usage

Requires Node.js >= 24. No `npm install` needed.

```sh
node --test
node src/demo.ts
```

## Accounting Convention

Both `platformNet` and `processorFee` are deducted from `gross`, so `sellerPayout = gross - platformNet - processorFee`. Basis-point fees round half-up to the nearest minor unit (`(amount * bps + 5000n) / 10000n`).
