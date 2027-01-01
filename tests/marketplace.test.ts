import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { describe, it } from "node:test";
import { MarketplaceEngine } from "../src/marketplace.ts";
import { computeRefundReversal, computeSplit } from "../src/split.ts";
import {
  parseStripeSignatureHeader,
  signStripeWebhook,
  verifyStripeWebhook,
} from "../src/webhook.ts";

const SECRET = "whsec_test_secret_123";
const NOW = 1_700_000_000;

function signedEvent(
  event: Record<string, unknown>,
  secret = SECRET,
  timestamp = NOW,
): { raw: string; header: string } {
  const raw = JSON.stringify(event);
  return { raw, header: signStripeWebhook(raw, secret, timestamp) };
}

describe("webhook signature verification", () => {
  it("accepts a valid signature for string and Buffer bodies", () => {
    const body = '{"id":"evt_1","type":"ping"}';
    const header = signStripeWebhook(body, SECRET, NOW);

    assert.deepEqual(
      verifyStripeWebhook(body, header, SECRET, { nowSeconds: NOW + 10 }),
      { valid: true, timestamp: NOW },
    );
    assert.deepEqual(
      verifyStripeWebhook(Buffer.from(body, "utf8"), header, SECRET, { nowSeconds: NOW }),
      { valid: true, timestamp: NOW },
    );
  });

  it("rejects tampered body and wrong secret", () => {
    const body = '{"amount":1000}';
    const header = signStripeWebhook(body, SECRET, NOW);

    assert.throws(
      () => verifyStripeWebhook('{"amount":9999}', header, SECRET, { nowSeconds: NOW }),
      /No matching v1 signature/,
    );
    assert.throws(
      () => verifyStripeWebhook(body, header, "whsec_wrong", { nowSeconds: NOW }),
      /No matching v1 signature/,
    );
  });

  it("supports multiple v1 signatures during key rotation", () => {
    const body = '{"id":"evt_rot"}';
    const oldSig = createHmac("sha256", "whsec_old").update(`${NOW}.${body}`).digest("hex");
    const newSig = createHmac("sha256", "whsec_new").update(`${NOW}.${body}`).digest("hex");
    const header = `t=${NOW},v0=legacy_ignored,v1=nothex,v1=${oldSig},v1=${newSig}`;

    assert.deepEqual(
      verifyStripeWebhook(body, header, "whsec_new", { nowSeconds: NOW }),
      { valid: true, timestamp: NOW },
    );
    assert.deepEqual(
      verifyStripeWebhook(body, header, "whsec_old", { nowSeconds: NOW }),
      { valid: true, timestamp: NOW },
    );
    assert.throws(
      () => verifyStripeWebhook(body, header, "whsec_other", { nowSeconds: NOW }),
      /No matching v1 signature/,
    );
  });

  it("enforces replay tolerance for stale and future timestamps", () => {
    const body = '{"id":"evt_time"}';
    const header = signStripeWebhook(body, SECRET, NOW);

    // Exact boundary accepted
    assert.equal(
      verifyStripeWebhook(body, header, SECRET, { toleranceSeconds: 300, nowSeconds: NOW + 300 }).valid,
      true,
    );
    assert.equal(
      verifyStripeWebhook(body, header, SECRET, { toleranceSeconds: 300, nowSeconds: NOW - 300 }).valid,
      true,
    );

    assert.throws(
      () => verifyStripeWebhook(body, header, SECRET, { toleranceSeconds: 300, nowSeconds: NOW + 301 }),
      /too old/,
    );
    assert.throws(
      () => verifyStripeWebhook(body, header, SECRET, { toleranceSeconds: 300, nowSeconds: NOW - 301 }),
      /in the future/,
    );
  });

  it("rejects malformed signature headers", () => {
    assert.throws(() => parseStripeSignatureHeader(""), /Missing Stripe-Signature/);
    assert.throws(() => parseStripeSignatureHeader("v1=abc"), /missing timestamp/);
    assert.throws(() => parseStripeSignatureHeader(`t=${NOW}`), /missing v1/);
    assert.throws(() => parseStripeSignatureHeader("t=abc,v1=def"), /Invalid Stripe-Signature timestamp/);
    assert.throws(
      () => parseStripeSignatureHeader(`t=${NOW},t=${NOW + 1},v1=def`),
      /Conflicting timestamps/,
    );
  });
});

describe("exact minor-unit split math", () => {
  it("computes standard marketplace split exactly", () => {
    const split = computeSplit({
      gross: 10_000,
      platformFeeBps: 1_000,
      stripeFeeBps: 290,
      stripeFeeFixed: 30,
    });

    assert.deepEqual(split, {
      gross: 10_000n,
      platformNet: 1_000n,
      processorFee: 320n,
      sellerPayout: 8_680n,
    });
    assert.equal(split.platformNet + split.sellerPayout + split.processorFee, split.gross);
  });

  it("conserves every penny across odd fee bps and huge BigInt amounts", () => {
    const cases = [
      { gross: 1, platformFeeBps: 333, stripeFeeBps: 290, stripeFeeFixed: 0 },
      { gross: 99, platformFeeBps: 777, stripeFeeBps: 313, stripeFeeFixed: 30 },
      { gross: 333, platformFeeBps: 125, stripeFeeBps: 295, stripeFeeFixed: 15 },
      { gross: 19_999, platformFeeBps: 1_337, stripeFeeBps: 299, stripeFeeFixed: 31 },
      {
        gross: 9_876_543_210_987_654_321n,
        platformFeeBps: 1_234,
        stripeFeeBps: 291,
        stripeFeeFixed: 30n,
      },
    ];

    for (const input of cases) {
      const split = computeSplit(input);
      assert.equal(split.platformNet + split.sellerPayout + split.processorFee, split.gross);
      assert.ok(split.platformNet >= 0n);
      assert.ok(split.processorFee >= 0n);
      assert.ok(split.sellerPayout >= 0n);
    }
  });

  it("rounds half-up at exact .5 minor unit boundary", () => {
    // 100 * 50 / 10000 = 0.5 -> 1n
    const split = computeSplit({
      gross: 100,
      platformFeeBps: 50,
      stripeFeeBps: 50,
      stripeFeeFixed: 0,
    });
    assert.equal(split.platformNet, 1n);
    assert.equal(split.processorFee, 1n);
    assert.equal(split.sellerPayout, 98n);
  });

  it("rejects splits where total fees exceed gross or inputs are invalid", () => {
    assert.throws(
      () =>
        computeSplit({
          gross: 25,
          platformFeeBps: 100,
          stripeFeeBps: 290,
          stripeFeeFixed: 30,
        }),
      /exceed gross/,
    );
    assert.throws(
      () =>
        computeSplit({
          gross: 1_000,
          platformFeeBps: 6_000,
          stripeFeeBps: 4_500,
          stripeFeeFixed: 0,
        }),
      /exceed gross/,
    );
    assert.throws(
      () => computeSplit({ gross: 0, platformFeeBps: 0, stripeFeeBps: 0, stripeFeeFixed: 0 }),
      /greater than zero/,
    );
    assert.throws(
      () => computeSplit({ gross: 100.5, platformFeeBps: 0, stripeFeeBps: 0, stripeFeeFixed: 0 }),
      /safe integer/,
    );
    assert.throws(
      () => computeSplit({ gross: 100, platformFeeBps: 10_001, stripeFeeBps: 0, stripeFeeFixed: 0 }),
      /between 0 and 10000/,
    );
    assert.throws(
      () => computeSplit({ gross: 100, platformFeeBps: 0, stripeFeeBps: 0, stripeFeeFixed: -1 }),
      /non-negative/,
    );
  });

  it("prorates sequential partial refunds cumulatively with zero drift", () => {
    const split = computeSplit({
      gross: 1_000,
      platformFeeBps: 1_337,
      stripeFeeBps: 290,
      stripeFeeFixed: 30,
    });

    const r1 = computeRefundReversal(split, 0, 333);
    const r2 = computeRefundReversal(split, 333, 333);
    const r3 = computeRefundReversal(split, 666, 334);

    assert.equal(r1.platformNet + r2.platformNet + r3.platformNet, split.platformNet);
    assert.equal(r1.sellerPayout + r2.sellerPayout + r3.sellerPayout, split.sellerPayout);
    assert.equal(r1.processorFee + r2.processorFee + r3.processorFee, split.processorFee);

    assert.throws(
      () => computeRefundReversal(split, 900, 101),
      /exceeds remaining refundable/,
    );
  });
});

describe("MarketplaceEngine", () => {
  it("enforces connected-account onboarding FSM transitions", () => {
    const engine = new MarketplaceEngine(SECRET);
    assert.equal(engine.registerAccount("acct_1").status, "pending");

    assert.equal(engine.transitionAccount("acct_1", "restricted").status, "restricted");
    assert.equal(engine.transitionAccount("acct_1", "active").status, "active");
    assert.equal(engine.transitionAccount("acct_1", "restricted").status, "restricted");
    assert.equal(engine.transitionAccount("acct_1", "active").status, "active");
    assert.equal(engine.transitionAccount("acct_1", "disabled").status, "disabled");

    assert.throws(
      () => engine.transitionAccount("acct_1", "active"),
      /Invalid account status transition/,
    );
    assert.throws(
      () => engine.transitionAccount("acct_1", "disabled"),
      /Invalid account status transition/,
    );
  });

  it("deduplicates identical webhook deliveries and rejects conflicting payloads", () => {
    const engine = new MarketplaceEngine(SECRET);
    engine.registerAccount("acct_1");
    engine.transitionAccount("acct_1", "active");

    const { raw, header } = signedEvent({
      id: "evt_charge_1",
      type: "charge.succeeded",
      data: {
        chargeId: "ch_1",
        accountId: "acct_1",
        gross: 5_000,
        platformFeeBps: 1_000,
        stripeFeeBps: 290,
        stripeFeeFixed: 30,
      },
    });

    const first = engine.processWebhook(raw, header, { nowSeconds: NOW });
    assert.equal(first.duplicate, false);
    assert.equal(engine.getAccount("acct_1").balance, 4_325n);

    // Same event.id, same payload -> no-op
    const replay = engine.processWebhook(raw, header, { nowSeconds: NOW });
    assert.equal(replay.duplicate, true);
    assert.equal(engine.getAccount("acct_1").balance, 4_325n);

    // Same event.id, different payload -> rejected
    const conflict = signedEvent({
      id: "evt_charge_1",
      type: "charge.succeeded",
      data: {
        chargeId: "ch_1",
        accountId: "acct_1",
        gross: 9_999,
        platformFeeBps: 1_000,
        stripeFeeBps: 290,
        stripeFeeFixed: 30,
      },
    });
    assert.throws(
      () => engine.processWebhook(conflict.raw, conflict.header, { nowSeconds: NOW }),
      /Conflicting payload hash/,
    );
    assert.equal(engine.getAccount("acct_1").balance, 4_325n);
  });

  it("blocks payouts for non-active accounts and insufficient balances", () => {
    const engine = new MarketplaceEngine(SECRET);
    engine.registerAccount("acct_1");

    const activate = signedEvent({
      id: "evt_act",
      type: "account.updated",
      data: { accountId: "acct_1", status: "active" },
    });
    const charge = signedEvent({
      id: "evt_ch",
      type: "charge.succeeded",
      data: {
        chargeId: "ch_1",
        accountId: "acct_1",
        gross: 2_000,
        platformFeeBps: 1_000,
        stripeFeeBps: 290,
        stripeFeeFixed: 30,
      },
    });

    // Credit while pending -> payout still blocked
    engine.processWebhook(charge.raw, charge.header, { nowSeconds: NOW });
    assert.throws(() => engine.createPayout("acct_1", 100), /status is "pending"/);

    // Activate -> payout allowed up to balance
    engine.processWebhook(activate.raw, activate.header, { nowSeconds: NOW });
    assert.throws(() => engine.createPayout("acct_1", 10_000), /Insufficient balance/);
    const payout = engine.createPayout("acct_1", 1_000);
    assert.equal(payout.amount, 1_000n);
    assert.equal(payout.status, "paid");

    // Restricted -> blocked
    engine.transitionAccount("acct_1", "restricted");
    assert.throws(() => engine.createPayout("acct_1", 100), /status is "restricted"/);

    // Disabled -> blocked
    engine.transitionAccount("acct_1", "disabled");
    assert.throws(() => engine.createPayout("acct_1", 100), /status is "disabled"/);
  });

  it("reconciles partial and full refund reversals and preserves ledger conservation", () => {
    const engine = new MarketplaceEngine(SECRET);
    engine.registerAccount("acct_1");
    engine.transitionAccount("acct_1", "active");

    const charge = signedEvent({
      id: "evt_ch",
      type: "charge.succeeded",
      data: {
        chargeId: "ch_1",
        accountId: "acct_1",
        gross: 1_000,
        platformFeeBps: 1_337,
        stripeFeeBps: 290,
        stripeFeeFixed: 30,
      },
    });
    engine.processWebhook(charge.raw, charge.header, { nowSeconds: NOW });

    const r1 = signedEvent({
      id: "evt_r1",
      type: "charge.refunded",
      data: { chargeId: "ch_1", refundAmount: 333 },
    });
    const r2 = signedEvent({
      id: "evt_r2",
      type: "charge.refunded",
      data: { chargeId: "ch_1", refundAmount: 333 },
    });
    engine.processWebhook(r1.raw, r1.header, { nowSeconds: NOW });
    engine.processWebhook(r2.raw, r2.header, { nowSeconds: NOW });

    // Check mid-flight ledger conservation
    const mid = engine.getLedgerSummary();
    assert.equal(
      mid.platformNet + mid.processorFees + mid.sellerBalances + mid.paidOut,
      mid.grossVolume - mid.refundedVolume,
    );

    // Omit refundAmount -> refunds exact remaining 334
    const r3 = signedEvent({
      id: "evt_r3",
      type: "charge.refunded",
      data: { chargeId: "ch_1" },
    });
    engine.processWebhook(r3.raw, r3.header, { nowSeconds: NOW });

    const final = engine.getLedgerSummary();
    assert.equal(final.refundedVolume, 1_000n);
    assert.equal(final.platformNet, 0n);
    assert.equal(final.processorFees, 0n);
    assert.equal(final.sellerBalances, 0n);
    assert.equal(engine.getCharge("ch_1").refunded, 1_000n);
  });

  it("ignores unknown webhook event types while still tracking idempotency", () => {
    const engine = new MarketplaceEngine(SECRET);
    const { raw, header } = signedEvent({
      id: "evt_unknown_1",
      type: "radar.early_fraud_warning.created",
      data: {},
    });

    const first = engine.processWebhook(raw, header, { nowSeconds: NOW });
    assert.equal(first.ignored, true);
    assert.equal(first.duplicate, false);

    const replay = engine.processWebhook(raw, header, { nowSeconds: NOW });
    assert.equal(replay.duplicate, true);
  });

  it("does not mark an event processed when processing throws", () => {
    const engine = new MarketplaceEngine(SECRET);
    const { raw, header } = signedEvent({
      id: "evt_retry",
      type: "charge.succeeded",
      data: {
        chargeId: "ch_retry",
        accountId: "acct_late",
        gross: 1_000,
        platformFeeBps: 1_000,
        stripeFeeBps: 290,
        stripeFeeFixed: 30,
      },
    });

    assert.throws(() => engine.processWebhook(raw, header, { nowSeconds: NOW }), /Unknown account/);
    engine.registerAccount("acct_late");
    const retried = engine.processWebhook(raw, header, { nowSeconds: NOW });
    assert.equal(retried.duplicate, false);
    assert.equal(engine.getCharge("ch_retry").split.gross, 1_000n);
  });
});
