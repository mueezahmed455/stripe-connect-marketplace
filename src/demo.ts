import { MarketplaceEngine } from "./marketplace.ts";
import { signStripeWebhook } from "./webhook.ts";

const SECRET = "whsec_demo_marketplace_key";
const engine = new MarketplaceEngine(SECRET);
const now = Math.floor(Date.now() / 1000);

function send(event: Record<string, unknown>) {
  const raw = JSON.stringify(event);
  const sig = signStripeWebhook(raw, SECRET, now);
  return engine.processWebhook(raw, sig, { nowSeconds: now });
}

function fmt(cents: bigint): string {
  const neg = cents < 0n ? "-" : "";
  const abs = cents < 0n ? -cents : cents;
  return `${neg}$${abs / 100n}.${String(abs % 100n).padStart(2, "0")}`;
}

const account = engine.registerAccount("acct_seller_01");
console.log("1. Registered:", account.id, "status =", account.status);

send({
  id: "evt_01_activate",
  type: "account.updated",
  data: { accountId: "acct_seller_01", status: "active" },
});
console.log("2. Activated via signed webhook: status =", engine.getAccount("acct_seller_01").status);

const chargeRes = send({
  id: "evt_02_charge",
  type: "charge.succeeded",
  data: {
    chargeId: "ch_1001",
    accountId: "acct_seller_01",
    gross: 10_000,
    platformFeeBps: 1_000,
    stripeFeeBps: 290,
    stripeFeeFixed: 30,
  },
});
console.log("3. Charge split:", {
  gross: fmt(chargeRes.split!.gross),
  platformNet: fmt(chargeRes.split!.platformNet),
  processorFee: fmt(chargeRes.split!.processorFee),
  sellerPayout: fmt(chargeRes.split!.sellerPayout),
});

const dupRes = send({
  id: "evt_02_charge",
  type: "charge.succeeded",
  data: {
    chargeId: "ch_1001",
    accountId: "acct_seller_01",
    gross: 10_000,
    platformFeeBps: 1_000,
    stripeFeeBps: 290,
    stripeFeeFixed: 30,
  },
});
console.log("4. Duplicate replay skipped:", dupRes.duplicate);

const refundRes = send({
  id: "evt_03_refund",
  type: "charge.refunded",
  data: { chargeId: "ch_1001", refundAmount: 3_333 },
});
console.log("5. Partial refund reversal:", {
  gross: fmt(refundRes.split!.gross),
  platformNet: fmt(refundRes.split!.platformNet),
  processorFee: fmt(refundRes.split!.processorFee),
  sellerPayout: fmt(refundRes.split!.sellerPayout),
});

const payout = engine.createPayout("acct_seller_01", 2_000);
console.log("6. Payout sent:", payout.id, fmt(payout.amount), "status =", payout.status);

send({
  id: "evt_04_restrict",
  type: "account.updated",
  data: { accountId: "acct_seller_01", status: "restricted" },
});
try {
  engine.createPayout("acct_seller_01", 500);
} catch (err) {
  console.log("7. Payout blocked on restricted account:", (err as Error).message);
}

const summary = engine.getLedgerSummary();
const netVolume = summary.grossVolume - summary.refundedVolume;
const accounted = summary.platformNet + summary.processorFees + summary.sellerBalances + summary.paidOut;
console.log("8. Ledger summary:", {
  netVolume: fmt(netVolume),
  platformNet: fmt(summary.platformNet),
  processorFees: fmt(summary.processorFees),
  sellerBalances: fmt(summary.sellerBalances),
  paidOut: fmt(summary.paidOut),
  conserved: netVolume === accounted,
});
