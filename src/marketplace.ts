import { createHash } from "node:crypto";
import { computeRefundReversal, computeSplit, toMinorUnits } from "./split.ts";
import type { MinorUnits, SplitResult } from "./split.ts";
import { verifyStripeWebhook } from "./webhook.ts";
import type { VerifyWebhookOptions } from "./webhook.ts";

export type AccountStatus = "pending" | "restricted" | "active" | "disabled";

export interface ConnectedAccount {
  id: string;
  status: AccountStatus;
  balance: bigint;
  paidOut: bigint;
}

export interface ChargeRecord {
  id: string;
  accountId: string;
  split: SplitResult;
  refunded: bigint;
  refundedSplit: SplitResult;
}

export interface PayoutRecord {
  id: string;
  accountId: string;
  amount: bigint;
  status: "paid";
}

export interface WebhookProcessResult {
  eventId: string;
  type: string;
  duplicate: boolean;
  ignored: boolean;
  accountId?: string;
  chargeId?: string;
  split?: SplitResult;
}

export interface LedgerSummary {
  grossVolume: bigint;
  refundedVolume: bigint;
  platformNet: bigint;
  processorFees: bigint;
  sellerBalances: bigint;
  paidOut: bigint;
}

const ALLOWED_TRANSITIONS: Record<AccountStatus, readonly AccountStatus[]> = {
  pending: ["restricted", "active", "disabled"],
  restricted: ["active", "disabled"],
  active: ["restricted", "disabled"],
  disabled: [],
};

const VALID_STATUSES = new Set<string>(["pending", "restricted", "active", "disabled"]);

function requireString(obj: Record<string, unknown>, key: string): string {
  const val = obj[key];
  if (typeof val !== "string" || val.length === 0) {
    throw new Error(`Missing or invalid string field "${key}"`);
  }
  return val;
}

function requireMinorUnits(obj: Record<string, unknown>, key: string): MinorUnits {
  const val = obj[key];
  if (typeof val === "number" && Number.isSafeInteger(val)) return val;
  if (typeof val === "string" && /^-?\d+$/.test(val)) return BigInt(val);
  throw new Error(`Missing or invalid minor-unit field "${key}"`);
}

function requireInt(obj: Record<string, unknown>, key: string): number {
  const val = obj[key];
  if (typeof val !== "number" || !Number.isInteger(val)) {
    throw new Error(`Missing or invalid integer field "${key}"`);
  }
  return val;
}

export class MarketplaceEngine {
  #webhookSecret: string;
  #accounts = new Map<string, ConnectedAccount>();
  #charges = new Map<string, ChargeRecord>();
  #processedEvents = new Map<string, string>();
  #platformNet = 0n;
  #processorFees = 0n;
  #grossVolume = 0n;
  #refundedVolume = 0n;
  #payoutSeq = 0;

  constructor(webhookSecret: string) {
    if (!webhookSecret) {
      throw new Error("MarketplaceEngine requires a non-empty webhookSecret");
    }
    this.#webhookSecret = webhookSecret;
  }

  registerAccount(id: string): ConnectedAccount {
    if (!id) {
      throw new Error("Account id must be non-empty");
    }
    if (this.#accounts.has(id)) {
      throw new Error(`Account already exists: ${id}`);
    }
    const account: ConnectedAccount = { id, status: "pending", balance: 0n, paidOut: 0n };
    this.#accounts.set(id, account);
    return { ...account };
  }

  transitionAccount(accountId: string, nextStatus: AccountStatus): ConnectedAccount {
    const account = this.#requireAccount(accountId);
    const allowed = ALLOWED_TRANSITIONS[account.status];
    if (!allowed.includes(nextStatus)) {
      throw new Error(
        `Invalid account status transition for ${accountId}: ${account.status} -> ${nextStatus}`,
      );
    }
    account.status = nextStatus;
    return { ...account };
  }

  getAccount(accountId: string): ConnectedAccount {
    return { ...this.#requireAccount(accountId) };
  }

  getCharge(chargeId: string): ChargeRecord {
    const charge = this.#charges.get(chargeId);
    if (!charge) {
      throw new Error(`Unknown charge: ${chargeId}`);
    }
    return {
      ...charge,
      split: { ...charge.split },
      refundedSplit: { ...charge.refundedSplit },
    };
  }

  getLedgerSummary(): LedgerSummary {
    let sellerBalances = 0n;
    let paidOut = 0n;
    for (const account of this.#accounts.values()) {
      sellerBalances += account.balance;
      paidOut += account.paidOut;
    }
    return {
      grossVolume: this.#grossVolume,
      refundedVolume: this.#refundedVolume,
      platformNet: this.#platformNet,
      processorFees: this.#processorFees,
      sellerBalances,
      paidOut,
    };
  }

  createPayout(accountId: string, amount: MinorUnits): PayoutRecord {
    const account = this.#requireAccount(accountId);
    if (account.status !== "active") {
      throw new Error(
        `Payout blocked for account ${accountId}: status is "${account.status}", must be "active"`,
      );
    }

    const payoutAmount = toMinorUnits(amount, "amount");
    if (payoutAmount <= 0n) {
      throw new Error("Payout amount must be greater than zero");
    }
    if (payoutAmount > account.balance) {
      throw new Error(
        `Insufficient balance for account ${accountId}: requested ${payoutAmount}, available ${account.balance}`,
      );
    }

    account.balance -= payoutAmount;
    account.paidOut += payoutAmount;
    this.#payoutSeq += 1;

    return {
      id: `po_${this.#payoutSeq}`,
      accountId,
      amount: payoutAmount,
      status: "paid",
    };
  }

  processWebhook(
    rawBody: string | Buffer,
    signatureHeader: string,
    options?: VerifyWebhookOptions,
  ): WebhookProcessResult {
    verifyStripeWebhook(rawBody, signatureHeader, this.#webhookSecret, options);

    const rawBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, "utf8");
    const payloadHash = createHash("sha256").update(rawBuf).digest("hex");

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBuf.toString("utf8"));
    } catch {
      throw new Error("Webhook body is not valid JSON");
    }

    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Webhook event must be a JSON object");
    }

    const event = parsed as Record<string, unknown>;
    const eventId = requireString(event, "id");
    const type = requireString(event, "type");

    const previousHash = this.#processedEvents.get(eventId);
    if (previousHash !== undefined) {
      if (previousHash !== payloadHash) {
        throw new Error(`Conflicting payload hash for already-processed event ${eventId}`);
      }
      return { eventId, type, duplicate: true, ignored: false };
    }

    const data =
      event.data && typeof event.data === "object" && !Array.isArray(event.data)
        ? (event.data as Record<string, unknown>)
        : {};

    let result: WebhookProcessResult;

    if (type === "account.updated") {
      const accountId = requireString(data, "accountId");
      const status = requireString(data, "status");
      if (!VALID_STATUSES.has(status)) {
        throw new Error(`Invalid account status in webhook: ${status}`);
      }
      this.transitionAccount(accountId, status as AccountStatus);
      result = { eventId, type, duplicate: false, ignored: false, accountId };
    } else if (type === "charge.succeeded") {
      const chargeId = requireString(data, "chargeId");
      if (this.#charges.has(chargeId)) {
        throw new Error(`Duplicate charge id: ${chargeId}`);
      }
      const accountId = requireString(data, "accountId");
      const account = this.#requireAccount(accountId);
      const split = computeSplit({
        gross: requireMinorUnits(data, "gross"),
        platformFeeBps: requireInt(data, "platformFeeBps"),
        stripeFeeBps: requireInt(data, "stripeFeeBps"),
        stripeFeeFixed: requireMinorUnits(data, "stripeFeeFixed"),
      });

      account.balance += split.sellerPayout;
      this.#platformNet += split.platformNet;
      this.#processorFees += split.processorFee;
      this.#grossVolume += split.gross;
      this.#charges.set(chargeId, {
        id: chargeId,
        accountId,
        split,
        refunded: 0n,
        refundedSplit: { gross: 0n, platformNet: 0n, sellerPayout: 0n, processorFee: 0n },
      });

      result = { eventId, type, duplicate: false, ignored: false, accountId, chargeId, split };
    } else if (type === "charge.refunded") {
      const chargeId = requireString(data, "chargeId");
      const charge = this.#charges.get(chargeId);
      if (!charge) {
        throw new Error(`Cannot refund unknown charge: ${chargeId}`);
      }
      const refundAmount =
        data.refundAmount === undefined
          ? charge.split.gross - charge.refunded
          : requireMinorUnits(data, "refundAmount");
      const reversal = computeRefundReversal(charge.split, charge.refunded, refundAmount);
      const account = this.#requireAccount(charge.accountId);

      account.balance -= reversal.sellerPayout;
      this.#platformNet -= reversal.platformNet;
      this.#processorFees -= reversal.processorFee;
      this.#refundedVolume += reversal.gross;
      charge.refunded += reversal.gross;
      charge.refundedSplit = {
        gross: charge.refundedSplit.gross + reversal.gross,
        platformNet: charge.refundedSplit.platformNet + reversal.platformNet,
        sellerPayout: charge.refundedSplit.sellerPayout + reversal.sellerPayout,
        processorFee: charge.refundedSplit.processorFee + reversal.processorFee,
      };

      result = {
        eventId,
        type,
        duplicate: false,
        ignored: false,
        accountId: charge.accountId,
        chargeId,
        split: reversal,
      };
    } else {
      result = { eventId, type, duplicate: false, ignored: true };
    }

    this.#processedEvents.set(eventId, payloadHash);
    return result;
  }

  #requireAccount(accountId: string): ConnectedAccount {
    const account = this.#accounts.get(accountId);
    if (!account) {
      throw new Error(`Unknown account: ${accountId}`);
    }
    return account;
  }
}
