import { createHmac, timingSafeEqual } from "node:crypto";

export const DEFAULT_TOLERANCE_SECONDS = 300;
const HEX_SHA256_RE = /^[0-9a-f]{64}$/i;

export interface ParsedStripeSignature {
  timestamp: number;
  signatures: string[];
}

export interface VerifyWebhookOptions {
  toleranceSeconds?: number;
  nowSeconds?: number;
}

export interface VerifiedWebhook {
  valid: true;
  timestamp: number;
}

function toBuffer(rawBody: string | Buffer): Buffer {
  return Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, "utf8");
}

function computeSignature(timestamp: number, rawBody: Buffer, secret: string): Buffer {
  const prefix = Buffer.from(`${timestamp}.`, "utf8");
  return createHmac("sha256", secret).update(prefix).update(rawBody).digest();
}

export function signStripeWebhook(
  rawBody: string | Buffer,
  secret: string,
  timestamp: number = Math.floor(Date.now() / 1000),
): string {
  if (!secret) {
    throw new Error("Webhook secret must be non-empty");
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
    throw new Error("Webhook timestamp must be a non-negative integer");
  }
  const digest = computeSignature(timestamp, toBuffer(rawBody), secret).toString("hex");
  return `t=${timestamp},v1=${digest}`;
}

export function parseStripeSignatureHeader(header: string): ParsedStripeSignature {
  if (!header || typeof header !== "string") {
    throw new Error("Missing Stripe-Signature header");
  }

  let timestamp: number | undefined;
  const signatures: string[] = [];

  for (const part of header.split(",")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();

    if (key === "t") {
      if (!/^\d+$/.test(value)) {
        throw new Error(`Invalid Stripe-Signature timestamp: ${value}`);
      }
      const parsed = Number(value);
      if (!Number.isSafeInteger(parsed)) {
        throw new Error(`Stripe-Signature timestamp out of safe range: ${value}`);
      }
      if (timestamp !== undefined && timestamp !== parsed) {
        throw new Error("Conflicting timestamps in Stripe-Signature header");
      }
      timestamp = parsed;
    } else if (key === "v1" && value) {
      signatures.push(value);
    }
  }

  if (timestamp === undefined) {
    throw new Error("Stripe-Signature header missing timestamp (t=)");
  }
  if (signatures.length === 0) {
    throw new Error("Stripe-Signature header missing v1 signature");
  }

  return { timestamp, signatures };
}

export function verifyStripeWebhook(
  rawBody: string | Buffer,
  header: string,
  secret: string,
  options: VerifyWebhookOptions = {},
): VerifiedWebhook {
  if (!secret) {
    throw new Error("Webhook secret must be non-empty");
  }

  const toleranceSeconds = options.toleranceSeconds ?? DEFAULT_TOLERANCE_SECONDS;
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);

  if (!Number.isFinite(toleranceSeconds) || toleranceSeconds < 0) {
    throw new Error("toleranceSeconds must be a non-negative finite number");
  }
  if (!Number.isFinite(nowSeconds)) {
    throw new Error("nowSeconds must be finite");
  }

  const { timestamp, signatures } = parseStripeSignatureHeader(header);
  const age = nowSeconds - timestamp;

  if (age > toleranceSeconds) {
    throw new Error(`Webhook timestamp too old (age ${age}s exceeds tolerance ${toleranceSeconds}s)`);
  }
  if (age < -toleranceSeconds) {
    throw new Error(`Webhook timestamp in the future (${-age}s ahead exceeds tolerance ${toleranceSeconds}s)`);
  }

  const expected = computeSignature(timestamp, toBuffer(rawBody), secret);
  let matched = false;

  for (const sig of signatures) {
    if (!HEX_SHA256_RE.test(sig)) continue;
    const candidate = Buffer.from(sig, "hex");
    if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
      matched = true;
    }
  }

  if (!matched) {
    throw new Error("No matching v1 signature found in Stripe-Signature header");
  }

  return { valid: true, timestamp };
}
