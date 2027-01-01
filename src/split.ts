export type MinorUnits = bigint | number;

export interface SplitInput {
  gross: MinorUnits;
  platformFeeBps: number;
  stripeFeeBps: number;
  stripeFeeFixed: MinorUnits;
}

export interface SplitResult {
  gross: bigint;
  platformNet: bigint;
  sellerPayout: bigint;
  processorFee: bigint;
}

const BPS_DENOMINATOR = 10_000n;
const BPS_HALF = 5_000n;

export function toMinorUnits(value: MinorUnits, field: string): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "number" && Number.isSafeInteger(value)) {
    return BigInt(value);
  }
  throw new Error(`${field} must be a bigint or safe integer in minor units`);
}

function validateBps(bps: number, field: string): bigint {
  if (!Number.isInteger(bps) || bps < 0 || bps > 10_000) {
    throw new Error(`${field} must be an integer between 0 and 10000`);
  }
  return BigInt(bps);
}

function roundHalfUpRatio(numerator: bigint, denominator: bigint): bigint {
  return (numerator + denominator / 2n) / denominator;
}

// Both platformNet and processorFee are deducted from gross; sellerPayout receives the remainder.
export function computeSplit(input: SplitInput): SplitResult {
  const gross = toMinorUnits(input.gross, "gross");
  const stripeFeeFixed = toMinorUnits(input.stripeFeeFixed, "stripeFeeFixed");
  const platformBps = validateBps(input.platformFeeBps, "platformFeeBps");
  const stripeBps = validateBps(input.stripeFeeBps, "stripeFeeBps");

  if (gross <= 0n) {
    throw new Error("gross must be greater than zero");
  }
  if (stripeFeeFixed < 0n) {
    throw new Error("stripeFeeFixed must be non-negative");
  }

  const platformNet = (gross * platformBps + BPS_HALF) / BPS_DENOMINATOR;
  const processorFee = (gross * stripeBps + BPS_HALF) / BPS_DENOMINATOR + stripeFeeFixed;

  if (platformNet + processorFee > gross) {
    throw new Error(
      `Total fees (${platformNet + processorFee}) exceed gross amount (${gross})`,
    );
  }

  const sellerPayout = gross - platformNet - processorFee;

  if (platformNet + sellerPayout + processorFee !== gross) {
    throw new Error("Split conservation invariant violated");
  }

  return { gross, platformNet, sellerPayout, processorFee };
}

// Prorates cumulatively so sequential partial refunds sum exactly to the original split with zero drift.
export function computeRefundReversal(
  original: SplitResult,
  priorRefunded: MinorUnits,
  refundAmount: MinorUnits,
): SplitResult {
  const prior = toMinorUnits(priorRefunded, "priorRefunded");
  const delta = toMinorUnits(refundAmount, "refundAmount");

  if (prior < 0n) {
    throw new Error("priorRefunded must be non-negative");
  }
  if (delta <= 0n) {
    throw new Error("refundAmount must be greater than zero");
  }
  if (prior + delta > original.gross) {
    throw new Error(
      `Refund (${delta}) exceeds remaining refundable amount (${original.gross - prior})`,
    );
  }

  const priorPlatform = roundHalfUpRatio(original.platformNet * prior, original.gross);
  const priorSeller = roundHalfUpRatio(original.sellerPayout * prior, original.gross);
  const priorProcessor = prior - priorPlatform - priorSeller;

  const nextTotal = prior + delta;
  const nextPlatform = roundHalfUpRatio(original.platformNet * nextTotal, original.gross);
  const nextSeller = roundHalfUpRatio(original.sellerPayout * nextTotal, original.gross);
  const nextProcessor = nextTotal - nextPlatform - nextSeller;

  const reversal: SplitResult = {
    gross: delta,
    platformNet: nextPlatform - priorPlatform,
    sellerPayout: nextSeller - priorSeller,
    processorFee: nextProcessor - priorProcessor,
  };

  if (reversal.platformNet + reversal.sellerPayout + reversal.processorFee !== delta) {
    throw new Error("Refund reversal conservation invariant violated");
  }

  return reversal;
}
