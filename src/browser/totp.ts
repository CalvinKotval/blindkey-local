import { createHmac } from "node:crypto";
import { BrokerSafeError } from "../security/errorSanitizer.js";

export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";

export interface TotpConfig {
  readonly secretBytes: Uint8Array;
  readonly algorithm?: TotpAlgorithm;
  readonly digits?: number;
  readonly period?: number;
  readonly timestampMs?: number;
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function decodeBase32(encoded: string): Buffer {
  const cleaned = encoded
    .trim()
    .replace(/[\s-]+/g, "")
    .replace(/=+$/g, "")
    .toUpperCase();

  if (cleaned.length === 0) {
    throw new BrokerSafeError("VALIDATION_ERROR", "TOTP secret is empty.");
  }

  let bits = 0;
  let value = 0;
  const out: number[] = [];

  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new BrokerSafeError(
        "VALIDATION_ERROR",
        "TOTP secret contains invalid Base32 characters.",
      );
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(out);
}

export interface ParsedTotpSeed {
  readonly keyBuffer: Buffer;
  readonly algorithm: TotpAlgorithm;
  readonly digits: number;
  readonly period: number;
}

export function parseTotpSeedBytes(rawBytes: Uint8Array): ParsedTotpSeed {
  const rawStr = Buffer.from(
    rawBytes.buffer,
    rawBytes.byteOffset,
    rawBytes.byteLength,
  )
    .toString("utf8")
    .trim();

  if (rawStr.toLowerCase().startsWith("otpauth://")) {
    let parsed: URL;
    try {
      parsed = new URL(rawStr);
    } catch {
      throw new BrokerSafeError("VALIDATION_ERROR", "Invalid otpauth URI.");
    }
    const secretParam = parsed.searchParams.get("secret");
    if (!secretParam) {
      throw new BrokerSafeError(
        "VALIDATION_ERROR",
        "otpauth URI is missing secret parameter.",
      );
    }
    const algParam = (
      parsed.searchParams.get("algorithm") ?? "SHA1"
    ).toUpperCase();
    const algorithm: TotpAlgorithm =
      algParam === "SHA256" || algParam === "SHA512" ? algParam : "SHA1";
    const digits = Number(parsed.searchParams.get("digits") ?? "6");
    const period = Number(parsed.searchParams.get("period") ?? "30");

    return {
      keyBuffer: decodeBase32(secretParam),
      algorithm,
      digits: Number.isInteger(digits) && digits >= 6 && digits <= 8 ? digits : 6,
      period: Number.isInteger(period) && period > 0 ? period : 30,
    };
  }

  return {
    keyBuffer: decodeBase32(rawStr),
    algorithm: "SHA1",
    digits: 6,
    period: 30,
  };
}

/**
 * Generates an RFC 6238 TOTP code directly from raw secret bytes (or otpauth:// URI)
 * and scrubs the decoded key buffer before returning.
 */
export function generateTotpCode(config: TotpConfig): string {
  const parsed = parseTotpSeedBytes(config.secretBytes);
  const algorithm = config.algorithm ?? parsed.algorithm;
  const digits = config.digits ?? parsed.digits;
  const period = config.period ?? parsed.period;
  const nowMs = config.timestampMs ?? Date.now();

  const counter = Math.floor(nowMs / 1000 / period);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);

  const nodeAlg =
    algorithm === "SHA256"
      ? "sha256"
      : algorithm === "SHA512"
        ? "sha512"
        : "sha1";

  try {
    const digest = createHmac(nodeAlg, parsed.keyBuffer)
      .update(counterBuf)
      .digest();
    const offset = digest[digest.length - 1]! & 0x0f;
    const binary =
      ((digest[offset]! & 0x7f) << 24) |
      ((digest[offset + 1]! & 0xff) << 16) |
      ((digest[offset + 2]! & 0xff) << 8) |
      (digest[offset + 3]! & 0xff);

    const otp = binary % 10 ** digits;
    return String(otp).padStart(digits, "0");
  } finally {
    parsed.keyBuffer.fill(0);
    counterBuf.fill(0);
  }
}
