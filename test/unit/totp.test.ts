import { describe, expect, it } from "vitest";
import { generateTotpCode } from "../../src/browser/totp.js";

describe("RFC 6238 TOTP Generator", () => {
  // Official RFC 6238 Appendix B ASCII secrets
  // Base32("12345678901234567890") = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
  const sha1Base32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  // Base32("12345678901234567890123456789012")
  const sha256Base32 =
    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====";
  // Base32("1234567890123456789012345678901234567890123456789012345678901234")
  const sha512Base32 =
    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=";

  it("matches official RFC 6238 Appendix B test vectors", () => {
    // T = 59s -> 8 digits
    expect(
      generateTotpCode({
        secretBytes: Buffer.from(sha1Base32, "utf8"),
        algorithm: "SHA1",
        digits: 8,
        timestampMs: 59_000,
      }),
    ).toBe("94287082");

    expect(
      generateTotpCode({
        secretBytes: Buffer.from(sha256Base32, "utf8"),
        algorithm: "SHA256",
        digits: 8,
        timestampMs: 59_000,
      }),
    ).toBe("46119246");

    expect(
      generateTotpCode({
        secretBytes: Buffer.from(sha512Base32, "utf8"),
        algorithm: "SHA512",
        digits: 8,
        timestampMs: 59_000,
      }),
    ).toBe("90693936");

    // T = 1111111109s
    expect(
      generateTotpCode({
        secretBytes: Buffer.from(sha1Base32, "utf8"),
        algorithm: "SHA1",
        digits: 8,
        timestampMs: 1111111109_000,
      }),
    ).toBe("07081804");
  });

  it("parses otpauth:// URIs and spaces/lowercase in Base32 seeds", () => {
    const uri = `otpauth://totp/Blindkey:test?secret=${sha256Base32}&algorithm=SHA256&digits=8&period=30`;
    expect(
      generateTotpCode({
        secretBytes: Buffer.from(uri, "utf8"),
        timestampMs: 59_000,
      }),
    ).toBe("46119246");

    expect(
      generateTotpCode({
        secretBytes: Buffer.from("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", "utf8"),
        digits: 8,
        timestampMs: 59_000,
      }),
    ).toBe("94287082");
  });
});
