import { spawnSync } from "node:child_process";
import { randomBytes, scryptSync } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import * as path from "node:path";
import { BrokerSafeError } from "../security/errorSanitizer.js";

export interface MasterKeyProvider {
  readonly mode: "dpapi" | "scrypt";
  getMasterKey(salt: Buffer): Promise<Buffer>;
}

export class PassphraseMasterKeyProvider implements MasterKeyProvider {
  readonly mode = "scrypt" as const;
  readonly #passphraseBuf: Buffer;

  constructor(passphrase: string) {
    if (!passphrase || passphrase.length < 8) {
      throw new BrokerSafeError(
        "VAULT_ERROR",
        "Master passphrase must be at least 8 characters.",
      );
    }
    this.#passphraseBuf = Buffer.from(passphrase, "utf8");
  }

  async getMasterKey(salt: Buffer): Promise<Buffer> {
    return scryptSync(this.#passphraseBuf, salt, 32, {
      N: 32768,
      r: 8,
      p: 1,
      maxmem: 64 * 1024 * 1024,
    });
  }

  scrub(): void {
    this.#passphraseBuf.fill(0);
  }
}

/**
 * Windows DPAPI (CurrentUser) master-key wrapper.
 * Stores a randomly generated 32-byte master key sealed with Windows DPAPI in `<homeDir>/master.dpapi`.
 * Secret bytes are piped strictly via stdin to PowerShell (never via command-line arguments).
 */
export class WindowsDpapiMasterKeyProvider implements MasterKeyProvider {
  readonly mode = "dpapi" as const;
  readonly #keyFilePath: string;

  constructor(homeDir: string) {
    this.#keyFilePath = path.join(homeDir, "master.dpapi");
  }

  async getMasterKey(_salt: Buffer): Promise<Buffer> {
    if (process.platform !== "win32") {
      throw new BrokerSafeError(
        "VAULT_ERROR",
        "Windows DPAPI master key provider is only available on Windows.",
      );
    }

    try {
      const protectedB64 = (await readFile(this.#keyFilePath, "utf8")).trim();
      const rawB64 = this.#runDpapi("unprotect", protectedB64);
      const keyBuf = Buffer.from(rawB64, "base64");
      if (keyBuf.byteLength !== 32) {
        keyBuf.fill(0);
        throw new BrokerSafeError(
          "VAULT_ERROR",
          "Stored DPAPI master key has invalid length.",
        );
      }
      return keyBuf;
    } catch (err) {
      if (
        typeof err === "object" &&
        err !== null &&
        "code" in err &&
        (err as { code?: unknown }).code === "ENOENT"
      ) {
        return await this.#createAndPersistKey();
      }
      if (err instanceof BrokerSafeError) {
        throw err;
      }
      throw new BrokerSafeError(
        "VAULT_ERROR",
        "Failed to unlock DPAPI-protected vault master key.",
      );
    }
  }

  async #createAndPersistKey(): Promise<Buffer> {
    await mkdir(path.dirname(this.#keyFilePath), { recursive: true, mode: 0o700 });
    const rawKey = randomBytes(32);
    const rawB64 = rawKey.toString("base64");
    const protectedB64 = this.#runDpapi("protect", rawB64);
    await writeFile(this.#keyFilePath, `${protectedB64}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    return rawKey;
  }

  #runDpapi(mode: "protect" | "unprotect", stdinBase64: string): string {
    const script =
      mode === "protect"
        ? [
            "$ErrorActionPreference = 'Stop'",
            "Add-Type -AssemblyName System.Security",
            "$in = [Console]::In.ReadToEnd().Trim()",
            "$bytes = [Convert]::FromBase64String($in)",
            "$enc = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)",
            "[Console]::Out.Write([Convert]::ToBase64String($enc))",
          ].join("; ")
        : [
            "$ErrorActionPreference = 'Stop'",
            "Add-Type -AssemblyName System.Security",
            "$in = [Console]::In.ReadToEnd().Trim()",
            "$bytes = [Convert]::FromBase64String($in)",
            "$dec = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)",
            "[Console]::Out.Write([Convert]::ToBase64String($dec))",
          ].join("; ");

    const res = spawnSync(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", script],
      {
        input: stdinBase64,
        encoding: "utf8",
        windowsHide: true,
        timeout: 10_000,
      },
    );

    if (res.status !== 0 || !res.stdout) {
      throw new BrokerSafeError(
        "VAULT_ERROR",
        "Windows DPAPI protection operation failed.",
      );
    }
    return res.stdout.trim();
  }
}

export function createDefaultMasterKeyProvider(
  homeDir: string,
  env: NodeJS.ProcessEnv = process.env,
): MasterKeyProvider {
  const passphrase = env.BLINDKEY_MASTER_PASSPHRASE;
  if (passphrase && passphrase.length > 0) {
    return new PassphraseMasterKeyProvider(passphrase);
  }
  if (process.platform === "win32") {
    return new WindowsDpapiMasterKeyProvider(homeDir);
  }
  throw new BrokerSafeError(
    "VAULT_ERROR",
    "Set BLINDKEY_MASTER_PASSPHRASE to unlock the encrypted local vault on non-Windows hosts.",
  );
}
