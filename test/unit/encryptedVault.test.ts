import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { BrokerSafeError } from "../../src/security/errorSanitizer.js";
import { EncryptedFileVaultProvider } from "../../src/vault/encryptedFileVault.js";
import {
  PassphraseMasterKeyProvider,
  WindowsDpapiMasterKeyProvider,
} from "../../src/vault/masterKeyProvider.js";

describe("EncryptedFileVaultProvider & MasterKeyProviders", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (tempDirs.length > 0) {
      await rm(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  async function makeTempDir(): Promise<string> {
    const dir = await mkdtemp(path.join(os.tmpdir(), "blindkey-local-vault-"));
    tempDirs.push(dir);
    return dir;
  }

  it("encrypts accounts with AES-256-GCM, persists across reloads, and filters metadata without exposing secrets", async () => {
    const dir = await makeTempDir();
    const vaultPath = path.join(dir, "vault.enc");
    const keyProvider = new PassphraseMasterKeyProvider("my-strong-test-passphrase");
    const vault = new EncryptedFileVaultProvider({
      vaultFilePath: vaultPath,
      keyProvider,
    });

    await vault.initialize();
    await vault.saveAccountMetadata({
      account_id: "brand-x-social",
      project: "brand-x",
      brand: "BrandX",
      persona: "marketing",
      platform: "github",
      email: "social@brandx.example",
      username: "brandx_bot",
      login_url: "https://github.com/login",
    });

    const canarySecret = "ULTRA_SECRET_CANARY_PW_12345";
    const canaryTotp = "JBSWY3DPEHPK3PXP";
    await vault.setSecretFields("brand-x-social", {
      password: canarySecret,
      totp_secret: canaryTotp,
    });

    // Disk file must be encrypted (zero plaintext)
    const rawDisk = await readFile(vaultPath, "utf8");
    expect(rawDisk).not.toContain(canarySecret);
    expect(rawDisk).not.toContain(canaryTotp);
    expect(rawDisk).toContain('"cipher": "aes-256-gcm"');

    // Reload from disk with same passphrase
    const reloaded = new EncryptedFileVaultProvider({
      vaultFilePath: vaultPath,
      keyProvider: new PassphraseMasterKeyProvider("my-strong-test-passphrase"),
    });
    const list = await reloaded.listAccounts({ project: "brand-x" });
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({
      account_id: "brand-x-social",
      project: "brand-x",
      credential_fields: ["password", "totp_secret"],
      capabilities: {
        browser_login: true,
        api_proxy: false,
        sftp: false,
        imap: false,
      },
    });
    expect(JSON.stringify(list)).not.toContain(canarySecret);

    const box = await reloaded.getAccountCredentials("brand-x-social");
    await box.withSecretBytes((s) => {
      expect(Buffer.from(s.password!).toString("utf8")).toBe(canarySecret);
    });
    box.scrub();
  });

  it("fails closed on wrong passphrase or tampered ciphertext", async () => {
    const dir = await makeTempDir();
    const vaultPath = path.join(dir, "vault.enc");
    const vault = new EncryptedFileVaultProvider({
      vaultFilePath: vaultPath,
      keyProvider: new PassphraseMasterKeyProvider("correct-passphrase-123"),
    });
    await vault.saveAccountMetadata({ account_id: "acc-1" });
    await vault.setSecretFields("acc-1", { api_key: "secret-abc" });

    const wrongKeyVault = new EncryptedFileVaultProvider({
      vaultFilePath: vaultPath,
      keyProvider: new PassphraseMasterKeyProvider("wrong-passphrase-999"),
    });
    await expect(wrongKeyVault.listAccounts()).rejects.toThrow(BrokerSafeError);

    // Tamper ciphertext byte
    const envelope = JSON.parse(await readFile(vaultPath, "utf8")) as {
      ciphertext_b64: string;
    };
    const ct = Buffer.from(envelope.ciphertext_b64, "base64");
    ct[0] = ct[0]! ^ 0xff;
    envelope.ciphertext_b64 = ct.toString("base64");
    await writeFile(vaultPath, JSON.stringify(envelope), "utf8");

    await expect(vault.listAccounts()).rejects.toThrow(BrokerSafeError);
  });

  it("generates high-entropy secrets in-process and requires confirm_destructive to overwrite", async () => {
    const dir = await makeTempDir();
    const vault = new EncryptedFileVaultProvider({
      vaultFilePath: path.join(dir, "vault.enc"),
      keyProvider: new PassphraseMasterKeyProvider("passphrase-for-gen-test"),
    });
    await vault.saveAccountMetadata({ account_id: "gen-acc" });

    const first = await vault.generateAndSaveSecret("gen-acc", "api_key", {
      length: 36,
    });
    expect(first.length).toBe(36);
    expect(first.summary.credential_fields).toEqual(["api_key"]);

    // Overwriting existing secret field without confirm_destructive fails
    await expect(
      vault.generateAndSaveSecret("gen-acc", "api_key", { length: 36 }),
    ).rejects.toThrow(/confirm_destructive/i);

    const second = await vault.generateAndSaveSecret("gen-acc", "api_key", {
      length: 40,
      confirmDestructive: true,
    });
    expect(second.length).toBe(40);
  });

  it.skipIf(process.platform !== "win32")(
    "unlocks vault transparently using Windows DPAPI master key",
    async () => {
      const dir = await makeTempDir();
      const vaultPath = path.join(dir, "vault.enc");
      const dpapiProvider = new WindowsDpapiMasterKeyProvider(dir);

      const v1 = new EncryptedFileVaultProvider({
        vaultFilePath: vaultPath,
        keyProvider: dpapiProvider,
      });
      await v1.saveAccountMetadata({ account_id: "dpapi-acc" });
      await v1.setSecretFields("dpapi-acc", { password: "DPAPI_CANARY_PASSWORD" });

      const v2 = new EncryptedFileVaultProvider({
        vaultFilePath: vaultPath,
        keyProvider: new WindowsDpapiMasterKeyProvider(dir),
      });
      const box = await v2.getAccountCredentials("dpapi-acc");
      await box.withSecretBytes((s) => {
        expect(Buffer.from(s.password!).toString("utf8")).toBe(
          "DPAPI_CANARY_PASSWORD",
        );
      });
      box.scrub();
    },
  );
});
