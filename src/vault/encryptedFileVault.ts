import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  randomUUID,
} from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import * as path from "node:path";
import { assertDestructiveConfirmed } from "../policy/localPolicyGuard.js";
import { BrokerSafeError } from "../security/errorSanitizer.js";
import { SecretBoxImpl, type SecretBox } from "../security/secretBox.js";
import type { MasterKeyProvider } from "./masterKeyProvider.js";
import {
  AccountMetadataSchema,
  toSafeAccountSummary,
  type AccountFilter,
  type AccountMetadataInput,
  type SafeAccountSummary,
  type StoredAccountRecord,
  type WritableSecretProvider,
} from "./writableSecretProvider.js";

const VAULT_AAD = Buffer.from("blindkey-local:vault:v1", "utf8");
const DEFAULT_CHARS =
  "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-+=";
const ALPHANUMERIC_CHARS =
  "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

interface VaultEntryPayload {
  metadata: Omit<StoredAccountRecord, "credential_fields">;
  secrets: Record<string, string>;
}

interface VaultPlaintextPayload {
  version: "1.0";
  accounts: Record<string, VaultEntryPayload>;
}

interface VaultDiskEnvelope {
  version: "1.0";
  cipher: "aes-256-gcm";
  kdf: "dpapi" | "scrypt";
  salt_b64: string;
  iv_b64: string;
  tag_b64: string;
  ciphertext_b64: string;
}

export interface GenerateSecretOptions {
  readonly length?: number;
  readonly charset?: "strong" | "alphanumeric";
  readonly confirmDestructive?: boolean;
}

export class EncryptedFileVaultProvider implements WritableSecretProvider {
  readonly #vaultFilePath: string;
  readonly #keyProvider: MasterKeyProvider;
  #mutex: Promise<void> = Promise.resolve();

  constructor(options: {
    vaultFilePath: string;
    keyProvider: MasterKeyProvider;
  }) {
    this.#vaultFilePath = options.vaultFilePath;
    this.#keyProvider = options.keyProvider;
  }

  get vaultFilePath(): string {
    return this.#vaultFilePath;
  }

  async initialize(): Promise<void> {
    await this.#withLock(async () => {
      try {
        await readFile(this.#vaultFilePath, "utf8");
      } catch (err) {
        if (
          typeof err === "object" &&
          err !== null &&
          "code" in err &&
          (err as { code?: unknown }).code === "ENOENT"
        ) {
          const empty: VaultPlaintextPayload = {
            version: "1.0",
            accounts: {},
          };
          await this.#writeVault(empty);
          return;
        }
        throw err;
      }
    });
  }

  async listAccounts(filter?: AccountFilter): Promise<SafeAccountSummary[]> {
    return await this.#withLock(async () => {
      const vault = await this.#readVaultOrEmpty();
      const searchLower = filter?.search?.trim().toLowerCase();
      const summaries: SafeAccountSummary[] = [];

      for (const entry of Object.values(vault.accounts)) {
        const meta = entry.metadata;
        if (filter?.project && meta.project !== filter.project) {
          continue;
        }
        if (filter?.brand && meta.brand !== filter.brand) {
          continue;
        }
        if (filter?.persona && meta.persona !== filter.persona) {
          continue;
        }
        if (filter?.platform && meta.platform !== filter.platform) {
          continue;
        }
        if (
          searchLower &&
          !meta.account_id.toLowerCase().includes(searchLower) &&
          !(meta.platform ?? "").toLowerCase().includes(searchLower) &&
          !(meta.project ?? "").toLowerCase().includes(searchLower) &&
          !(meta.email ?? "").toLowerCase().includes(searchLower)
        ) {
          continue;
        }

        summaries.push(
          toSafeAccountSummary({
            ...meta,
            credential_fields: Object.keys(entry.secrets).sort(),
          }),
        );
      }

      return summaries.sort((a, b) => a.account_id.localeCompare(b.account_id));
    });
  }

  async getAccountMetadata(
    accountId: string,
  ): Promise<StoredAccountRecord | undefined> {
    return await this.#withLock(async () => {
      const vault = await this.#readVaultOrEmpty();
      const entry = vault.accounts[accountId];
      if (!entry) {
        return undefined;
      }
      return {
        ...entry.metadata,
        credential_fields: Object.keys(entry.secrets).sort(),
      };
    });
  }

  async getAccountCredentials(accountId: string): Promise<SecretBox> {
    return await this.#withLock(async () => {
      const vault = await this.#readVaultOrEmpty();
      const entry = vault.accounts[accountId];
      if (!entry) {
        throw new BrokerSafeError(
          "ACCOUNT_NOT_FOUND",
          `Account '${accountId}' was not found in local vault.`,
        );
      }
      return new SecretBoxImpl(entry.secrets);
    });
  }

  async saveAccountMetadata(
    input: AccountMetadataInput,
    options?: { confirmDestructive?: boolean },
  ): Promise<SafeAccountSummary> {
    const validated = AccountMetadataSchema.parse(input);
    return await this.#withLock(async () => {
      const vault = await this.#readVaultOrEmpty();
      const existing = vault.accounts[validated.account_id];
      const now = new Date().toISOString();

      if (existing) {
        // Require explicit confirmation only when overwriting an existing account's pinned login_url or host
        const urlChanged =
          Boolean(existing.metadata.login_url) &&
          validated.login_url !== existing.metadata.login_url;
        const sftpHostChanged =
          Boolean(existing.metadata.sftp?.host) &&
          validated.sftp?.host !== existing.metadata.sftp?.host;
        const proxyUrlChanged =
          Boolean(existing.metadata.api_proxy?.base_url) &&
          validated.api_proxy?.base_url !==
            existing.metadata.api_proxy?.base_url;

        if (urlChanged || sftpHostChanged || proxyUrlChanged) {
          assertDestructiveConfirmed(
            options?.confirmDestructive,
            `update_pinned_endpoint:${validated.account_id}`,
          );
        }
      }

      const nextEntry: VaultEntryPayload = {
        metadata: {
          ...validated,
          created_at: existing?.metadata.created_at ?? now,
          updated_at: now,
        },
        secrets: existing ? { ...existing.secrets } : {},
      };
      vault.accounts[validated.account_id] = nextEntry;
      await this.#writeVault(vault);

      return toSafeAccountSummary({
        ...nextEntry.metadata,
        credential_fields: Object.keys(nextEntry.secrets).sort(),
      });
    });
  }

  async setSecretFields(
    accountId: string,
    fields: Readonly<Record<string, string>>,
    options?: { confirmDestructive?: boolean },
  ): Promise<SafeAccountSummary> {
    return await this.#withLock(async () => {
      const vault = await this.#readVaultOrEmpty();
      const entry = vault.accounts[accountId];
      if (!entry) {
        throw new BrokerSafeError(
          "ACCOUNT_NOT_FOUND",
          `Account '${accountId}' was not found in local vault.`,
        );
      }

      const overwriting = Object.keys(fields).some(
        (k) => typeof entry.secrets[k] === "string" && entry.secrets[k]!.length > 0,
      );
      if (overwriting) {
        assertDestructiveConfirmed(
          options?.confirmDestructive,
          `overwrite_secret:${accountId}`,
        );
      }

      for (const [k, v] of Object.entries(fields)) {
        if (!k || typeof v !== "string" || v.length === 0) {
          throw new BrokerSafeError(
            "VALIDATION_ERROR",
            "Secret field names and values must be non-empty strings.",
          );
        }
        entry.secrets[k] = v;
      }

      entry.metadata = {
        ...entry.metadata,
        updated_at: new Date().toISOString(),
      };

      await this.#writeVault(vault);
      return toSafeAccountSummary({
        ...entry.metadata,
        credential_fields: Object.keys(entry.secrets).sort(),
      });
    });
  }

  async generateAndSaveSecret(
    accountId: string,
    field: string,
    options: GenerateSecretOptions = {},
  ): Promise<{ summary: SafeAccountSummary; length: number }> {
    const length = options.length ?? 32;
    if (!Number.isInteger(length) || length < 12 || length > 128) {
      throw new BrokerSafeError(
        "VALIDATION_ERROR",
        "Generated secret length must be between 12 and 128.",
      );
    }

    const alphabet =
      options.charset === "alphanumeric" ? ALPHANUMERIC_CHARS : DEFAULT_CHARS;
    const generated = generateUnbiasedSecret(length, alphabet);

    const summary = await this.setSecretFields(
      accountId,
      { [field]: generated },
      { confirmDestructive: options.confirmDestructive },
    );

    return { summary, length };
  }

  async deleteAccount(
    accountId: string,
    options?: { confirmDestructive?: boolean },
  ): Promise<void> {
    assertDestructiveConfirmed(
      options?.confirmDestructive,
      `delete_account:${accountId}`,
    );

    await this.#withLock(async () => {
      const vault = await this.#readVaultOrEmpty();
      if (!vault.accounts[accountId]) {
        throw new BrokerSafeError(
          "ACCOUNT_NOT_FOUND",
          `Account '${accountId}' was not found in local vault.`,
        );
      }
      delete vault.accounts[accountId];
      await this.#writeVault(vault);
    });
  }

  async #withLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.#mutex;
    let release!: () => void;
    this.#mutex = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  async #readVaultOrEmpty(): Promise<VaultPlaintextPayload> {
    let rawFile: string;
    try {
      rawFile = await readFile(this.#vaultFilePath, "utf8");
    } catch (err) {
      if (
        typeof err === "object" &&
        err !== null &&
        "code" in err &&
        (err as { code?: unknown }).code === "ENOENT"
      ) {
        return { version: "1.0", accounts: {} };
      }
      throw new BrokerSafeError(
        "VAULT_ERROR",
        "Failed to read encrypted local vault file.",
      );
    }

    let envelope: VaultDiskEnvelope;
    try {
      envelope = JSON.parse(rawFile) as VaultDiskEnvelope;
      if (
        envelope.version !== "1.0" ||
        envelope.cipher !== "aes-256-gcm" ||
        !envelope.salt_b64 ||
        !envelope.iv_b64 ||
        !envelope.tag_b64 ||
        !envelope.ciphertext_b64
      ) {
        throw new Error("Malformed envelope");
      }
    } catch {
      throw new BrokerSafeError(
        "VAULT_ERROR",
        "Encrypted local vault file is corrupted or invalid.",
      );
    }

    const salt = Buffer.from(envelope.salt_b64, "base64");
    const iv = Buffer.from(envelope.iv_b64, "base64");
    const tag = Buffer.from(envelope.tag_b64, "base64");
    const ciphertext = Buffer.from(envelope.ciphertext_b64, "base64");

    const key = await this.#keyProvider.getMasterKey(salt);
    let plaintextBuf: Buffer | undefined;
    try {
      const decipher = createDecipheriv("aes-256-gcm", key, iv);
      decipher.setAAD(VAULT_AAD);
      decipher.setAuthTag(tag);
      plaintextBuf = Buffer.concat([
        decipher.update(ciphertext),
        decipher.final(),
      ]);
      const parsed = JSON.parse(
        plaintextBuf.toString("utf8"),
      ) as VaultPlaintextPayload;
      if (!parsed || parsed.version !== "1.0" || !parsed.accounts) {
        throw new Error("Malformed payload");
      }
      return parsed;
    } catch {
      throw new BrokerSafeError(
        "VAULT_ERROR",
        "Failed to decrypt local vault (invalid master key or tampered ciphertext).",
      );
    } finally {
      key.fill(0);
      plaintextBuf?.fill(0);
    }
  }

  async #writeVault(payload: VaultPlaintextPayload): Promise<void> {
    await mkdir(path.dirname(this.#vaultFilePath), {
      recursive: true,
      mode: 0o700,
    });

    const salt = randomBytes(32);
    const iv = randomBytes(12);
    const key = await this.#keyProvider.getMasterKey(salt);
    const plaintextBuf = Buffer.from(JSON.stringify(payload), "utf8");

    try {
      const cipher = createCipheriv("aes-256-gcm", key, iv);
      cipher.setAAD(VAULT_AAD);
      const encrypted = Buffer.concat([
        cipher.update(plaintextBuf),
        cipher.final(),
      ]);
      const tag = cipher.getAuthTag();

      const envelope: VaultDiskEnvelope = {
        version: "1.0",
        cipher: "aes-256-gcm",
        kdf: this.#keyProvider.mode,
        salt_b64: salt.toString("base64"),
        iv_b64: iv.toString("base64"),
        tag_b64: tag.toString("base64"),
        ciphertext_b64: encrypted.toString("base64"),
      };

      const tmpPath = `${this.#vaultFilePath}.tmp.${randomUUID()}`;
      await writeFile(tmpPath, JSON.stringify(envelope, null, 2), {
        encoding: "utf8",
        mode: 0o600,
      });
      await rename(tmpPath, this.#vaultFilePath);
    } finally {
      key.fill(0);
      plaintextBuf.fill(0);
    }
  }
}

function generateUnbiasedSecret(length: number, alphabet: string): string {
  const maxValidByte = Math.floor(256 / alphabet.length) * alphabet.length;
  const chars: string[] = [];
  while (chars.length < length) {
    const buf = randomBytes(length * 2);
    for (const byte of buf) {
      if (byte < maxValidByte) {
        chars.push(alphabet[byte % alphabet.length]!);
        if (chars.length === length) {
          break;
        }
      }
    }
    buf.fill(0);
  }
  return chars.join("");
}
