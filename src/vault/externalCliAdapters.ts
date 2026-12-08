import { BrokerSafeError } from "../security/errorSanitizer.js";
import type { SecretBox } from "../security/secretBox.js";
import type {
  AccountFilter,
  AccountMetadataInput,
  SafeAccountSummary,
  StoredAccountRecord,
  WritableSecretProvider,
} from "./writableSecretProvider.js";

/**
 * Adapter boundary for future Bitwarden CLI (`bw`) integration.
 * Keeps `blindkey-local` decoupled so secrets can later live in Bitwarden without changing MCP tools.
 */
export class BitwardenCliSecretProvider implements WritableSecretProvider {
  async listAccounts(_filter?: AccountFilter): Promise<SafeAccountSummary[]> {
    throw new BrokerSafeError(
      "VAULT_ERROR",
      "Bitwarden CLI (`bw`) adapter is a placeholder extension boundary.",
    );
  }
  async getAccountMetadata(_accountId: string): Promise<StoredAccountRecord | undefined> {
    throw new BrokerSafeError("VAULT_ERROR", "Bitwarden CLI adapter not configured.");
  }
  async getAccountCredentials(_accountId: string): Promise<SecretBox> {
    throw new BrokerSafeError("VAULT_ERROR", "Bitwarden CLI adapter not configured.");
  }
  async saveAccountMetadata(_metadata: AccountMetadataInput): Promise<SafeAccountSummary> {
    throw new BrokerSafeError("VAULT_ERROR", "Bitwarden CLI adapter not configured.");
  }
  async setSecretFields(
    _accountId: string,
    _fields: Readonly<Record<string, string>>,
  ): Promise<SafeAccountSummary> {
    throw new BrokerSafeError("VAULT_ERROR", "Bitwarden CLI adapter not configured.");
  }
  async deleteAccount(_accountId: string): Promise<void> {
    throw new BrokerSafeError("VAULT_ERROR", "Bitwarden CLI adapter not configured.");
  }
}

/**
 * Adapter boundary for future 1Password CLI (`op`) integration.
 */
export class OnePasswordCliSecretProvider implements WritableSecretProvider {
  async listAccounts(_filter?: AccountFilter): Promise<SafeAccountSummary[]> {
    throw new BrokerSafeError(
      "VAULT_ERROR",
      "1Password CLI (`op`) adapter is a placeholder extension boundary.",
    );
  }
  async getAccountMetadata(_accountId: string): Promise<StoredAccountRecord | undefined> {
    throw new BrokerSafeError("VAULT_ERROR", "1Password CLI adapter not configured.");
  }
  async getAccountCredentials(_accountId: string): Promise<SecretBox> {
    throw new BrokerSafeError("VAULT_ERROR", "1Password CLI adapter not configured.");
  }
  async saveAccountMetadata(_metadata: AccountMetadataInput): Promise<SafeAccountSummary> {
    throw new BrokerSafeError("VAULT_ERROR", "1Password CLI adapter not configured.");
  }
  async setSecretFields(
    _accountId: string,
    _fields: Readonly<Record<string, string>>,
  ): Promise<SafeAccountSummary> {
    throw new BrokerSafeError("VAULT_ERROR", "1Password CLI adapter not configured.");
  }
  async deleteAccount(_accountId: string): Promise<void> {
    throw new BrokerSafeError("VAULT_ERROR", "1Password CLI adapter not configured.");
  }
}
