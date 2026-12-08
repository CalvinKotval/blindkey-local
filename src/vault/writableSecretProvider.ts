import { z } from "zod";
import type { SecretBox } from "../security/secretBox.js";

export const AccountIdSchema = z
  .string()
  .min(2)
  .max(64)
  .regex(/^[a-z0-9][a-z0-9._-]*$/);

export const LoginRecipeSchema = z
  .object({
    username_selector: z.string().min(1).max(200).optional(),
    password_selector: z.string().min(1).max(200).optional(),
    totp_selector: z.string().min(1).max(200).optional(),
    submit_selector: z.string().min(1).max(200).optional(),
    next_selector: z.string().min(1).max(200).optional(),
    logged_in_selector: z.string().min(1).max(200).optional(),
    logged_in_url_prefix: z.string().min(1).max(300).optional(),
  })
  .strict();

export const ProxyAuthInjectionSchema = z.discriminatedUnion("type", [
  z
    .object({
      type: z.literal("bearer"),
      field: z.string().min(1).max(64),
    })
    .strict(),
  z
    .object({
      type: z.literal("header"),
      header_name: z
        .string()
        .min(1)
        .max(64)
        .regex(/^[A-Za-z0-9-]+$/),
      field: z.string().min(1).max(64),
    })
    .strict(),
  z
    .object({
      type: z.literal("basic"),
      username_field: z.string().min(1).max(64),
      password_field: z.string().min(1).max(64),
    })
    .strict(),
]);

export const LocalProxyTargetConfigSchema = z
  .object({
    base_url: z.string().url().max(300),
    auth_injection: ProxyAuthInjectionSchema,
    allowed_methods: z
      .array(z.enum(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]))
      .min(1),
    allowed_path_prefixes: z
      .array(z.string().regex(/^\/[A-Za-z0-9/_.-]*$/))
      .min(1),
    max_ttl_seconds: z.number().int().min(10).max(600).optional(),
  })
  .strict();

export const SftpTargetConfigSchema = z
  .object({
    protocol: z.enum(["sftp", "ftps"]),
    host: z.string().min(1).max(253),
    port: z.number().int().min(1).max(65535),
    base_remote_dir: z
      .string()
      .min(1)
      .max(256)
      .refine((p) => p.startsWith("/") && !p.includes(".."), {
        message: "base_remote_dir must start with '/' without '..'",
      }),
    tls_verify: z.literal(true).optional(),
  })
  .strict();

export const ImapTargetConfigSchema = z
  .object({
    host: z.string().min(1).max(253),
    port: z.number().int().min(1).max(65535),
    tls: z.literal(true),
    default_mailbox: z.string().min(1).max(64).optional(),
  })
  .strict();

export const AccountMetadataSchema = z
  .object({
    account_id: AccountIdSchema,
    project: z.string().min(1).max(64).optional(),
    brand: z.string().min(1).max(64).optional(),
    persona: z.string().min(1).max(64).optional(),
    platform: z.string().min(1).max(64).optional(),
    email: z.string().email().max(160).optional(),
    username: z.string().min(1).max(160).optional(),
    login_url: z.string().url().max(400).optional(),
    notes: z.string().max(400).optional(),
    login_recipe: LoginRecipeSchema.optional(),
    api_proxy: LocalProxyTargetConfigSchema.optional(),
    sftp: SftpTargetConfigSchema.optional(),
    imap: ImapTargetConfigSchema.optional(),
  })
  .strict();

export type LoginRecipe = z.infer<typeof LoginRecipeSchema>;
export type ProxyAuthInjection = z.infer<typeof ProxyAuthInjectionSchema>;
export type LocalProxyTargetConfig = z.infer<typeof LocalProxyTargetConfigSchema>;
export type SftpTargetConfig = z.infer<typeof SftpTargetConfigSchema>;
export type ImapTargetConfig = z.infer<typeof ImapTargetConfigSchema>;
export type AccountMetadataInput = z.infer<typeof AccountMetadataSchema>;

export interface StoredAccountRecord extends AccountMetadataInput {
  readonly created_at: string;
  readonly updated_at: string;
  readonly credential_fields: readonly string[];
}

export interface SafeAccountSummary {
  readonly account_id: string;
  readonly project?: string;
  readonly brand?: string;
  readonly persona?: string;
  readonly platform?: string;
  readonly email?: string;
  readonly username?: string;
  readonly login_url?: string;
  readonly capabilities: {
    readonly browser_login: boolean;
    readonly api_proxy: boolean;
    readonly sftp: boolean;
    readonly imap: boolean;
  };
  readonly credential_fields: readonly string[];
  readonly updated_at: string;
}

export interface AccountFilter {
  readonly project?: string;
  readonly brand?: string;
  readonly persona?: string;
  readonly platform?: string;
  readonly search?: string;
}

export function toSafeAccountSummary(
  record: StoredAccountRecord,
): SafeAccountSummary {
  return {
    account_id: record.account_id,
    ...(record.project ? { project: record.project } : {}),
    ...(record.brand ? { brand: record.brand } : {}),
    ...(record.persona ? { persona: record.persona } : {}),
    ...(record.platform ? { platform: record.platform } : {}),
    ...(record.email ? { email: record.email } : {}),
    ...(record.username ? { username: record.username } : {}),
    ...(record.login_url ? { login_url: record.login_url } : {}),
    capabilities: {
      browser_login: Boolean(record.login_url),
      api_proxy: Boolean(record.api_proxy),
      sftp: Boolean(record.sftp),
      imap: Boolean(record.imap),
    },
    credential_fields: [...record.credential_fields],
    updated_at: record.updated_at,
  };
}

export interface WritableSecretProvider {
  listAccounts(filter?: AccountFilter): Promise<SafeAccountSummary[]>;
  getAccountMetadata(accountId: string): Promise<StoredAccountRecord | undefined>;
  getAccountCredentials(accountId: string): Promise<SecretBox>;
  saveAccountMetadata(
    metadata: AccountMetadataInput,
    options?: { confirmDestructive?: boolean },
  ): Promise<SafeAccountSummary>;
  setSecretFields(
    accountId: string,
    fields: Readonly<Record<string, string>>,
    options?: { confirmDestructive?: boolean },
  ): Promise<SafeAccountSummary>;
  deleteAccount(
    accountId: string,
    options?: { confirmDestructive?: boolean },
  ): Promise<void>;
}
