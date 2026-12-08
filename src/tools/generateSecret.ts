import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { LocalActivityLog } from "../audit/localActivityLog.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import type { EncryptedFileVaultProvider } from "../vault/encryptedFileVault.js";
import { AccountIdSchema } from "../vault/writableSecretProvider.js";

export const GenerateSecretInputSchema = z
  .object({
    account_id: AccountIdSchema,
    field: z
      .string()
      .min(1)
      .max(64)
      .regex(/^[a-z][a-z0-9_]*$/)
      .default("password"),
    length: z.number().int().min(12).max(128).default(32),
    charset: z.enum(["strong", "alphanumeric"]).default("strong"),
    confirm_destructive: z.boolean().optional(),
  })
  .strict();

export const GenerateSecretOutputSchema = z.object({
  account_id: z.string(),
  stored_field: z.string(),
  length: z.number().int(),
  credential_fields: z.array(z.string()),
  updated_at: z.string(),
});

export function registerGenerateSecretTool(
  server: McpServer,
  deps: { vault: EncryptedFileVaultProvider; activityLog: LocalActivityLog },
): void {
  server.registerTool(
    "generate_secret",
    {
      title: "Generate and Store High-Entropy Secret",
      description:
        "Generates a cryptographically random password or token directly inside the local encrypted vault without ever returning the plaintext secret to the LLM.",
      inputSchema: GenerateSecretInputSchema,
      outputSchema: GenerateSecretOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const result = await deps.vault.generateAndSaveSecret(
          args.account_id,
          args.field,
          {
            length: args.length,
            charset: args.charset,
            confirmDestructive: args.confirm_destructive,
          },
        );
        await deps.activityLog.record({
          action: "generate_secret",
          account_id: args.account_id,
          status: "SUCCESS",
          metadata: { field: args.field, length: result.length },
        });

        const payload = {
          account_id: result.summary.account_id,
          stored_field: args.field,
          length: result.length,
          credential_fields: [...result.summary.credential_fields],
          updated_at: result.summary.updated_at,
        };
        return {
          content: [{ type: "text", text: JSON.stringify(payload) }],
          structuredContent: payload,
        };
      } catch (err) {
        const safe = sanitizeError(err);
        await deps.activityLog.record({
          action: "generate_secret",
          account_id: args.account_id,
          status: "FAILED",
          detail: safe.errorCode,
        });
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error_code: safe.errorCode,
                message: safe.safeMessage,
              }),
            },
          ],
        };
      }
    },
  );
}
