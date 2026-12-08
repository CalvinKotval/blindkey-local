import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { LocalActivityLog } from "../audit/localActivityLog.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import {
  AccountMetadataSchema,
  type WritableSecretProvider,
} from "../vault/writableSecretProvider.js";

export const SaveAccountInputSchema = AccountMetadataSchema.extend({
  secret_fields: z.record(z.string().min(1).max(64), z.string().min(1)).optional(),
  confirm_destructive: z.boolean().optional(),
}).strict();

export const SaveAccountOutputSchema = z.object({
  account_id: z.string(),
  credential_fields: z.array(z.string()),
  capabilities: z.object({
    browser_login: z.boolean(),
    api_proxy: z.boolean(),
    sftp: z.boolean(),
    imap: z.boolean(),
  }),
  updated_at: z.string(),
});

export function registerSaveAccountTool(
  server: McpServer,
  deps: { vault: WritableSecretProvider; activityLog: LocalActivityLog },
): void {
  server.registerTool(
    "save_account",
    {
      title: "Save or Update Account Metadata in Encrypted Vault",
      description:
        "Creates or updates an account entry (project, brand, persona, login_url, proxy/SFTP/IMAP config) in the local encrypted vault. For pre-existing passwords, prefer `blindkey-local cli add <account_id>` so secrets never enter chat history.",
      inputSchema: SaveAccountInputSchema,
      outputSchema: SaveAccountOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async (args) => {
      const { secret_fields, confirm_destructive, ...metadata } = args;
      try {
        let summary = await deps.vault.saveAccountMetadata(metadata, {
          confirmDestructive: confirm_destructive,
        });
        if (secret_fields && Object.keys(secret_fields).length > 0) {
          summary = await deps.vault.setSecretFields(
            metadata.account_id,
            secret_fields,
            { confirmDestructive: confirm_destructive },
          );
        }

        await deps.activityLog.record({
          action: "save_account",
          account_id: metadata.account_id,
          status: "SUCCESS",
          metadata: {
            fields_count: summary.credential_fields.length,
          },
        });

        const payload = {
          account_id: summary.account_id,
          credential_fields: [...summary.credential_fields],
          capabilities: summary.capabilities,
          updated_at: summary.updated_at,
        };
        return {
          content: [{ type: "text", text: JSON.stringify(payload) }],
          structuredContent: payload,
        };
      } catch (err) {
        const safe = sanitizeError(err);
        await deps.activityLog.record({
          action: "save_account",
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
