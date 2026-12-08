import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { LocalActivityLog } from "../audit/localActivityLog.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import type { WritableSecretProvider } from "../vault/writableSecretProvider.js";

export const ListAccountsInputSchema = z
  .object({
    project: z.string().min(1).max(64).optional(),
    brand: z.string().min(1).max(64).optional(),
    persona: z.string().min(1).max(64).optional(),
    platform: z.string().min(1).max(64).optional(),
    search: z.string().min(1).max(100).optional(),
  })
  .strict();

export const ListAccountsOutputSchema = z.object({
  accounts: z.array(
    z.object({
      account_id: z.string(),
      project: z.string().optional(),
      brand: z.string().optional(),
      persona: z.string().optional(),
      platform: z.string().optional(),
      email: z.string().optional(),
      username: z.string().optional(),
      login_url: z.string().optional(),
      capabilities: z.object({
        browser_login: z.boolean(),
        api_proxy: z.boolean(),
        sftp: z.boolean(),
        imap: z.boolean(),
      }),
      credential_fields: z.array(z.string()),
      updated_at: z.string(),
    }),
  ),
});

export function registerListAccountsTool(
  server: McpServer,
  deps: { vault: WritableSecretProvider; activityLog: LocalActivityLog },
): void {
  server.registerTool(
    "list_accounts",
    {
      title: "List Encrypted Vault Accounts (Metadata Only)",
      description:
        "Lists accounts stored in the local encrypted vault filtered by project, brand, persona, or platform. Never returns passwords, API keys, or TOTP seeds.",
      inputSchema: ListAccountsInputSchema,
      outputSchema: ListAccountsOutputSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const accounts = await deps.vault.listAccounts(args);
        await deps.activityLog.record({
          action: "list_accounts",
          account_id: "*",
          status: "SUCCESS",
          metadata: { count: accounts.length },
        });
        const payload = { accounts };
        return {
          content: [{ type: "text", text: JSON.stringify(payload) }],
          structuredContent: payload,
        };
      } catch (err) {
        const safe = sanitizeError(err);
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
