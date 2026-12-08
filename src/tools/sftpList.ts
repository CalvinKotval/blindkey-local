import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { SftpExecutor } from "../executors/sftpExecutor.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import { AccountIdSchema } from "../vault/writableSecretProvider.js";

export const SftpListInputSchema = z
  .object({
    account_id: AccountIdSchema,
    remote_path: z.string().max(256).optional(),
  })
  .strict();

export const SftpListOutputSchema = z.object({
  account_id: z.string(),
  remote_dir: z.string(),
  entries: z.array(
    z.object({
      name: z.string(),
      type: z.enum(["file", "directory", "symlink", "other"]),
      size: z.number(),
      modified_at: z.string().optional(),
    }),
  ),
});

export function registerSftpListTool(
  server: McpServer,
  deps: { sftpExecutor: SftpExecutor },
): void {
  server.registerTool(
    "sftp_list",
    {
      title: "List Remote Directory via Secretless SFTP/FTPS",
      description:
        "Lists files in a remote SFTP/FTPS directory under the account's configured base_remote_dir without exposing credentials.",
      inputSchema: SftpListInputSchema,
      outputSchema: SftpListOutputSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) => {
      try {
        const result = await deps.sftpExecutor.list({
          accountId: args.account_id,
          remotePath: args.remote_path,
        });
        return {
          content: [{ type: "text", text: JSON.stringify(result) }],
          structuredContent: result,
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
