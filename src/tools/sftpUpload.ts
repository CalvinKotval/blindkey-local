import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { SftpExecutor } from "../executors/sftpExecutor.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import { AccountIdSchema } from "../vault/writableSecretProvider.js";

export const SftpUploadInputSchema = z
  .object({
    account_id: AccountIdSchema,
    local_path: z.string().min(1).max(400),
    remote_path: z.string().min(1).max(256),
    overwrite: z.boolean().optional(),
    confirm_destructive: z.boolean().optional(),
  })
  .strict();

export const SftpUploadOutputSchema = z.object({
  account_id: z.string(),
  remote_path: z.string(),
  uploaded: z.literal(true),
});

export function registerSftpUploadTool(
  server: McpServer,
  deps: { sftpExecutor: SftpExecutor },
): void {
  server.registerTool(
    "sftp_upload",
    {
      title: "Upload Workspace File via Secretless SFTP/FTPS",
      description:
        "Uploads a local file from within allowed workspace roots to a remote SFTP/FTPS path. Requires confirm_destructive: true if overwriting an existing remote file.",
      inputSchema: SftpUploadInputSchema,
      outputSchema: SftpUploadOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) => {
      try {
        const result = await deps.sftpExecutor.upload({
          accountId: args.account_id,
          localPath: args.local_path,
          remotePath: args.remote_path,
          overwrite: args.overwrite,
          confirmDestructive: args.confirm_destructive,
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
