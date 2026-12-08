import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { BrowserSessionManager } from "../browser/sessionManager.js";
import { sanitizeError } from "../security/errorSanitizer.js";

export const CloseAuthSessionInputSchema = z
  .object({
    session_id: z.string().min(4).max(128),
  })
  .strict();

export const CloseAuthSessionOutputSchema = z.object({
  closed: z.boolean(),
  account_id: z.string(),
});

export function registerCloseAuthSessionTool(
  server: McpServer,
  deps: { browserManager: BrowserSessionManager },
): void {
  server.registerTool(
    "close_authenticated_session",
    {
      title: "Close Authenticated Browser Session",
      description: "Closes an active Playwright browser session opened by open_authenticated_session.",
      inputSchema: CloseAuthSessionInputSchema,
      outputSchema: CloseAuthSessionOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const result = await deps.browserManager.closeSession(args.session_id);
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
