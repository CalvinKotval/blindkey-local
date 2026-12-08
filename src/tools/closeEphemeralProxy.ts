import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { EphemeralProxyManager } from "../proxy/ephemeralProxyManager.js";
import { sanitizeError } from "../security/errorSanitizer.js";

export const CloseEphemeralProxyInputSchema = z
  .object({
    proxy_id: z.string().min(4).max(128),
  })
  .strict();

export const CloseEphemeralProxyOutputSchema = z.object({
  proxy_id: z.string(),
  status: z.literal("CLOSED"),
  account_id: z.string(),
  request_count: z.number().int().nonnegative(),
  blocked_request_count: z.number().int().nonnegative(),
});

export function registerCloseEphemeralProxyTool(
  server: McpServer,
  deps: { proxyManager: EphemeralProxyManager },
): void {
  server.registerTool(
    "close_ephemeral_proxy",
    {
      title: "Close Ephemeral Local Proxy",
      description:
        "Tears down an active ephemeral local proxy session and scrubs its SecretBox memory.",
      inputSchema: CloseEphemeralProxyInputSchema,
      outputSchema: CloseEphemeralProxyOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const result = await deps.proxyManager.closeSession(
          args.proxy_id,
          "EXPLICIT_CLOSE",
        );
        const payload = { ...result };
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
