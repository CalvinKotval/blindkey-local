import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { EphemeralProxyManager } from "../proxy/ephemeralProxyManager.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import { AccountIdSchema } from "../vault/writableSecretProvider.js";

export const OpenEphemeralProxyInputSchema = z
  .object({
    account_id: AccountIdSchema,
    ttl_seconds: z.number().int().min(10).max(600).optional(),
  })
  .strict();

export const OpenEphemeralProxyOutputSchema = z.object({
  proxy_id: z.string(),
  proxy_url: z.string(),
  account_id: z.string(),
  allowed_methods: z.array(z.string()),
  allowed_path_prefixes: z.array(z.string()),
  expires_at: z.string(),
});

export function registerOpenEphemeralProxyTool(
  server: McpServer,
  deps: { proxyManager: EphemeralProxyManager },
): void {
  server.registerTool(
    "open_ephemeral_proxy",
    {
      title: "Open Short-Lived Local Secretless HTTP Proxy",
      description:
        "Opens a loopback HTTP proxy (http://127.0.0.1:<port>) for an account with api_proxy configured, injecting credentials strictly on the outbound wire while blocking SSRF and redirects.",
      inputSchema: OpenEphemeralProxyInputSchema,
      outputSchema: OpenEphemeralProxyOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) => {
      try {
        const result = await deps.proxyManager.openSession({
          accountId: args.account_id,
          ttlSeconds: args.ttl_seconds,
        });
        const payload = {
          proxy_id: result.proxy_id,
          proxy_url: result.proxy_url,
          account_id: result.account_id,
          allowed_methods: [...result.allowed_methods],
          allowed_path_prefixes: [...result.allowed_path_prefixes],
          expires_at: result.expires_at,
        };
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
