import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { BrowserSessionManager } from "../browser/sessionManager.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import { AccountIdSchema } from "../vault/writableSecretProvider.js";

export const OpenAuthSessionInputSchema = z
  .object({
    account_id: AccountIdSchema,
    headless: z.boolean().default(false),
    expose_cdp: z.boolean().default(false),
  })
  .strict();

export const OpenAuthSessionOutputSchema = z.object({
  session_id: z.string(),
  account_id: z.string(),
  status: z.enum(["LOGGED_IN", "ALREADY_LOGGED_IN", "NEEDS_HUMAN_CHALLENGE"]),
  current_url: z.string(),
  profile_dir: z.string(),
  cdp_url: z.string().optional(),
  message: z.string(),
});

export function registerOpenAuthSessionTool(
  server: McpServer,
  deps: { browserManager: BrowserSessionManager },
): void {
  server.registerTool(
    "open_authenticated_session",
    {
      title: "Open Secretless Authenticated Browser Session",
      description:
        "Launches an isolated persistent Chromium profile for account_id, navigates to the pinned login_url, injects username, password, and live 6-digit TOTP directly into the DOM from SecretBox, scrubs memory, and leaves the browser authenticated. Pauses cleanly with NEEDS_HUMAN_CHALLENGE if a CAPTCHA appears.",
      inputSchema: OpenAuthSessionInputSchema,
      outputSchema: OpenAuthSessionOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) => {
      try {
        const result = await deps.browserManager.openAuthenticatedSession({
          accountId: args.account_id,
          headless: args.headless,
          exposeCdp: args.expose_cdp,
        });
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
