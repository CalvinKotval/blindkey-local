import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { ImapExecutor } from "../executors/imapExecutor.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import { AccountIdSchema } from "../vault/writableSecretProvider.js";

export const CheckVerificationEmailInputSchema = z
  .object({
    account_id: AccountIdSchema,
    from_domain: z.string().min(1).max(120).optional(),
    subject_contains: z.string().min(1).max(120).optional(),
    since_minutes: z.number().int().min(1).max(120).optional(),
    mailbox: z.string().min(1).max(64).optional(),
  })
  .strict();

export const CheckVerificationEmailOutputSchema = z.object({
  account_id: z.string(),
  mailbox: z.string(),
  matches: z.array(
    z.object({
      uid: z.number().int(),
      from: z.string(),
      subject: z.string(),
      received_at: z.string(),
      extracted_codes: z.array(z.string()),
      snippet: z.string(),
      untrusted_email_content: z.literal(true),
    }),
  ),
});

export function registerCheckVerificationEmailTool(
  server: McpServer,
  deps: { imapExecutor: ImapExecutor },
): void {
  server.registerTool(
    "check_verification_email",
    {
      title: "Check Verification Email / OTP via Secretless IMAP",
      description:
        "Connects via TLS IMAP using encrypted vault credentials, extracts recent verification codes and redacted plain-text snippets (HTML/scripts stripped), and marks results as untrusted email content.",
      inputSchema: CheckVerificationEmailInputSchema,
      outputSchema: CheckVerificationEmailOutputSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) => {
      try {
        const result = await deps.imapExecutor.checkVerificationEmail({
          accountId: args.account_id,
          fromDomain: args.from_domain,
          subjectContains: args.subject_contains,
          sinceMinutes: args.since_minutes,
          mailbox: args.mailbox,
        });
        const payload = {
          account_id: result.account_id,
          mailbox: result.mailbox,
          matches: result.matches.map((m) => ({
            ...m,
            extracted_codes: [...m.extracted_codes],
          })),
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
