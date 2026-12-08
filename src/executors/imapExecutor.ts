import { ImapFlow } from "imapflow";
import type { LocalActivityLog } from "../audit/localActivityLog.js";
import { BrokerSafeError } from "../security/errorSanitizer.js";
import { Redactor } from "../security/redactor.js";
import type { SecretBox } from "../security/secretBox.js";
import type {
  ImapTargetConfig,
  WritableSecretProvider,
} from "../vault/writableSecretProvider.js";

export interface RawImapMessage {
  readonly uid: number;
  readonly subject: string;
  readonly from: string;
  readonly dateIso: string;
  readonly textBody: string;
}

export interface ImapLikeClient {
  connect(): Promise<void>;
  fetchRecentMessages(options: {
    mailbox: string;
    sinceDate: Date;
    limit: number;
  }): Promise<RawImapMessage[]>;
  logout(): Promise<void>;
}

export type ImapClientFactory = (input: {
  config: ImapTargetConfig;
  username: string;
  password: string;
}) => Promise<ImapLikeClient>;

export const defaultImapClientFactory: ImapClientFactory = async (input) => {
  const client = new ImapFlow({
    host: input.config.host,
    port: input.config.port,
    secure: true,
    tls: { rejectUnauthorized: true },
    auth: {
      user: input.username,
      pass: input.password,
    },
    logger: false,
  });

  return {
    async connect(): Promise<void> {
      await client.connect();
    },
    async fetchRecentMessages(options): Promise<RawImapMessage[]> {
      const lock = await client.getMailboxLock(options.mailbox);
      try {
        const searchResult = await client.search({
          since: options.sinceDate,
        });
        const uids = Array.isArray(searchResult) ? searchResult : [];
        if (uids.length === 0) {
          return [];
        }
        const recentUids = uids.slice(-options.limit).reverse();
        const messages: RawImapMessage[] = [];
        for await (const msg of client.fetch(recentUids, {
          envelope: true,
          source: true,
        })) {
          const fromAddr =
            msg.envelope?.from?.[0]?.address ?? "unknown@unknown";
          const rawSource = msg.source ? msg.source.toString("utf8") : "";
          // Extract body after header separator if present
          const splitIdx = rawSource.search(/\r?\n\r?\n/);
          const bodyText =
            splitIdx >= 0 ? rawSource.slice(splitIdx).trim() : rawSource;
          messages.push({
            uid: msg.uid,
            subject: msg.envelope?.subject ?? "(no subject)",
            from: fromAddr,
            dateIso: msg.envelope?.date
              ? new Date(msg.envelope.date).toISOString()
              : new Date().toISOString(),
            textBody: bodyText,
          });
        }
        return messages;
      } finally {
        lock.release();
      }
    },
    async logout(): Promise<void> {
      await client.logout().catch(() => {});
    },
  };
};

export function sanitizeEmailText(raw: string): string {
  return raw
    .replace(/<script[\s\S]*?>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?>[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function extractVerificationCodes(text: string): string[] {
  const matches = text.match(/\b\d{4,8}\b/g);
  if (!matches) {
    return [];
  }
  return [...new Set(matches)].slice(0, 5);
}

export interface CheckVerificationEmailInput {
  readonly accountId: string;
  readonly fromDomain?: string;
  readonly subjectContains?: string;
  readonly sinceMinutes?: number;
  readonly mailbox?: string;
}

export interface SanitizedEmailMatch {
  readonly uid: number;
  readonly from: string;
  readonly subject: string;
  readonly received_at: string;
  readonly extracted_codes: readonly string[];
  readonly snippet: string;
  readonly untrusted_email_content: true;
}

export class ImapExecutor {
  readonly #vault: WritableSecretProvider;
  readonly #activityLog: LocalActivityLog;
  readonly #baseRedactor: Redactor;
  readonly #clientFactory: ImapClientFactory;

  constructor(options: {
    vault: WritableSecretProvider;
    activityLog: LocalActivityLog;
    baseRedactor?: Redactor;
    clientFactory?: ImapClientFactory;
  }) {
    this.#vault = options.vault;
    this.#activityLog = options.activityLog;
    this.#baseRedactor = options.baseRedactor ?? new Redactor();
    this.#clientFactory = options.clientFactory ?? defaultImapClientFactory;
  }

  async checkVerificationEmail(
    input: CheckVerificationEmailInput,
  ): Promise<{
    account_id: string;
    mailbox: string;
    matches: SanitizedEmailMatch[];
  }> {
    const metadata = await this.#vault.getAccountMetadata(input.accountId);
    if (!metadata) {
      throw new BrokerSafeError(
        "ACCOUNT_NOT_FOUND",
        `Account '${input.accountId}' not found.`,
      );
    }
    if (!metadata.imap) {
      throw new BrokerSafeError(
        "VALIDATION_ERROR",
        `Account '${input.accountId}' does not have IMAP configured.`,
      );
    }

    const mailbox =
      input.mailbox ?? metadata.imap.default_mailbox ?? "INBOX";
    const sinceMinutes = Math.min(Math.max(input.sinceMinutes ?? 15, 1), 120);
    const sinceDate = new Date(Date.now() - sinceMinutes * 60 * 1000);

    const scopedRedactor = this.#baseRedactor.createScope();
    let secretBox: SecretBox | undefined;
    let client: ImapLikeClient | undefined;

    try {
      secretBox = await this.#vault.getAccountCredentials(input.accountId);
      secretBox.registerForRedaction((b) => scopedRedactor.registerSecretBytes(b));

      client = await secretBox.withSecretBytes(async (secrets) => {
        const readOpt = (field: string): string | undefined => {
          const b = secrets[field];
          if (!b || b.byteLength === 0) {
            return undefined;
          }
          return Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString(
            "utf8",
          );
        };

        const username =
          readOpt("username") ?? metadata.email ?? metadata.username;
        const password = readOpt("app_password") ?? readOpt("password");
        if (!username || !password) {
          throw new BrokerSafeError(
            "IMAP_ERROR",
            "Account is missing IMAP email/username or password/app_password.",
          );
        }

        return await this.#clientFactory({
          config: metadata.imap!,
          username,
          password,
        });
      });

      await client.connect();
      const rawMessages = await client.fetchRecentMessages({
        mailbox,
        sinceDate,
        limit: 10,
      });

      const fromDomainLower = input.fromDomain?.trim().toLowerCase();
      const subjectSubLower = input.subjectContains?.trim().toLowerCase();

      const filtered = rawMessages.filter((m) => {
        if (
          fromDomainLower &&
          !m.from.toLowerCase().endsWith(`@${fromDomainLower}`) &&
          !m.from.toLowerCase().includes(`.${fromDomainLower}`)
        ) {
          return false;
        }
        if (
          subjectSubLower &&
          !m.subject.toLowerCase().includes(subjectSubLower)
        ) {
          return false;
        }
        return true;
      });

      const matches: SanitizedEmailMatch[] = filtered.slice(0, 5).map((m) => {
        const cleanBody = scopedRedactor.redactString(
          sanitizeEmailText(m.textBody),
        );
        const cleanSubject = scopedRedactor.redactString(
          sanitizeEmailText(m.subject),
        );
        const cleanFrom = scopedRedactor.redactString(m.from);

        return {
          uid: m.uid,
          from: cleanFrom,
          subject: cleanSubject.slice(0, 160),
          received_at: m.dateIso,
          extracted_codes: extractVerificationCodes(`${cleanSubject} ${cleanBody}`),
          snippet: cleanBody.slice(0, 400),
          untrusted_email_content: true as const,
        };
      });

      await this.#activityLog.record(
        {
          action: "check_verification_email",
          account_id: input.accountId,
          status: "SUCCESS",
          metadata: { mailbox, matched_count: matches.length },
        },
        scopedRedactor,
      );

      return {
        account_id: input.accountId,
        mailbox,
        matches,
      };
    } catch (err) {
      const safeMsg =
        err instanceof BrokerSafeError
          ? err.safeMessage
          : "IMAP verification email check failed.";
      await this.#activityLog.record(
        {
          action: "check_verification_email",
          account_id: input.accountId,
          status: "FAILED",
          detail: safeMsg,
        },
        scopedRedactor,
      );
      if (err instanceof BrokerSafeError) {
        throw err;
      }
      throw new BrokerSafeError("IMAP_ERROR", safeMsg);
    } finally {
      await client?.logout().catch(() => {});
      secretBox?.scrub();
      scopedRedactor.clearEphemeral();
    }
  }
}
