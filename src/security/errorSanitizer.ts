import type { RedactionFilter } from "./redactor.js";

export type SafeErrorCode =
  | "VALIDATION_ERROR"
  | "POLICY_DENIED"
  | "DESTRUCTIVE_CONFIRMATION_REQUIRED"
  | "ACCOUNT_NOT_FOUND"
  | "VAULT_ERROR"
  | "BROWSER_LOGIN_FAILED"
  | "PROXY_ERROR"
  | "SFTP_ERROR"
  | "IMAP_ERROR"
  | "PATH_JAIL_VIOLATION"
  | "INTERNAL_ERROR";

export class BrokerSafeError extends Error {
  readonly errorCode: SafeErrorCode;
  readonly safeMessage: string;

  constructor(errorCode: SafeErrorCode, safeMessage: string) {
    super(safeMessage);
    this.name = "BrokerSafeError";
    this.errorCode = errorCode;
    this.safeMessage = safeMessage;
  }
}

export function sanitizeError(
  err: unknown,
  redactor?: RedactionFilter,
): { readonly errorCode: SafeErrorCode; readonly safeMessage: string } {
  if (err instanceof BrokerSafeError) {
    const safeMessage = redactor
      ? redactor.redactString(err.safeMessage)
      : err.safeMessage;
    return {
      errorCode: err.errorCode,
      safeMessage,
    };
  }

  return {
    errorCode: "INTERNAL_ERROR",
    safeMessage: "An internal blindkey-local error occurred.",
  };
}
