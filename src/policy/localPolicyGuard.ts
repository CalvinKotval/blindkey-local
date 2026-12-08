import { realpath } from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { BrokerSafeError } from "../security/errorSanitizer.js";

export function assertDestructiveConfirmed(
  confirmDestructive: boolean | undefined,
  operationLabel: string,
): void {
  if (confirmDestructive !== true) {
    throw new BrokerSafeError(
      "DESTRUCTIVE_CONFIRMATION_REQUIRED",
      `Destructive operation '${operationLabel}' requires confirm_destructive: true.`,
    );
  }
}

export function assertSafeHttpsUrl(
  rawUrl: string,
  allowLoopbackHttp = false,
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new BrokerSafeError("VALIDATION_ERROR", "Invalid target URL format.");
  }

  if (parsed.username || parsed.password) {
    throw new BrokerSafeError(
      "VALIDATION_ERROR",
      "URLs must not contain embedded credentials.",
    );
  }

  if (parsed.protocol === "https:") {
    return parsed;
  }

  if (
    allowLoopbackHttp &&
    parsed.protocol === "http:" &&
    parsed.hostname === "127.0.0.1"
  ) {
    return parsed;
  }

  throw new BrokerSafeError(
    "POLICY_DENIED",
    "Only HTTPS URLs are permitted (loopback HTTP allowed only in local test mode).",
  );
}

function isSubPath(parentDir: string, candidatePath: string): boolean {
  const normParent = path.resolve(parentDir);
  const normCandidate = path.resolve(candidatePath);
  const cmpParent =
    process.platform === "win32" ? normParent.toLowerCase() : normParent;
  const cmpCandidate =
    process.platform === "win32" ? normCandidate.toLowerCase() : normCandidate;

  const rel = path.relative(cmpParent, cmpCandidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

async function resolveWithExistingAncestor(targetPath: string): Promise<string> {
  const abs = path.resolve(targetPath);
  try {
    return await realpath(abs);
  } catch {
    const parent = path.dirname(abs);
    const base = path.basename(abs);
    const resolvedParent = await realpath(parent).catch(() => parent);
    return path.join(resolvedParent, base);
  }
}

/**
 * Workspace Path Jail: restricts local file access (e.g. SFTP uploads) to configured
 * workspace roots and unconditionally blocks access to blindkey-local vault state & ~/.ssh.
 */
export async function assertPathWithinAllowedRoots(
  localPath: string,
  allowedRoots: readonly string[],
  vaultHomeDir: string,
): Promise<string> {
  if (!localPath || localPath.includes("\0")) {
    throw new BrokerSafeError(
      "PATH_JAIL_VIOLATION",
      "Local file path is empty or contains invalid characters.",
    );
  }

  if (allowedRoots.length === 0) {
    throw new BrokerSafeError(
      "PATH_JAIL_VIOLATION",
      "No allowed workspace roots configured for local file access.",
    );
  }

  const resolvedTarget = await resolveWithExistingAncestor(localPath);
  const resolvedVaultHome = await resolveWithExistingAncestor(vaultHomeDir);
  const resolvedSshDir = await resolveWithExistingAncestor(
    path.join(os.homedir(), ".ssh"),
  );

  // Unconditionally forbid vault directory and ~/.ssh regardless of allowedRoots
  if (
    isSubPath(resolvedVaultHome, resolvedTarget) ||
    isSubPath(resolvedSshDir, resolvedTarget)
  ) {
    throw new BrokerSafeError(
      "PATH_JAIL_VIOLATION",
      "Access to vault storage or SSH key directories is strictly blocked.",
    );
  }

  const resolvedRoots = await Promise.all(
    allowedRoots.map((r) => resolveWithExistingAncestor(r)),
  );
  const insideRoot = resolvedRoots.some((root) =>
    isSubPath(root, resolvedTarget),
  );

  if (!insideRoot) {
    throw new BrokerSafeError(
      "PATH_JAIL_VIOLATION",
      "Local path is outside the allowed workspace roots.",
    );
  }

  return resolvedTarget;
}
