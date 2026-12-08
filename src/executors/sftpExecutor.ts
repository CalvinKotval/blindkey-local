import * as path from "node:path";
import { Client as FtpClient } from "basic-ftp";
import SftpClient from "ssh2-sftp-client";
import type { LocalActivityLog } from "../audit/localActivityLog.js";
import {
  assertDestructiveConfirmed,
  assertPathWithinAllowedRoots,
} from "../policy/localPolicyGuard.js";
import { BrokerSafeError } from "../security/errorSanitizer.js";
import { Redactor } from "../security/redactor.js";
import type { SecretBox } from "../security/secretBox.js";
import type {
  SftpTargetConfig,
  WritableSecretProvider,
} from "../vault/writableSecretProvider.js";

export interface RemoteFileEntry {
  readonly name: string;
  readonly type: "file" | "directory" | "symlink" | "other";
  readonly size: number;
  readonly modified_at?: string;
}

export interface RemoteTransferClient {
  list(remoteDir: string): Promise<RemoteFileEntry[]>;
  exists(remotePath: string): Promise<boolean>;
  upload(localPath: string, remotePath: string): Promise<void>;
  close(): Promise<void>;
}

export type RemoteTransferClientFactory = (input: {
  config: SftpTargetConfig;
  username: string;
  password?: string;
  privateKey?: string;
}) => Promise<RemoteTransferClient>;

function joinRemotePath(baseDir: string, requestedRelPath: string): string {
  if (
    requestedRelPath.includes("\0") ||
    requestedRelPath.includes("\\")
  ) {
    throw new BrokerSafeError(
      "VALIDATION_ERROR",
      "Remote path contains invalid characters.",
    );
  }

  const trimmed = requestedRelPath.replace(/^\/+/, "");
  if (trimmed === "") {
    return baseDir;
  }
  const segments = trimmed.split("/").filter((s) => s.length > 0 && s !== ".");
  if (segments.some((s) => s === "..")) {
    throw new BrokerSafeError(
      "PATH_JAIL_VIOLATION",
      "Remote path traversal ('..') is blocked.",
    );
  }

  const normalizedBase = baseDir === "/" ? "" : baseDir.replace(/\/+$/, "");
  return segments.length === 0
    ? baseDir
    : `${normalizedBase}/${segments.join("/")}`;
}

export const defaultRemoteTransferClientFactory: RemoteTransferClientFactory =
  async (input) => {
    if (input.config.protocol === "sftp") {
      const client = new SftpClient();
      await client.connect({
        host: input.config.host,
        port: input.config.port,
        username: input.username,
        ...(input.password ? { password: input.password } : {}),
        ...(input.privateKey ? { privateKey: input.privateKey } : {}),
        readyTimeout: 10_000,
      });

      return {
        async list(remoteDir: string): Promise<RemoteFileEntry[]> {
          const items = await client.list(remoteDir);
          return items.map((item) => ({
            name: item.name,
            type:
              item.type === "-"
                ? "file"
                : item.type === "d"
                  ? "directory"
                  : item.type === "l"
                    ? "symlink"
                    : "other",
            size: item.size,
            modified_at: item.modifyTime
              ? new Date(item.modifyTime).toISOString()
              : undefined,
          }));
        },
        async exists(remotePath: string): Promise<boolean> {
          const res = await client.exists(remotePath);
          return res !== false;
        },
        async upload(localPath: string, remotePath: string): Promise<void> {
          await client.mkdir(path.posix.dirname(remotePath), true).catch(() => {});
          await client.fastPut(localPath, remotePath);
        },
        async close(): Promise<void> {
          await client.end().catch(() => {});
        },
      };
    }

    // FTPS (explicit TLS required)
    const ftp = new FtpClient(15_000);
    await ftp.access({
      host: input.config.host,
      port: input.config.port,
      user: input.username,
      password: input.password,
      secure: true,
      secureOptions: { rejectUnauthorized: true },
    });

    return {
      async list(remoteDir: string): Promise<RemoteFileEntry[]> {
        const items = await ftp.list(remoteDir);
        return items.map((item) => ({
          name: item.name,
          type: item.isDirectory
            ? "directory"
            : item.isFile
              ? "file"
              : item.isSymbolicLink
                ? "symlink"
                : "other",
          size: item.size,
          modified_at: item.modifiedAt?.toISOString(),
        }));
      },
      async exists(remotePath: string): Promise<boolean> {
        const dir = path.posix.dirname(remotePath);
        const name = path.posix.basename(remotePath);
        const items = await ftp.list(dir).catch(() => []);
        return items.some((i) => i.name === name);
      },
      async upload(localPath: string, remotePath: string): Promise<void> {
        const dir = path.posix.dirname(remotePath);
        const fileName = path.posix.basename(remotePath);
        if (dir !== "/" && dir !== ".") {
          await ftp.ensureDir(dir);
        }
        await ftp.uploadFrom(localPath, fileName);
      },
      async close(): Promise<void> {
        ftp.close();
      },
    };
  };

export class SftpExecutor {
  readonly #vault: WritableSecretProvider;
  readonly #activityLog: LocalActivityLog;
  readonly #allowedRoots: readonly string[];
  readonly #vaultHomeDir: string;
  readonly #baseRedactor: Redactor;
  readonly #clientFactory: RemoteTransferClientFactory;

  constructor(options: {
    vault: WritableSecretProvider;
    activityLog: LocalActivityLog;
    allowedRoots: readonly string[];
    vaultHomeDir: string;
    baseRedactor?: Redactor;
    clientFactory?: RemoteTransferClientFactory;
  }) {
    this.#vault = options.vault;
    this.#activityLog = options.activityLog;
    this.#allowedRoots = options.allowedRoots;
    this.#vaultHomeDir = options.vaultHomeDir;
    this.#baseRedactor = options.baseRedactor ?? new Redactor();
    this.#clientFactory =
      options.clientFactory ?? defaultRemoteTransferClientFactory;
  }

  async list(input: {
    accountId: string;
    remotePath?: string;
  }): Promise<{
    account_id: string;
    remote_dir: string;
    entries: RemoteFileEntry[];
  }> {
    const metadata = await this.#vault.getAccountMetadata(input.accountId);
    if (!metadata) {
      throw new BrokerSafeError(
        "ACCOUNT_NOT_FOUND",
        `Account '${input.accountId}' not found.`,
      );
    }
    if (!metadata.sftp) {
      throw new BrokerSafeError(
        "VALIDATION_ERROR",
        `Account '${input.accountId}' does not have sftp/ftps configured.`,
      );
    }

    const remoteDir = joinRemotePath(
      metadata.sftp.base_remote_dir,
      input.remotePath ?? "",
    );

    const scopedRedactor = this.#baseRedactor.createScope();
    let secretBox: SecretBox | undefined;
    let client: RemoteTransferClient | undefined;

    try {
      secretBox = await this.#vault.getAccountCredentials(input.accountId);
      secretBox.registerForRedaction((b) => scopedRedactor.registerSecretBytes(b));

      client = await this.#connect(
        metadata.sftp,
        metadata.username ?? metadata.email ?? "",
        secretBox,
      );
      const entries = await client.list(remoteDir);
      const safeEntries = scopedRedactor.redactValue(entries);

      await this.#activityLog.record(
        {
          action: "sftp_list",
          account_id: input.accountId,
          status: "SUCCESS",
          metadata: { remote_dir: remoteDir, count: safeEntries.length },
        },
        scopedRedactor,
      );

      return {
        account_id: input.accountId,
        remote_dir: remoteDir,
        entries: safeEntries,
      };
    } catch (err) {
      const safeMsg =
        err instanceof BrokerSafeError
          ? err.safeMessage
          : "SFTP/FTPS directory listing failed.";
      await this.#activityLog.record(
        {
          action: "sftp_list",
          account_id: input.accountId,
          status: "FAILED",
          detail: safeMsg,
        },
        scopedRedactor,
      );
      if (err instanceof BrokerSafeError) {
        throw err;
      }
      throw new BrokerSafeError("SFTP_ERROR", safeMsg);
    } finally {
      await client?.close().catch(() => {});
      secretBox?.scrub();
      scopedRedactor.clearEphemeral();
    }
  }

  async upload(input: {
    accountId: string;
    localPath: string;
    remotePath: string;
    overwrite?: boolean;
    confirmDestructive?: boolean;
  }): Promise<{
    account_id: string;
    remote_path: string;
    uploaded: true;
  }> {
    // Workspace Path Jail MUST run BEFORE touching the vault or remote target
    const safeLocalPath = await assertPathWithinAllowedRoots(
      input.localPath,
      this.#allowedRoots,
      this.#vaultHomeDir,
    );

    const metadata = await this.#vault.getAccountMetadata(input.accountId);
    if (!metadata) {
      throw new BrokerSafeError(
        "ACCOUNT_NOT_FOUND",
        `Account '${input.accountId}' not found.`,
      );
    }
    if (!metadata.sftp) {
      throw new BrokerSafeError(
        "VALIDATION_ERROR",
        `Account '${input.accountId}' does not have sftp/ftps configured.`,
      );
    }

    const remoteDest = joinRemotePath(
      metadata.sftp.base_remote_dir,
      input.remotePath,
    );

    const scopedRedactor = this.#baseRedactor.createScope();
    let secretBox: SecretBox | undefined;
    let client: RemoteTransferClient | undefined;

    try {
      secretBox = await this.#vault.getAccountCredentials(input.accountId);
      secretBox.registerForRedaction((b) => scopedRedactor.registerSecretBytes(b));

      client = await this.#connect(
        metadata.sftp,
        metadata.username ?? metadata.email ?? "",
        secretBox,
      );

      const alreadyExists = await client.exists(remoteDest);
      if (alreadyExists) {
        if (!input.overwrite) {
          throw new BrokerSafeError(
            "POLICY_DENIED",
            "Remote file already exists and overwrite is false.",
          );
        }
        assertDestructiveConfirmed(
          input.confirmDestructive,
          `sftp_upload_overwrite:${remoteDest}`,
        );
      }

      await client.upload(safeLocalPath, remoteDest);

      await this.#activityLog.record(
        {
          action: "sftp_upload",
          account_id: input.accountId,
          status: "SUCCESS",
          metadata: { remote_path: remoteDest },
        },
        scopedRedactor,
      );

      return {
        account_id: input.accountId,
        remote_path: remoteDest,
        uploaded: true,
      };
    } catch (err) {
      const safeMsg =
        err instanceof BrokerSafeError
          ? err.safeMessage
          : "SFTP/FTPS file upload failed.";
      await this.#activityLog.record(
        {
          action: "sftp_upload",
          account_id: input.accountId,
          status: "FAILED",
          detail: safeMsg,
        },
        scopedRedactor,
      );
      if (err instanceof BrokerSafeError) {
        throw err;
      }
      throw new BrokerSafeError("SFTP_ERROR", safeMsg);
    } finally {
      await client?.close().catch(() => {});
      secretBox?.scrub();
      scopedRedactor.clearEphemeral();
    }
  }

  async #connect(
    config: SftpTargetConfig,
    fallbackUsername: string,
    secretBox: SecretBox,
  ): Promise<RemoteTransferClient> {
    return await secretBox.withSecretBytes(async (secrets) => {
      const readOpt = (field: string): string | undefined => {
        const b = secrets[field];
        if (!b || b.byteLength === 0) {
          return undefined;
        }
        return Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString("utf8");
      };

      const username = readOpt("username") ?? fallbackUsername;
      const password = readOpt("password");
      const privateKey = readOpt("private_key");

      if (!username || (!password && !privateKey)) {
        throw new BrokerSafeError(
          "SFTP_ERROR",
          "Account is missing SFTP/FTPS username or password/private_key.",
        );
      }

      return await this.#clientFactory({
        config,
        username,
        password,
        privateKey,
      });
    });
  }
}
