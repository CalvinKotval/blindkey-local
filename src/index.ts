#!/usr/bin/env node
import * as path from "node:path";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  FileActivityLogSink,
  LocalActivityLog,
} from "./audit/localActivityLog.js";
import { BrowserSessionManager } from "./browser/sessionManager.js";
import { resolveVaultHomeDir, runCli } from "./cli/main.js";
import { ImapExecutor } from "./executors/imapExecutor.js";
import { SftpExecutor } from "./executors/sftpExecutor.js";
import { EphemeralProxyManager } from "./proxy/ephemeralProxyManager.js";
import { Redactor } from "./security/redactor.js";
import { createBlindkeyLocalMcpServer } from "./server/createMcpServer.js";
import { EncryptedFileVaultProvider } from "./vault/encryptedFileVault.js";
import { createDefaultMasterKeyProvider } from "./vault/masterKeyProvider.js";

function parseAllowedRoots(env: NodeJS.ProcessEnv): string[] {
  const raw = env.BLINDKEY_LOCAL_ALLOWED_ROOTS?.trim();
  if (!raw) {
    return [process.cwd()];
  }
  return raw
    .split(",")
    .map((p) => p.trim())
    .filter((p) => p.length > 0)
    .map((p) => path.resolve(p));
}

async function startMcpServer(): Promise<void> {
  const homeDir = resolveVaultHomeDir(process.env);
  const vaultPath = path.join(homeDir, "vault.enc");
  const activityPath = path.join(homeDir, "activity.jsonl");
  const allowedRoots = parseAllowedRoots(process.env);

  const keyProvider = createDefaultMasterKeyProvider(homeDir, process.env);
  const vault = new EncryptedFileVaultProvider({
    vaultFilePath: vaultPath,
    keyProvider,
  });
  await vault.initialize();

  const baseRedactor = new Redactor();
  const activityLog = new LocalActivityLog(
    new FileActivityLogSink(activityPath),
    baseRedactor,
  );

  const browserManager = new BrowserSessionManager({
    vault,
    activityLog,
    homeDir,
    baseRedactor,
    executablePath: process.env.BLINDKEY_LOCAL_BROWSER_PATH?.trim(),
  });

  const proxyManager = new EphemeralProxyManager({
    vault,
    activityLog,
    baseRedactor,
  });

  const sftpExecutor = new SftpExecutor({
    vault,
    activityLog,
    allowedRoots,
    vaultHomeDir: homeDir,
    baseRedactor,
  });

  const imapExecutor = new ImapExecutor({
    vault,
    activityLog,
    baseRedactor,
  });

  const server = createBlindkeyLocalMcpServer({
    vault,
    activityLog,
    browserManager,
    proxyManager,
    sftpExecutor,
    imapExecutor,
  });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    process.stderr.write(
      `${JSON.stringify({
        level: "INFO",
        timestamp: new Date().toISOString(),
        message: `Shutting down blindkey-local MCP server (${signal}).`,
      })}\n`,
    );
    await proxyManager.closeAll("SERVER_SHUTDOWN");
    await browserManager.closeAll();
    await server.close().catch(() => {});
    process.exit(0);
  };

  process.once("SIGINT", () => void shutdown("SIGINT"));
  process.once("SIGTERM", () => void shutdown("SIGTERM"));

  const transport = new StdioServerTransport();
  await server.connect(transport);
  process.stderr.write(
    `${JSON.stringify({
      level: "INFO",
      timestamp: new Date().toISOString(),
      message: "blindkey-local MCP server connected via stdio transport.",
    })}\n`,
  );
}

async function main(): Promise<void> {
  if (process.argv[2] === "cli") {
    await runCli(process.argv.slice(3));
    return;
  }
  await startMcpServer();
}

main().catch((err: unknown) => {
  const msg =
    err instanceof Error ? err.message : "Fatal error starting blindkey-local.";
  process.stderr.write(
    `${JSON.stringify({
      level: "FATAL",
      timestamp: new Date().toISOString(),
      message: msg,
    })}\n`,
  );
  process.exit(1);
});
