import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { LocalActivityLog } from "../audit/localActivityLog.js";
import type { BrowserSessionManager } from "../browser/sessionManager.js";
import type { ImapExecutor } from "../executors/imapExecutor.js";
import type { SftpExecutor } from "../executors/sftpExecutor.js";
import type { EphemeralProxyManager } from "../proxy/ephemeralProxyManager.js";
import { registerCheckVerificationEmailTool } from "../tools/checkVerificationEmail.js";
import { registerCloseAuthSessionTool } from "../tools/closeAuthSession.js";
import { registerCloseEphemeralProxyTool } from "../tools/closeEphemeralProxy.js";
import { registerGenerateSecretTool } from "../tools/generateSecret.js";
import { registerListAccountsTool } from "../tools/listAccounts.js";
import { registerOpenAuthSessionTool } from "../tools/openAuthSession.js";
import { registerOpenEphemeralProxyTool } from "../tools/openEphemeralProxy.js";
import { registerSaveAccountTool } from "../tools/saveAccount.js";
import { registerSftpListTool } from "../tools/sftpList.js";
import { registerSftpUploadTool } from "../tools/sftpUpload.js";
import type { EncryptedFileVaultProvider } from "../vault/encryptedFileVault.js";

export interface LocalBrokerDependencies {
  readonly serverName?: string;
  readonly serverVersion?: string;
  readonly vault: EncryptedFileVaultProvider;
  readonly activityLog: LocalActivityLog;
  readonly browserManager: BrowserSessionManager;
  readonly proxyManager: EphemeralProxyManager;
  readonly sftpExecutor: SftpExecutor;
  readonly imapExecutor: ImapExecutor;
}

export function createBlindkeyLocalMcpServer(
  deps: LocalBrokerDependencies,
): McpServer {
  const server = new McpServer({
    name: deps.serverName ?? "blindkey-local",
    version: deps.serverVersion ?? "0.1.0",
  });

  registerListAccountsTool(server, {
    vault: deps.vault,
    activityLog: deps.activityLog,
  });
  registerGenerateSecretTool(server, {
    vault: deps.vault,
    activityLog: deps.activityLog,
  });
  registerSaveAccountTool(server, {
    vault: deps.vault,
    activityLog: deps.activityLog,
  });
  registerOpenAuthSessionTool(server, {
    browserManager: deps.browserManager,
  });
  registerCloseAuthSessionTool(server, {
    browserManager: deps.browserManager,
  });
  registerOpenEphemeralProxyTool(server, {
    proxyManager: deps.proxyManager,
  });
  registerCloseEphemeralProxyTool(server, {
    proxyManager: deps.proxyManager,
  });
  registerSftpListTool(server, {
    sftpExecutor: deps.sftpExecutor,
  });
  registerSftpUploadTool(server, {
    sftpExecutor: deps.sftpExecutor,
  });
  registerCheckVerificationEmailTool(server, {
    imapExecutor: deps.imapExecutor,
  });

  return server;
}
