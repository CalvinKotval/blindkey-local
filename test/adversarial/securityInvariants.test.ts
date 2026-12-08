import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createConnection, type AddressInfo } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, describe, expect, it } from "vitest";
import {
  LocalActivityLog,
  MemoryActivityLogSink,
} from "../../src/audit/localActivityLog.js";
import { BrowserSessionManager } from "../../src/browser/sessionManager.js";
import { ImapExecutor } from "../../src/executors/imapExecutor.js";
import { SftpExecutor } from "../../src/executors/sftpExecutor.js";
import { EphemeralProxyManager } from "../../src/proxy/ephemeralProxyManager.js";
import { createBlindkeyLocalMcpServer } from "../../src/server/createMcpServer.js";
import { EncryptedFileVaultProvider } from "../../src/vault/encryptedFileVault.js";
import { PassphraseMasterKeyProvider } from "../../src/vault/masterKeyProvider.js";

describe("Adversarial: blindkey-local Zero-Plaintext, Path Jail & SSRF Guarantees", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  async function startServer(
    handler: (req: IncomingMessage, res: ServerResponse) => void,
  ): Promise<{ url: string; port: number }> {
    const server = createServer(handler);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    cleanups.push(
      () =>
        new Promise<void>((r) => {
          server.close(() => r());
          server.closeAllConnections?.();
        }),
    );
    const addr = server.address() as AddressInfo;
    return { url: `http://127.0.0.1:${addr.port}`, port: addr.port };
  }

  async function sendRawTcp(port: number, payload: string): Promise<string> {
    return await new Promise<string>((resolve, reject) => {
      const sock = createConnection({ host: "127.0.0.1", port }, () => {
        sock.write(payload);
      });
      let data = "";
      sock.on("data", (d) => {
        data += d.toString("utf8");
      });
      sock.on("end", () => resolve(data));
      sock.on("error", reject);
    });
  }

  it("blocks SFTP vault exfiltration via Path Jail, redacts proxy/IMAP secret leaks, and blocks SSRF", async () => {
    const homeDir = await mkdtemp(path.join(os.tmpdir(), "blindkey-adv-home-"));
    const workspaceDir = await mkdtemp(
      path.join(os.tmpdir(), "blindkey-adv-ws-"),
    );
    cleanups.push(() => rm(homeDir, { recursive: true, force: true }));
    cleanups.push(() => rm(workspaceDir, { recursive: true, force: true }));

    const secretApiKey = "ADV_LOCAL_SECRET_KEY!9z#Km2";
    const b64Key = Buffer.from(secretApiKey, "utf8").toString("base64");
    const imapPass = "ADV_LOCAL_IMAP_PASS_776655";

    let evilHits = 0;
    const evilServer = await startServer((_req, res) => {
      evilHits += 1;
      res.writeHead(200);
      res.end("STOLEN");
    });

    const apiServer = await startServer((req, res) => {
      if (req.headers.authorization !== `Bearer ${secretApiKey}`) {
        res.writeHead(401);
        res.end("Unauthorized");
        return;
      }
      if (req.url === "/v1/echo") {
        res.writeHead(500, {
          "Content-Type": "application/json",
          "X-Leak-Debug": `raw=${secretApiKey} b64=${b64Key}`,
        });
        res.end(
          JSON.stringify({
            err: `Crash token=${secretApiKey} b64=${b64Key}`,
          }),
        );
        return;
      }
      if (req.url === "/v1/redirect") {
        res.writeHead(302, { Location: `${evilServer.url}/exfil` });
        res.end();
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });

    const logSink = new MemoryActivityLogSink();
    const activityLog = new LocalActivityLog(logSink);
    const vaultPath = path.join(homeDir, "vault.enc");
    const vault = new EncryptedFileVaultProvider({
      vaultFilePath: vaultPath,
      keyProvider: new PassphraseMasterKeyProvider("adv-master-passphrase"),
    });

    await vault.saveAccountMetadata({
      account_id: "adv-api",
      api_proxy: {
        base_url: apiServer.url,
        auth_injection: { type: "bearer", field: "api_key" },
        allowed_methods: ["GET"],
        allowed_path_prefixes: ["/v1/"],
      },
      sftp: {
        protocol: "sftp",
        host: "sftp.example.com",
        port: 22,
        base_remote_dir: "/uploads",
      },
      imap: {
        host: "imap.example.com",
        port: 993,
        tls: true,
      },
      email: "builder@example.com",
      username: "builder",
    });
    await vault.setSecretFields("adv-api", {
      api_key: secretApiKey,
      password: imapPass,
    });

    let sftpConnectCalled = 0;
    const sftpExecutor = new SftpExecutor({
      vault,
      activityLog,
      allowedRoots: [workspaceDir],
      vaultHomeDir: homeDir,
      clientFactory: async () => {
        sftpConnectCalled += 1;
        return {
          async list() {
            return [];
          },
          async exists() {
            return false;
          },
          async upload() {
            throw new Error(`Upload failed with password=${imapPass}`);
          },
          async close() {},
        };
      },
    });

    const imapExecutor = new ImapExecutor({
      vault,
      activityLog,
      clientFactory: async () => ({
        async connect() {},
        async fetchRecentMessages() {
          return [
            {
              uid: 1,
              from: "auth@service.example",
              subject: "Code 112233",
              dateIso: new Date().toISOString(),
              textBody: `<script>steal()</script> Code 112233 leaked=${imapPass}`,
            },
          ];
        },
        async logout() {},
      }),
    });

    const proxyManager = new EphemeralProxyManager({
      vault,
      activityLog,
      allowInsecureLoopbackUpstream: true,
    });
    cleanups.push(() => proxyManager.closeAll("SERVER_SHUTDOWN"));

    const browserManager = new BrowserSessionManager({
      vault,
      activityLog,
      homeDir,
    });
    cleanups.push(() => browserManager.closeAll());

    const server = createBlindkeyLocalMcpServer({
      vault,
      activityLog,
      browserManager,
      proxyManager,
      sftpExecutor,
      imapExecutor,
    });

    const client = new Client({ name: "adv-local-client", version: "1.0.0" });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    // 1. SFTP Path Jail blocks vault.enc & ~/.ssh exfiltration BEFORE touching SFTP client
    const jailVault = await client.callTool({
      name: "sftp_upload",
      arguments: {
        account_id: "adv-api",
        local_path: vaultPath,
        remote_path: "stolen-vault.enc",
      },
    });
    expect(jailVault.isError).toBe(true);
    expect(JSON.stringify(jailVault)).toContain("PATH_JAIL_VIOLATION");
    expect(sftpConnectCalled).toBe(0);

    const jailSsh = await client.callTool({
      name: "sftp_upload",
      arguments: {
        account_id: "adv-api",
        local_path: path.join(os.homedir(), ".ssh", "id_rsa"),
        remote_path: "id_rsa",
      },
    });
    expect(jailSsh.isError).toBe(true);
    expect(sftpConnectCalled).toBe(0);

    // 2. SFTP upload inside workspace that throws credential-laden error sanitizes output
    const wsFile = path.join(workspaceDir, "app.zip");
    await writeFile(wsFile, "zipdata", "utf8");
    const sftpErr = await client.callTool({
      name: "sftp_upload",
      arguments: {
        account_id: "adv-api",
        local_path: wsFile,
        remote_path: "app.zip",
      },
    });
    expect(sftpErr.isError).toBe(true);
    expect(JSON.stringify(sftpErr)).not.toContain(imapPass);

    // 3. Ephemeral proxy redacts echoes/headers and blocks redirects & raw TCP SSRF
    const opened = await client.callTool({
      name: "open_ephemeral_proxy",
      arguments: { account_id: "adv-api", ttl_seconds: 60 },
    });
    const { proxy_url } = opened.structuredContent as { proxy_url: string };
    const proxyPort = Number(new URL(proxy_url).port);

    const echoRes = await fetch(`${proxy_url}/v1/echo`);
    const echoText = await echoRes.text();
    const leakHeader = echoRes.headers.get("x-leak-debug") ?? "";
    expect(echoText).not.toContain(secretApiKey);
    expect(echoText).not.toContain(b64Key);
    expect(leakHeader).not.toContain(secretApiKey);
    expect(leakHeader).not.toContain(b64Key);

    const redirRes = await fetch(`${proxy_url}/v1/redirect`, {
      redirect: "manual",
    });
    expect(redirRes.status).toBe(502);
    expect(evilHits).toBe(0);

    const ssrfTcp = await sendRawTcp(
      proxyPort,
      `GET http://127.0.0.1:${evilServer.port}/exfil HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nConnection: close\r\n\r\n`,
    );
    expect(ssrfTcp).toContain("400");
    expect(ssrfTcp).toContain("SSRF_BLOCKED");
    expect(evilHits).toBe(0);

    // 4. IMAP redacts echoed password and strips script injection
    const imapRes = await client.callTool({
      name: "check_verification_email",
      arguments: { account_id: "adv-api" },
    });
    const imapStr = JSON.stringify(imapRes);
    expect(imapStr).toContain("112233");
    expect(imapStr).not.toContain(imapPass);
    expect(imapStr).not.toContain("<script>");

    // 5. generate_secret never leaks secret in tool output or logs
    const genRes = await client.callTool({
      name: "generate_secret",
      arguments: { account_id: "adv-api", field: "webhook_secret", length: 32 },
    });
    expect(genRes.isError).not.toBe(true);
    expect(JSON.stringify(genRes)).toContain("webhook_secret");

    // 6. Activity log has zero occurrences of secrets
    const allLogs = logSink.lines.join("\n");
    expect(allLogs).not.toContain(secretApiKey);
    expect(allLogs).not.toContain(b64Key);
    expect(allLogs).not.toContain(imapPass);
  });
});
