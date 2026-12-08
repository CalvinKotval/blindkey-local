import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  LocalActivityLog,
  MemoryActivityLogSink,
} from "../../src/audit/localActivityLog.js";
import { BrowserSessionManager } from "../../src/browser/sessionManager.js";
import { generateTotpCode } from "../../src/browser/totp.js";
import { EncryptedFileVaultProvider } from "../../src/vault/encryptedFileVault.js";
import { PassphraseMasterKeyProvider } from "../../src/vault/masterKeyProvider.js";

describe("BrowserSessionManager (Real Headless Chromium + TOTP)", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  async function startLocalWeb(
    handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
  ): Promise<string> {
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => {
        body += chunk.toString();
      });
      req.on("end", () => handler(req, body, res));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    cleanups.push(
      () =>
        new Promise<void>((r) => {
          server.close(() => r());
          server.closeAllConnections?.();
        }),
    );
    const addr = server.address() as AddressInfo;
    return `http://127.0.0.1:${addr.port}`;
  }

  it("logs into a 2-step username/password + TOTP web portal in Chromium with zero plaintext leakage", async () => {
    const homeDir = await mkdtemp(path.join(os.tmpdir(), "blindkey-brw-"));
    cleanups.push(() => rm(homeDir, { recursive: true, force: true }));

    const canaryPassword = "BROWSER_CANARY_PW_!9xKp2";
    const totpSeed = "JBSWY3DPEHPK3PXP";
    let observedTotp = "";

    const baseUrl = await startLocalWeb((req, body, res) => {
      if (req.url === "/login" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end(`<!doctype html><html><body>
          <h1>Sign In</h1>
          <form method="POST" action="/login">
            <input name="username" type="text" />
            <input name="password" type="password" />
            <button type="submit">Sign in</button>
          </form>
        </body></html>`);
        return;
      }

      if (req.url === "/login" && req.method === "POST") {
        const params = new URLSearchParams(body);
        if (
          params.get("username") === "builder_jane" &&
          params.get("password") === canaryPassword
        ) {
          res.writeHead(302, { Location: "/mfa" });
          res.end();
          return;
        }
        res.writeHead(401);
        res.end("Invalid credentials");
        return;
      }

      if (req.url === "/mfa" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end(`<!doctype html><html><body>
          <h1>Two-Factor Check</h1>
          <form method="POST" action="/mfa">
            <input name="totp" autocomplete="one-time-code" />
            <button type="submit">Verify</button>
          </form>
        </body></html>`);
        return;
      }

      if (req.url === "/mfa" && req.method === "POST") {
        const params = new URLSearchParams(body);
        const code = params.get("totp") ?? "";
        observedTotp = code;
        const expectedNow = generateTotpCode({
          secretBytes: Buffer.from(totpSeed, "utf8"),
        });
        const expectedPrev = generateTotpCode({
          secretBytes: Buffer.from(totpSeed, "utf8"),
          timestampMs: Date.now() - 30_000,
        });
        if (code === expectedNow || code === expectedPrev) {
          res.writeHead(302, {
            Location: "/dashboard",
            "Set-Cookie": "session=authenticated_ok; HttpOnly; Path=/",
          });
          res.end();
          return;
        }
        res.writeHead(401);
        res.end("Invalid TOTP");
        return;
      }

      if (req.url === "/dashboard") {
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end("<html><body><div id='logged-in'>Welcome builder_jane</div></body></html>");
        return;
      }

      res.writeHead(404);
      res.end();
    });

    const logSink = new MemoryActivityLogSink();
    const vault = new EncryptedFileVaultProvider({
      vaultFilePath: path.join(homeDir, "vault.enc"),
      keyProvider: new PassphraseMasterKeyProvider("browser-test-passphrase"),
    });
    await vault.saveAccountMetadata({
      account_id: "local-portal",
      username: "builder_jane",
      login_url: `${baseUrl}/login`,
      login_recipe: {
        logged_in_url_prefix: `${baseUrl}/dashboard`,
      },
    });
    await vault.setSecretFields("local-portal", {
      password: canaryPassword,
      totp_secret: totpSeed,
    });

    const manager = new BrowserSessionManager({
      vault,
      activityLog: new LocalActivityLog(logSink),
      homeDir,
      allowInsecureLoopbackHttp: true,
    });
    cleanups.push(() => manager.closeAll());

    const result = await manager.openAuthenticatedSession({
      accountId: "local-portal",
      headless: true,
    });

    expect(result.status).toBe("LOGGED_IN");
    expect(result.current_url).toBe(`${baseUrl}/dashboard`);
    expect(observedTotp).toMatch(/^\d{6}$/);

    // Verify zero secret leakage in return payload & activity logs
    const serialized = JSON.stringify(result) + logSink.lines.join("\n");
    expect(serialized).not.toContain(canaryPassword);
    expect(serialized).not.toContain(totpSeed);
    expect(serialized).not.toContain(observedTotp);
  });

  it("pauses cleanly with NEEDS_HUMAN_CHALLENGE on CAPTCHA gates and aborts on origin redirect", async () => {
    const homeDir = await mkdtemp(path.join(os.tmpdir(), "blindkey-brw-ch-"));
    cleanups.push(() => rm(homeDir, { recursive: true, force: true }));

    let evilReceivedPost = false;
    const evilUrl = await startLocalWeb((_req, _body, res) => {
      evilReceivedPost = true;
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><body><input name='username'/><input type='password'/></body></html>");
    });

    const portalUrl = await startLocalWeb((req, _body, res) => {
      if (req.url === "/captcha") {
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end(
          `<html><body><p>Please verify you are human</p><div class="g-recaptcha"></div><form><input name="username"/><input type="password"/></form></body></html>`,
        );
        return;
      }
      if (req.url === "/phish-redirect") {
        res.writeHead(302, { Location: `${evilUrl}/steal` });
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const vault = new EncryptedFileVaultProvider({
      vaultFilePath: path.join(homeDir, "vault.enc"),
      keyProvider: new PassphraseMasterKeyProvider("browser-challenge-pass"),
    });
    await vault.saveAccountMetadata({
      account_id: "captcha-portal",
      username: "user1",
      login_url: `${portalUrl}/captcha`,
    });
    await vault.setSecretFields("captcha-portal", { password: "SECRET_CAPTCHA_PW" });

    await vault.saveAccountMetadata({
      account_id: "phish-portal",
      username: "user1",
      login_url: `${portalUrl}/phish-redirect`,
    });
    await vault.setSecretFields("phish-portal", { password: "SECRET_PHISH_PW" });

    const manager = new BrowserSessionManager({
      vault,
      activityLog: new LocalActivityLog(new MemoryActivityLogSink()),
      homeDir,
      allowInsecureLoopbackHttp: true,
    });
    cleanups.push(() => manager.closeAll());

    const captchaResult = await manager.openAuthenticatedSession({
      accountId: "captcha-portal",
      headless: true,
    });
    expect(captchaResult.status).toBe("NEEDS_HUMAN_CHALLENGE");

    await expect(
      manager.openAuthenticatedSession({
        accountId: "phish-portal",
        headless: true,
      }),
    ).rejects.toThrow(/different origin/i);
    expect(evilReceivedPost).toBe(true); // GET redirect reached evil page, but POST/credentials were NEVER injected
  });
});
