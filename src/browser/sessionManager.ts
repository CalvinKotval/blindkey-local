import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir } from "node:fs/promises";
import * as net from "node:net";
import * as path from "node:path";
import { chromium, type BrowserContext, type Page } from "playwright-core";
import type { LocalActivityLog } from "../audit/localActivityLog.js";
import { assertSafeHttpsUrl } from "../policy/localPolicyGuard.js";
import { BrokerSafeError } from "../security/errorSanitizer.js";
import { Redactor } from "../security/redactor.js";
import type { SecretBox } from "../security/secretBox.js";
import type { WritableSecretProvider } from "../vault/writableSecretProvider.js";
import {
  DEFAULT_PASSWORD_SELECTORS,
  DEFAULT_SUBMIT_SELECTORS,
  DEFAULT_TOTP_SELECTORS,
  DEFAULT_USERNAME_SELECTORS,
  detectHumanChallenge,
  findFirstVisibleSelector,
  isAlreadyLoggedIn,
} from "./loginRecipes.js";
import { generateTotpCode } from "./totp.js";

export interface BrowserSessionManagerOptions {
  readonly vault: WritableSecretProvider;
  readonly activityLog: LocalActivityLog;
  readonly homeDir: string;
  readonly baseRedactor?: Redactor;
  readonly executablePath?: string;
  /** Default false. Enables http://127.0.0.1 login_url targets in local test suites. */
  readonly allowInsecureLoopbackHttp?: boolean;
}

export interface OpenBrowserSessionInput {
  readonly accountId: string;
  readonly headless?: boolean;
  readonly exposeCdp?: boolean;
}

export interface OpenBrowserSessionResult {
  readonly session_id: string;
  readonly account_id: string;
  readonly status: "LOGGED_IN" | "ALREADY_LOGGED_IN" | "NEEDS_HUMAN_CHALLENGE";
  readonly current_url: string;
  readonly profile_dir: string;
  readonly cdp_url?: string;
  readonly message: string;
}

interface ActiveBrowserSession {
  readonly sessionId: string;
  readonly accountId: string;
  readonly context: BrowserContext;
  readonly profileDir: string;
  readonly cdpUrl?: string;
}

function detectSystemBrowser():
  | { channel: "chrome" | "msedge" }
  | { executablePath: string }
  | undefined {
  const chromePaths = [
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
  ];
  for (const p of chromePaths) {
    if (existsSync(p)) {
      return { channel: "chrome" };
    }
  }
  const edgePaths = [
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
  ];
  for (const p of edgePaths) {
    if (existsSync(p)) {
      return { channel: "msedge" };
    }
  }
  return undefined;
}

async function allocateLoopbackPort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address() as net.AddressInfo;
      const port = addr.port;
      srv.close(() => resolve(port));
    });
  });
}

export class BrowserSessionManager {
  readonly #sessions = new Map<string, ActiveBrowserSession>();
  readonly #vault: WritableSecretProvider;
  readonly #activityLog: LocalActivityLog;
  readonly #homeDir: string;
  readonly #baseRedactor: Redactor;
  readonly #executablePath?: string;
  readonly #allowInsecureLoopbackHttp: boolean;

  constructor(options: BrowserSessionManagerOptions) {
    this.#vault = options.vault;
    this.#activityLog = options.activityLog;
    this.#homeDir = options.homeDir;
    this.#baseRedactor = options.baseRedactor ?? new Redactor();
    this.#executablePath = options.executablePath;
    this.#allowInsecureLoopbackHttp =
      options.allowInsecureLoopbackHttp ?? false;
  }

  getActiveSessionCount(): number {
    return this.#sessions.size;
  }

  async openAuthenticatedSession(
    input: OpenBrowserSessionInput,
  ): Promise<OpenBrowserSessionResult> {
    const metadata = await this.#vault.getAccountMetadata(input.accountId);
    if (!metadata) {
      throw new BrokerSafeError(
        "ACCOUNT_NOT_FOUND",
        `Account '${input.accountId}' was not found in local vault.`,
      );
    }
    if (!metadata.login_url) {
      throw new BrokerSafeError(
        "VALIDATION_ERROR",
        `Account '${input.accountId}' does not have a login_url configured.`,
      );
    }

    const pinnedLoginUrl = assertSafeHttpsUrl(
      metadata.login_url,
      this.#allowInsecureLoopbackHttp,
    );

    const scopedRedactor = this.#baseRedactor.createScope();
    let secretBox: SecretBox | undefined;
    let context: BrowserContext | undefined;

    try {
      secretBox = await this.#vault.getAccountCredentials(input.accountId);
      secretBox.registerForRedaction((bytes) =>
        scopedRedactor.registerSecretBytes(bytes),
      );

      const profileDir = path.join(
        this.#homeDir,
        "profiles",
        input.accountId,
      );
      await mkdir(profileDir, { recursive: true, mode: 0o700 });

      const launchArgs: string[] = [];
      let cdpUrl: string | undefined;
      if (input.exposeCdp) {
        const cdpPort = await allocateLoopbackPort();
        launchArgs.push(
          "--remote-debugging-address=127.0.0.1",
          `--remote-debugging-port=${cdpPort}`,
        );
        cdpUrl = `http://127.0.0.1:${cdpPort}`;
      }

      const browserChoice = this.#executablePath
        ? { executablePath: this.#executablePath }
        : detectSystemBrowser();

      context = await chromium.launchPersistentContext(profileDir, {
        headless: input.headless ?? false,
        ...(browserChoice ?? {}),
        args: launchArgs,
      });

      const page: Page =
        context.pages()[0] ?? (await context.newPage());

      await page.goto(pinnedLoginUrl.toString(), {
        waitUntil: "domcontentloaded",
        timeout: 20_000,
      });

      // Anti-phishing / anti-redirect origin check BEFORE touching credentials
      this.#assertSameOrigin(page.url(), pinnedLoginUrl);

      const sessionId = `brw_${randomUUID()}`;
      const recordSession = (ctx: BrowserContext) => {
        this.#sessions.set(sessionId, {
          sessionId,
          accountId: input.accountId,
          context: ctx,
          profileDir,
          cdpUrl,
        });
        ctx.once("close", () => {
          this.#sessions.delete(sessionId);
        });
      };

      if (await isAlreadyLoggedIn(page, metadata.login_recipe)) {
        recordSession(context);
        await this.#activityLog.record(
          {
            action: "browser_login",
            account_id: input.accountId,
            status: "SUCCESS",
            detail: "Session already authenticated via persistent profile.",
          },
          scopedRedactor,
        );
        return {
          session_id: sessionId,
          account_id: input.accountId,
          status: "ALREADY_LOGGED_IN",
          current_url: page.url(),
          profile_dir: profileDir,
          ...(cdpUrl ? { cdp_url: cdpUrl } : {}),
          message: "Persistent profile session is already logged in.",
        };
      }

      if (await detectHumanChallenge(page)) {
        recordSession(context);
        await this.#activityLog.record(
          {
            action: "browser_login",
            account_id: input.accountId,
            status: "NEEDS_HUMAN_CHALLENGE",
            detail: "CAPTCHA or anti-bot gate detected; paused for user.",
          },
          scopedRedactor,
        );
        return {
          session_id: sessionId,
          account_id: input.accountId,
          status: "NEEDS_HUMAN_CHALLENGE",
          current_url: page.url(),
          profile_dir: profileDir,
          ...(cdpUrl ? { cdp_url: cdpUrl } : {}),
          message:
            "Human challenge (CAPTCHA / verification gate) detected. Complete it directly in the open browser window.",
        };
      }

      // Inject credentials strictly inside SecretBox callback directly into page DOM
      await secretBox.withSecretBytes(async (secrets) => {
        const readUtf8 = (field: string): string | undefined => {
          const raw = secrets[field];
          if (!raw || raw.byteLength === 0) {
            return undefined;
          }
          return Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength).toString(
            "utf8",
          );
        };

        const recipe = metadata.login_recipe;
        const usernameValue = metadata.username ?? metadata.email;

        if (usernameValue) {
          const userSel = await findFirstVisibleSelector(
            page,
            recipe?.username_selector,
            DEFAULT_USERNAME_SELECTORS,
          );
          if (userSel) {
            await page.locator(userSel).first().fill(usernameValue);
          }
        }

        // Optional multi-step Next button before password field
        if (recipe?.next_selector) {
          const nextLoc = page.locator(recipe.next_selector).first();
          if ((await nextLoc.count()) > 0 && (await nextLoc.isVisible())) {
            await nextLoc.click();
            await page
              .waitForLoadState("domcontentloaded", { timeout: 5000 })
              .catch(() => {});
            this.#assertSameOrigin(page.url(), pinnedLoginUrl);
          }
        }

        const passwordVal = readUtf8("password");
        if (passwordVal) {
          const passSel = await findFirstVisibleSelector(
            page,
            recipe?.password_selector,
            DEFAULT_PASSWORD_SELECTORS,
          );
          if (passSel) {
            await page.locator(passSel).first().fill(passwordVal);
          }
        }

        const submitSel = await findFirstVisibleSelector(
          page,
          recipe?.submit_selector,
          DEFAULT_SUBMIT_SELECTORS,
        );
        if (submitSel) {
          await Promise.all([
            page
              .waitForLoadState("domcontentloaded", { timeout: 5000 })
              .catch(() => {}),
            page.locator(submitSel).first().click(),
          ]);
        }

        // Check for TOTP step if totp_secret is present
        const totpBytes = secrets.totp_secret;
        if (totpBytes && totpBytes.byteLength > 0) {
          // Wait briefly for dynamic 2FA form render if needed
          const totpSel = await this.#waitForTotpSelector(
            page,
            recipe?.totp_selector,
          );
          if (totpSel) {
            this.#assertSameOrigin(page.url(), pinnedLoginUrl);
            const code = generateTotpCode({ secretBytes: totpBytes });
            scopedRedactor.registerSecretBytes(Buffer.from(code, "utf8"));
            await page.locator(totpSel).first().fill(code);
            const totpSubmitSel = await findFirstVisibleSelector(
              page,
              recipe?.submit_selector,
              DEFAULT_SUBMIT_SELECTORS,
            );
            if (totpSubmitSel) {
              await Promise.all([
                page
                  .waitForLoadState("domcontentloaded", { timeout: 5000 })
                  .catch(() => {}),
                page.locator(totpSubmitSel).first().click(),
              ]);
            }
          }
        }
      });

      // Scrub credential memory immediately after DOM fill
      secretBox.scrub();

      if (await detectHumanChallenge(page)) {
        recordSession(context);
        await this.#activityLog.record(
          {
            action: "browser_login",
            account_id: input.accountId,
            status: "NEEDS_HUMAN_CHALLENGE",
            detail: "Post-submit verification challenge detected; paused for user.",
          },
          scopedRedactor,
        );
        return {
          session_id: sessionId,
          account_id: input.accountId,
          status: "NEEDS_HUMAN_CHALLENGE",
          current_url: page.url(),
          profile_dir: profileDir,
          ...(cdpUrl ? { cdp_url: cdpUrl } : {}),
          message:
            "Challenge or push-2FA prompt detected after login submit. Complete it in the open browser window.",
        };
      }

      recordSession(context);
      await this.#activityLog.record(
        {
          action: "browser_login",
          account_id: input.accountId,
          status: "SUCCESS",
          detail: "Secretless browser authentication completed.",
        },
        scopedRedactor,
      );

      return {
        session_id: sessionId,
        account_id: input.accountId,
        status: "LOGGED_IN",
        current_url: page.url(),
        profile_dir: profileDir,
        ...(cdpUrl ? { cdp_url: cdpUrl } : {}),
        message: "Browser session authenticated with zero plaintext exposure.",
      };
    } catch (err) {
      if (context) {
        await context.close().catch(() => {});
      }
      if (err instanceof BrokerSafeError) {
        await this.#activityLog.record(
          {
            action: "browser_login",
            account_id: input.accountId,
            status: "FAILED",
            detail: err.safeMessage,
          },
          scopedRedactor,
        );
        throw err;
      }
      await this.#activityLog.record(
        {
          action: "browser_login",
          account_id: input.accountId,
          status: "FAILED",
          detail: "Browser authentication failed.",
        },
        scopedRedactor,
      );
      throw new BrokerSafeError(
        "BROWSER_LOGIN_FAILED",
        "Failed to complete secretless browser authentication.",
      );
    } finally {
      secretBox?.scrub();
      scopedRedactor.clearEphemeral();
    }
  }

  async closeSession(sessionId: string): Promise<{ closed: boolean; account_id: string }> {
    const active = this.#sessions.get(sessionId);
    if (!active) {
      throw new BrokerSafeError(
        "ACCOUNT_NOT_FOUND",
        "Browser session not found or already closed.",
      );
    }
    this.#sessions.delete(sessionId);
    await active.context.close().catch(() => {});
    return { closed: true, account_id: active.accountId };
  }

  async closeAll(): Promise<void> {
    const list = [...this.#sessions.values()];
    this.#sessions.clear();
    await Promise.allSettled(list.map((s) => s.context.close()));
  }

  #assertSameOrigin(currentUrl: string, pinnedUrl: URL): void {
    let current: URL;
    try {
      current = new URL(currentUrl);
    } catch {
      throw new BrokerSafeError(
        "POLICY_DENIED",
        "Browser navigated to an invalid URL before credential injection.",
      );
    }
    if (current.origin !== pinnedUrl.origin) {
      throw new BrokerSafeError(
        "POLICY_DENIED",
        "Login URL redirected to a different origin; credential injection aborted.",
      );
    }
  }

  async #waitForTotpSelector(
    page: Page,
    explicitSelector?: string,
  ): Promise<string | undefined> {
    const candidates = explicitSelector
      ? [explicitSelector, ...DEFAULT_TOTP_SELECTORS]
      : [...DEFAULT_TOTP_SELECTORS];

    for (let attempt = 0; attempt < 6; attempt += 1) {
      const found = await findFirstVisibleSelector(page, undefined, candidates);
      if (found) {
        return found;
      }
      await page.waitForTimeout(250);
    }
    return undefined;
  }
}
