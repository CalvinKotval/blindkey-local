import { randomUUID } from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";
import type { AddressInfo } from "node:net";
import type { LocalActivityLog } from "../audit/localActivityLog.js";
import { assertSafeHttpsUrl } from "../policy/localPolicyGuard.js";
import { BrokerSafeError } from "../security/errorSanitizer.js";
import { Redactor } from "../security/redactor.js";
import type { SecretBox } from "../security/secretBox.js";
import type {
  LocalProxyTargetConfig,
  WritableSecretProvider,
} from "../vault/writableSecretProvider.js";

export interface EphemeralProxyManagerOptions {
  readonly vault: WritableSecretProvider;
  readonly activityLog: LocalActivityLog;
  readonly baseRedactor?: Redactor;
  readonly maxActiveSessions?: number;
  readonly upstreamTimeoutMs?: number;
  readonly maxBodyBytes?: number;
  readonly ttlScaleMs?: number;
  readonly allowInsecureLoopbackUpstream?: boolean;
}

export interface OpenProxyInput {
  readonly accountId: string;
  readonly ttlSeconds?: number;
}

export interface OpenProxyResult {
  readonly proxy_id: string;
  readonly proxy_url: string;
  readonly account_id: string;
  readonly allowed_methods: readonly string[];
  readonly allowed_path_prefixes: readonly string[];
  readonly expires_at: string;
}

export interface CloseProxyResult {
  readonly proxy_id: string;
  readonly status: "CLOSED";
  readonly account_id: string;
  readonly request_count: number;
  readonly blocked_request_count: number;
}

interface ActiveProxySession {
  readonly proxyId: string;
  readonly proxyUrl: string;
  readonly port: number;
  readonly accountId: string;
  readonly proxyConfig: LocalProxyTargetConfig;
  readonly upstreamUrl: URL;
  readonly secretBox: SecretBox;
  readonly scopedRedactor: Redactor;
  readonly server: http.Server;
  readonly expiresAtMs: number;
  readonly expiresAtIso: string;
  timer: ReturnType<typeof setTimeout> | null;
  state: "ACTIVE" | "CLOSING" | "CLOSED";
  requestCount: number;
  blockedRequestCount: number;
  closePromise?: Promise<CloseProxyResult>;
}

const STRIPPED_INBOUND_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "authorization",
  "x-forwarded-host",
  "x-forwarded-for",
  "x-forwarded-proto",
  "x-original-url",
  "x-rewrite-url",
  "forwarded",
  "content-length",
]);

const STRIPPED_OUTBOUND_RESPONSE_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "content-length",
  "location",
  "authorization",
  "www-authenticate",
]);

const SENSITIVE_RESPONSE_HEADER_NAME =
  /secret|token|api[-_]?key|auth|passwd|password|credential/i;

export class EphemeralProxyManager {
  readonly #sessions = new Map<string, ActiveProxySession>();
  readonly #vault: WritableSecretProvider;
  readonly #activityLog: LocalActivityLog;
  readonly #baseRedactor: Redactor;
  readonly #maxActiveSessions: number;
  readonly #upstreamTimeoutMs: number;
  readonly #maxBodyBytes: number;
  readonly #ttlScaleMs: number;
  readonly #allowInsecureLoopbackUpstream: boolean;

  constructor(options: EphemeralProxyManagerOptions) {
    this.#vault = options.vault;
    this.#activityLog = options.activityLog;
    this.#baseRedactor = options.baseRedactor ?? new Redactor();
    this.#maxActiveSessions = options.maxActiveSessions ?? 10;
    this.#upstreamTimeoutMs = options.upstreamTimeoutMs ?? 10_000;
    this.#maxBodyBytes = options.maxBodyBytes ?? 5 * 1024 * 1024;
    this.#ttlScaleMs = options.ttlScaleMs ?? 1000;
    this.#allowInsecureLoopbackUpstream =
      options.allowInsecureLoopbackUpstream ?? false;
  }

  getActiveSessionCount(): number {
    let count = 0;
    for (const s of this.#sessions.values()) {
      if (s.state === "ACTIVE") {
        count += 1;
      }
    }
    return count;
  }

  isSessionActive(proxyId: string): boolean {
    const s = this.#sessions.get(proxyId);
    return Boolean(s && s.state === "ACTIVE" && Date.now() < s.expiresAtMs);
  }

  async openSession(input: OpenProxyInput): Promise<OpenProxyResult> {
    if (this.getActiveSessionCount() >= this.#maxActiveSessions) {
      throw new BrokerSafeError(
        "POLICY_DENIED",
        `Maximum concurrent local proxy sessions (${this.#maxActiveSessions}) reached.`,
      );
    }

    const metadata = await this.#vault.getAccountMetadata(input.accountId);
    if (!metadata) {
      throw new BrokerSafeError(
        "ACCOUNT_NOT_FOUND",
        `Account '${input.accountId}' was not found in local vault.`,
      );
    }
    if (!metadata.api_proxy) {
      throw new BrokerSafeError(
        "VALIDATION_ERROR",
        `Account '${input.accountId}' does not have api_proxy configured.`,
      );
    }

    const proxyConfig = metadata.api_proxy;
    const upstreamUrl = assertSafeHttpsUrl(
      proxyConfig.base_url,
      this.#allowInsecureLoopbackUpstream,
    );

    const maxTtl = proxyConfig.max_ttl_seconds ?? 300;
    const ttlSeconds = input.ttlSeconds ?? Math.min(120, maxTtl);
    if (!Number.isInteger(ttlSeconds) || ttlSeconds < 10 || ttlSeconds > maxTtl) {
      throw new BrokerSafeError(
        "VALIDATION_ERROR",
        `Proxy ttl_seconds must be an integer between 10 and ${maxTtl}.`,
      );
    }

    const secretBox = await this.#vault.getAccountCredentials(input.accountId);
    const scopedRedactor = this.#baseRedactor.createScope();
    secretBox.registerForRedaction((raw) =>
      scopedRedactor.registerSecretBytes(raw),
    );

    const proxyId = `lpxy_${randomUUID()}`;
    const ttlMs = ttlSeconds * this.#ttlScaleMs;
    const expiresAtMs = Date.now() + ttlMs;
    const expiresAtIso = new Date(expiresAtMs).toISOString();

    let session!: ActiveProxySession;
    const server = http.createServer((req, res) => {
      void this.#handleRequest(session, req, res);
    });

    try {
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => {
          server.removeListener("error", reject);
          resolve();
        });
      });
    } catch {
      secretBox.scrub();
      scopedRedactor.clearEphemeral();
      throw new BrokerSafeError(
        "PROXY_ERROR",
        "Failed to bind local loopback proxy listener.",
      );
    }

    const addr = server.address() as AddressInfo;
    const proxyUrl = `http://127.0.0.1:${addr.port}`;

    session = {
      proxyId,
      proxyUrl,
      port: addr.port,
      accountId: input.accountId,
      proxyConfig,
      upstreamUrl,
      secretBox,
      scopedRedactor,
      server,
      expiresAtMs,
      expiresAtIso,
      timer: null,
      state: "ACTIVE",
      requestCount: 0,
      blockedRequestCount: 0,
    };

    session.timer = setTimeout(() => {
      void this.closeSession(proxyId, "TTL_EXPIRED");
    }, ttlMs);
    session.timer.unref();

    this.#sessions.set(proxyId, session);

    await this.#activityLog.record(
      {
        action: "ephemeral_proxy:open",
        account_id: input.accountId,
        status: "SUCCESS",
        metadata: {
          proxy_id: proxyId,
          ttl_seconds: ttlSeconds,
          expires_at: expiresAtIso,
        },
      },
      scopedRedactor,
    );

    return {
      proxy_id: proxyId,
      proxy_url: proxyUrl,
      account_id: input.accountId,
      allowed_methods: [...proxyConfig.allowed_methods],
      allowed_path_prefixes: [...proxyConfig.allowed_path_prefixes],
      expires_at: expiresAtIso,
    };
  }

  async closeSession(
    proxyId: string,
    reason: "EXPLICIT_CLOSE" | "TTL_EXPIRED" | "SERVER_SHUTDOWN" = "EXPLICIT_CLOSE",
  ): Promise<CloseProxyResult> {
    const session = this.#sessions.get(proxyId);
    if (!session) {
      throw new BrokerSafeError(
        "ACCOUNT_NOT_FOUND",
        "Ephemeral proxy session not found or already closed.",
      );
    }
    if (session.closePromise) {
      return await session.closePromise;
    }

    session.state = "CLOSING";
    if (session.timer) {
      clearTimeout(session.timer);
      session.timer = null;
    }

    session.closePromise = (async (): Promise<CloseProxyResult> => {
      try {
        await new Promise<void>((resolve) => {
          session.server.close(() => resolve());
          session.server.closeAllConnections?.();
        });
      } finally {
        session.state = "CLOSED";
        session.secretBox.scrub();
        this.#sessions.delete(proxyId);
      }

      await this.#activityLog.record(
        {
          action: "ephemeral_proxy:close",
          account_id: session.accountId,
          status: "SUCCESS",
          metadata: {
            proxy_id: session.proxyId,
            reason,
            request_count: session.requestCount,
            blocked_request_count: session.blockedRequestCount,
          },
        },
        session.scopedRedactor,
      );
      session.scopedRedactor.clearEphemeral();

      return {
        proxy_id: session.proxyId,
        status: "CLOSED",
        account_id: session.accountId,
        request_count: session.requestCount,
        blocked_request_count: session.blockedRequestCount,
      };
    })();

    return await session.closePromise;
  }

  async closeAll(
    reason: "SERVER_SHUTDOWN" | "EXPLICIT_CLOSE" = "SERVER_SHUTDOWN",
  ): Promise<void> {
    const ids = [...this.#sessions.keys()];
    await Promise.allSettled(ids.map((id) => this.closeSession(id, reason)));
  }

  async #handleRequest(
    session: ActiveProxySession,
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    if (session.state !== "ACTIVE" || Date.now() >= session.expiresAtMs) {
      this.#sendJsonError(res, 410, "PROXY_EXPIRED", "Ephemeral proxy has expired.");
      void this.closeSession(session.proxyId, "TTL_EXPIRED");
      return;
    }

    const method = (req.method ?? "GET").toUpperCase();
    if (method === "CONNECT") {
      await this.#recordBlocked(session, method, "/", "SSRF_BLOCKED");
      this.#sendJsonError(res, 405, "SSRF_BLOCKED", "CONNECT tunneling is forbidden.");
      return;
    }

    const rawUrl = req.url ?? "";
    if (
      !rawUrl.startsWith("/") ||
      rawUrl.startsWith("//") ||
      /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawUrl) ||
      /[\r\n\0\\]/.test(rawUrl)
    ) {
      await this.#recordBlocked(session, method, "<invalid-url>", "SSRF_BLOCKED");
      this.#sendJsonError(
        res,
        400,
        "SSRF_BLOCKED",
        "Absolute URLs and authority overrides are blocked.",
      );
      return;
    }

    const hostHeader = req.headers.host;
    if (hostHeader !== undefined) {
      const normalized = hostHeader.trim().toLowerCase();
      if (
        normalized !== `127.0.0.1:${session.port}` &&
        normalized !== `localhost:${session.port}`
      ) {
        await this.#recordBlocked(session, method, rawUrl, "HOST_OVERRIDE_BLOCKED");
        this.#sendJsonError(
          res,
          400,
          "HOST_OVERRIDE_BLOCKED",
          "Host header override is blocked.",
        );
        return;
      }
    }

    const pathPart = rawUrl.split("?")[0] ?? rawUrl;
    if (
      pathPart.includes("..") ||
      /%2e/i.test(pathPart) ||
      /%00/i.test(rawUrl)
    ) {
      await this.#recordBlocked(
        session,
        method,
        "<traversal>",
        "PATH_TRAVERSAL_BLOCKED",
      );
      this.#sendJsonError(
        res,
        400,
        "PATH_TRAVERSAL_BLOCKED",
        "Path traversal sequences are blocked.",
      );
      return;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl, "http://127.0.0.1");
    } catch {
      this.#sendJsonError(res, 400, "INVALID_REQUEST", "Malformed request path.");
      return;
    }

    const prefixOk = session.proxyConfig.allowed_path_prefixes.some((p) =>
      parsedUrl.pathname.startsWith(p),
    );
    if (!prefixOk) {
      await this.#recordBlocked(
        session,
        method,
        parsedUrl.pathname,
        "PATH_NOT_ALLOWED",
      );
      this.#sendJsonError(
        res,
        403,
        "PATH_NOT_ALLOWED",
        "Requested path is outside allowed_path_prefixes.",
      );
      return;
    }

    if (
      !session.proxyConfig.allowed_methods.includes(
        method as (typeof session.proxyConfig.allowed_methods)[number],
      )
    ) {
      await this.#recordBlocked(
        session,
        method,
        parsedUrl.pathname,
        "METHOD_NOT_ALLOWED",
      );
      this.#sendJsonError(
        res,
        405,
        "METHOD_NOT_ALLOWED",
        `Method '${method}' is not allowed.`,
      );
      return;
    }

    let requestBody: Buffer;
    try {
      requestBody = await this.#readLimit(req, this.#maxBodyBytes);
    } catch (err) {
      const tooLarge = err instanceof Error && err.message === "BODY_TOO_LARGE";
      this.#sendJsonError(
        res,
        tooLarge ? 413 : 400,
        tooLarge ? "PAYLOAD_TOO_LARGE" : "INVALID_REQUEST",
        tooLarge ? "Request body too large." : "Invalid request body.",
      );
      return;
    }

    if (session.state !== "ACTIVE" || Date.now() >= session.expiresAtMs) {
      this.#sendJsonError(res, 410, "PROXY_EXPIRED", "Ephemeral proxy has expired.");
      void this.closeSession(session.proxyId, "TTL_EXPIRED");
      return;
    }

    session.requestCount += 1;

    try {
      await this.#forward(
        session,
        method,
        parsedUrl.pathname + parsedUrl.search,
        parsedUrl.pathname,
        req.headers,
        requestBody,
        res,
      );
    } catch {
      if (!res.headersSent) {
        this.#sendJsonError(
          res,
          502,
          "TARGET_UNREACHABLE",
          "Upstream target request failed.",
        );
      }
    }
  }

  async #forward(
    session: ActiveProxySession,
    method: string,
    outboundPathWithQuery: string,
    auditPathOnly: string,
    inboundHeaders: http.IncomingHttpHeaders,
    requestBody: Buffer,
    res: http.ServerResponse,
  ): Promise<void> {
    const outboundHeaders: Record<string, string | string[]> = {};
    const authHeaderLower =
      session.proxyConfig.auth_injection.type === "header"
        ? session.proxyConfig.auth_injection.header_name.toLowerCase()
        : undefined;

    for (const [rawKey, val] of Object.entries(inboundHeaders)) {
      const k = rawKey.toLowerCase();
      if (
        val === undefined ||
        STRIPPED_INBOUND_HEADERS.has(k) ||
        k === authHeaderLower
      ) {
        continue;
      }
      outboundHeaders[k] = val;
    }

    const upstreamPort = Number(
      session.upstreamUrl.port ||
        (session.upstreamUrl.protocol === "https:" ? 443 : 80),
    );
    outboundHeaders["host"] = session.upstreamUrl.host;
    if (requestBody.byteLength > 0) {
      outboundHeaders["content-length"] = String(requestBody.byteLength);
    }

    await session.secretBox.withSecretBytes((secrets) => {
      const readField = (field: string): string => {
        const b = secrets[field];
        if (!b || b.byteLength === 0) {
          throw new BrokerSafeError(
            "PROXY_ERROR",
            `Missing secret field '${field}'.`,
          );
        }
        return Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString("utf8");
      };

      const ai = session.proxyConfig.auth_injection;
      switch (ai.type) {
        case "bearer":
          outboundHeaders["authorization"] = `Bearer ${readField(ai.field)}`;
          break;
        case "header":
          outboundHeaders[ai.header_name.toLowerCase()] = readField(ai.field);
          break;
        case "basic": {
          const encoded = Buffer.from(
            `${readField(ai.username_field)}:${readField(ai.password_field)}`,
            "utf8",
          ).toString("base64");
          outboundHeaders["authorization"] = `Basic ${encoded}`;
          break;
        }
      }
    });

    await new Promise<void>((resolve) => {
      const handleResponse = (upstreamRes: http.IncomingMessage) => {
        const status = upstreamRes.statusCode ?? 502;
        if (status >= 300 && status < 400) {
          upstreamRes.resume();
          upstreamRes.destroy();
          void this.#recordBlocked(
            session,
            method,
            auditPathOnly,
            "UPSTREAM_REDIRECT_BLOCKED",
          );
          this.#sendJsonError(
            res,
            502,
            "UPSTREAM_REDIRECT_BLOCKED",
            "Upstream redirects are blocked by security policy.",
          );
          resolve();
          return;
        }

        void (async () => {
          try {
            const rawBody = await this.#readLimit(upstreamRes, this.#maxBodyBytes);
            const redactedBody = session.scopedRedactor.redactString(
              rawBody.toString("utf8"),
            );
            const safeBody = Buffer.from(redactedBody, "utf8");

            const safeHeaders: Record<string, string | string[]> = {};
            for (const [rawK, rawV] of Object.entries(upstreamRes.headers)) {
              const k = rawK.toLowerCase();
              if (
                rawV === undefined ||
                STRIPPED_OUTBOUND_RESPONSE_HEADERS.has(k) ||
                SENSITIVE_RESPONSE_HEADER_NAME.test(k)
              ) {
                continue;
              }
              safeHeaders[k] = Array.isArray(rawV)
                ? rawV.map((item) => session.scopedRedactor.redactString(item))
                : session.scopedRedactor.redactString(rawV);
            }
            safeHeaders["content-length"] = String(safeBody.byteLength);

            await this.#activityLog.record(
              {
                action: "ephemeral_proxy:request",
                account_id: session.accountId,
                status: status < 500 ? "SUCCESS" : "FAILED",
                metadata: {
                  proxy_id: session.proxyId,
                  method,
                  path: auditPathOnly,
                  status_code: status,
                },
              },
              session.scopedRedactor,
            );

            res.writeHead(status, safeHeaders);
            res.end(safeBody);
            resolve();
          } catch {
            this.#sendJsonError(
              res,
              502,
              "UPSTREAM_RESPONSE_ERROR",
              "Failed to process upstream response.",
            );
            resolve();
          }
        })();
      };

      const upstreamReq =
        session.upstreamUrl.protocol === "https:"
          ? https.request(
              {
                hostname: session.upstreamUrl.hostname,
                port: upstreamPort,
                path: outboundPathWithQuery,
                method,
                headers: outboundHeaders,
                rejectUnauthorized: true,
                timeout: this.#upstreamTimeoutMs,
              },
              handleResponse,
            )
          : http.request(
              {
                hostname: session.upstreamUrl.hostname,
                port: upstreamPort,
                path: outboundPathWithQuery,
                method,
                headers: outboundHeaders,
                timeout: this.#upstreamTimeoutMs,
              },
              handleResponse,
            );

      upstreamReq.on("timeout", () => {
        upstreamReq.destroy();
        if (!res.headersSent) {
          this.#sendJsonError(
            res,
            504,
            "UPSTREAM_TIMEOUT",
            "Upstream target timed out.",
          );
        }
        resolve();
      });

      upstreamReq.on("error", () => {
        if (!res.headersSent) {
          this.#sendJsonError(
            res,
            502,
            "TARGET_UNREACHABLE",
            "Upstream target unreachable.",
          );
        }
        resolve();
      });

      if (requestBody.byteLength > 0) {
        upstreamReq.write(requestBody);
      }
      upstreamReq.end();
    });
  }

  async #recordBlocked(
    session: ActiveProxySession,
    method: string,
    path: string,
    reasonCode: string,
  ): Promise<void> {
    session.blockedRequestCount += 1;
    await this.#activityLog.record(
      {
        action: "ephemeral_proxy:request",
        account_id: session.accountId,
        status: "DENIED",
        detail: reasonCode,
        metadata: {
          proxy_id: session.proxyId,
          method,
          path,
        },
      },
      session.scopedRedactor,
    );
  }

  async #readLimit(
    stream: NodeJS.ReadableStream,
    limitBytes: number,
  ): Promise<Buffer> {
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of stream) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.byteLength;
      if (total > limitBytes) {
        throw new Error("BODY_TOO_LARGE");
      }
      chunks.push(buf);
    }
    return chunks.length === 0 ? Buffer.alloc(0) : Buffer.concat(chunks);
  }

  #sendJsonError(
    res: http.ServerResponse,
    statusCode: number,
    errorCode: string,
    message: string,
  ): void {
    if (res.headersSent) {
      return;
    }
    const payload = Buffer.from(
      JSON.stringify({ error_code: errorCode, message }),
      "utf8",
    );
    res.writeHead(statusCode, {
      "Content-Type": "application/json",
      "Content-Length": String(payload.byteLength),
    });
    res.end(payload);
  }
}
