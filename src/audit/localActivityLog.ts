import { randomUUID } from "node:crypto";
import { appendFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import { Redactor, type RedactionFilter } from "../security/redactor.js";

export interface ActivityLogSink {
  write(ndjsonLine: string): Promise<void>;
}

export class FileActivityLogSink implements ActivityLogSink {
  readonly #filePath: string;
  #dirEnsured = false;

  constructor(filePath: string) {
    this.#filePath = filePath;
  }

  async write(ndjsonLine: string): Promise<void> {
    if (!this.#dirEnsured) {
      await mkdir(dirname(this.#filePath), { recursive: true, mode: 0o700 });
      this.#dirEnsured = true;
    }
    await appendFile(this.#filePath, `${ndjsonLine}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
  }
}

export class MemoryActivityLogSink implements ActivityLogSink {
  readonly lines: string[] = [];

  async write(ndjsonLine: string): Promise<void> {
    this.lines.push(ndjsonLine);
  }
}

export interface ActivityEventInput {
  readonly action: string;
  readonly account_id: string;
  readonly status: "SUCCESS" | "DENIED" | "FAILED" | "NEEDS_HUMAN_CHALLENGE";
  readonly detail?: string;
  readonly metadata?: Record<string, unknown>;
}

export class LocalActivityLog {
  readonly #sink: ActivityLogSink;
  readonly #defaultRedactor: Redactor;

  constructor(sink: ActivityLogSink, defaultRedactor = new Redactor()) {
    this.#sink = sink;
    this.#defaultRedactor = defaultRedactor;
  }

  async record(
    input: ActivityEventInput,
    scopedRedactor?: RedactionFilter,
  ): Promise<void> {
    const redactor = scopedRedactor ?? this.#defaultRedactor;
    const entry = {
      event_id: randomUUID(),
      timestamp: new Date().toISOString(),
      action: input.action,
      account_id: input.account_id,
      status: input.status,
      ...(input.detail ? { detail: input.detail } : {}),
      ...(input.metadata ? { metadata: input.metadata } : {}),
    };

    const redactedObj = redactor.redactValue(entry);
    const serialized = JSON.stringify(redactedObj);
    const finalLine = redactor.redactString(serialized);

    try {
      await this.#sink.write(finalLine);
    } catch {
      // Lightweight local activity log should not swallow core secretless guarantees,
      // nor dump raw paths/errors; write minimal stderr warning on failure.
      process.stderr.write(
        `${JSON.stringify({
          level: "WARN",
          timestamp: new Date().toISOString(),
          message: "Failed to write local activity log record.",
        })}\n`,
      );
    }
  }
}
