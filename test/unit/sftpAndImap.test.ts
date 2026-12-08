import { mkdtemp, rm, writeFile } from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  LocalActivityLog,
  MemoryActivityLogSink,
} from "../../src/audit/localActivityLog.js";
import { ImapExecutor } from "../../src/executors/imapExecutor.js";
import { SftpExecutor } from "../../src/executors/sftpExecutor.js";
import { EncryptedFileVaultProvider } from "../../src/vault/encryptedFileVault.js";
import { PassphraseMasterKeyProvider } from "../../src/vault/masterKeyProvider.js";

describe("SftpExecutor & ImapExecutor", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (tempDirs.length > 0) {
      await rm(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it("lists remote files and enforces destructive confirmation when overwriting on SFTP upload", async () => {
    const rootDir = await mkdtemp(path.join(os.tmpdir(), "blindkey-sftp-ws-"));
    const vaultDir = await mkdtemp(path.join(os.tmpdir(), "blindkey-sftp-v-"));
    tempDirs.push(rootDir, vaultDir);

    const localArtifact = path.join(rootDir, "bundle.zip");
    await writeFile(localArtifact, "synthetic-build-artifact", "utf8");

    const vault = new EncryptedFileVaultProvider({
      vaultFilePath: path.join(vaultDir, "vault.enc"),
      keyProvider: new PassphraseMasterKeyProvider("passphrase-sftp-test"),
    });
    await vault.saveAccountMetadata({
      account_id: "deploy-sftp",
      username: "deployer",
      sftp: {
        protocol: "sftp",
        host: "sftp.staging.internal",
        port: 22,
        base_remote_dir: "/var/www/staging",
      },
    });
    await vault.setSecretFields("deploy-sftp", {
      password: "SFTP_CANARY_PASSWORD_1234",
    });

    const uploads: Array<{ localPath: string; remotePath: string }> = [];
    let remoteExists = true;

    const sftp = new SftpExecutor({
      vault,
      activityLog: new LocalActivityLog(new MemoryActivityLogSink()),
      allowedRoots: [rootDir],
      vaultHomeDir: vaultDir,
      clientFactory: async (input) => {
        expect(input.password).toBe("SFTP_CANARY_PASSWORD_1234");
        return {
          async list(remoteDir) {
            return [
              { name: "index.html", type: "file", size: 1024 },
              { name: remoteDir, type: "directory", size: 0 },
            ];
          },
          async exists() {
            return remoteExists;
          },
          async upload(localPath, remotePath) {
            uploads.push({ localPath, remotePath });
          },
          async close() {},
        };
      },
    });

    const listed = await sftp.list({ accountId: "deploy-sftp" });
    expect(listed.remote_dir).toBe("/var/www/staging");
    expect(listed.entries[0]?.name).toBe("index.html");

    // Existing remote file with overwrite:true requires confirm_destructive:true
    await expect(
      sftp.upload({
        accountId: "deploy-sftp",
        localPath: localArtifact,
        remotePath: "releases/bundle.zip",
        overwrite: true,
      }),
    ).rejects.toThrow(/confirm_destructive/i);

    const uploaded = await sftp.upload({
      accountId: "deploy-sftp",
      localPath: localArtifact,
      remotePath: "releases/bundle.zip",
      overwrite: true,
      confirmDestructive: true,
    });
    expect(uploaded).toEqual({
      account_id: "deploy-sftp",
      remote_path: "/var/www/staging/releases/bundle.zip",
      uploaded: true,
    });
    expect(uploads).toHaveLength(1);
  });

  it("extracts verification codes via IMAP, strips HTML/scripts, and tags untrusted email content", async () => {
    const vaultDir = await mkdtemp(path.join(os.tmpdir(), "blindkey-imap-v-"));
    tempDirs.push(vaultDir);

    const vault = new EncryptedFileVaultProvider({
      vaultFilePath: path.join(vaultDir, "vault.enc"),
      keyProvider: new PassphraseMasterKeyProvider("passphrase-imap-test"),
    });
    await vault.saveAccountMetadata({
      account_id: "builder-mail",
      email: "builder@example.com",
      imap: {
        host: "imap.example.com",
        port: 993,
        tls: true,
      },
    });
    await vault.setSecretFields("builder-mail", {
      app_password: "IMAP_CANARY_APP_PASSWORD_999",
    });

    const imap = new ImapExecutor({
      vault,
      activityLog: new LocalActivityLog(new MemoryActivityLogSink()),
      clientFactory: async (input) => {
        expect(input.password).toBe("IMAP_CANARY_APP_PASSWORD_999");
        return {
          async connect() {},
          async fetchRecentMessages() {
            return [
              {
                uid: 42,
                from: "noreply@github.com",
                subject: "Your GitHub verification code",
                dateIso: "2026-12-08T14:00:00.000Z",
                textBody:
                  "<script>alert('xss')</script><p>Use verification code <b>482910</b> within 10 minutes.</p>",
              },
              {
                uid: 41,
                from: "newsletter@spam.example",
                subject: "Weekly digest",
                dateIso: "2026-12-08T13:55:00.000Z",
                textBody: "No code here.",
              },
            ];
          },
          async logout() {},
        };
      },
    });

    const result = await imap.checkVerificationEmail({
      accountId: "builder-mail",
      fromDomain: "github.com",
    });
    expect(result.matches).toHaveLength(1);
    expect(result.matches[0]).toMatchObject({
      uid: 42,
      from: "noreply@github.com",
      extracted_codes: ["482910"],
      untrusted_email_content: true,
    });
    expect(result.matches[0]!.snippet).not.toContain("<script>");
    expect(result.matches[0]!.snippet).not.toContain("alert");
    expect(result.matches[0]!.snippet).toContain("482910");
  });
});
