import { readdir, readFile } from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import * as readline from "node:readline";
import {
  FileActivityLogSink,
  LocalActivityLog,
} from "../audit/localActivityLog.js";
import { SftpExecutor } from "../executors/sftpExecutor.js";
import { EncryptedFileVaultProvider } from "../vault/encryptedFileVault.js";
import { createDefaultMasterKeyProvider } from "../vault/masterKeyProvider.js";

export function resolveVaultHomeDir(env: NodeJS.ProcessEnv = process.env): string {
  return env.BLINDKEY_LOCAL_HOME?.trim()
    ? path.resolve(env.BLINDKEY_LOCAL_HOME.trim())
    : path.join(os.homedir(), ".blindkey-local");
}

function promptVisible(rl: readline.Interface, question: string): Promise<string> {
  return new Promise((resolve) => {
    rl.question(question, (ans) => resolve(ans.trim()));
  });
}

function promptHidden(question: string): Promise<string> {
  return new Promise((resolve) => {
    process.stdout.write(question);
    const stdin = process.stdin;
    const wasRaw = stdin.isRaw;
    if (stdin.isTTY) {
      stdin.setRawMode(true);
    }
    stdin.resume();

    let value = "";
    const onData = (buf: Buffer) => {
      const ch = buf.toString("utf8");
      if (ch === "\r" || ch === "\n" || ch === "\u0004") {
        if (stdin.isTTY) {
          stdin.setRawMode(Boolean(wasRaw));
        }
        stdin.pause();
        stdin.removeListener("data", onData);
        process.stdout.write("\n");
        resolve(value);
        return;
      }
      if (ch === "\u0003") {
        if (stdin.isTTY) {
          stdin.setRawMode(Boolean(wasRaw));
        }
        process.stdout.write("\n");
        process.exit(130);
      }
      if (ch === "\u007f" || ch === "\b") {
        if (value.length > 0) {
          value = value.slice(0, -1);
        }
        return;
      }
      value += ch;
    };

    stdin.on("data", onData);
  });
}

function getFlagValue(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) {
    return undefined;
  }
  return args[idx + 1];
}

function extractEnvKeyFromBuffer(buf: Buffer, keyName: string): string | undefined {
  const text = buf.toString("utf8");
  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) {
      continue;
    }
    const k = trimmed.slice(0, eqIdx).trim();
    if (k !== keyName) {
      continue;
    }
    let val = trimmed.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }
    return val;
  }
  return undefined;
}

export async function runCli(args: readonly string[]): Promise<void> {
  const command = args[0] ?? "help";
  const homeDir = resolveVaultHomeDir(process.env);
  const vaultPath = path.join(homeDir, "vault.enc");
  const keyProvider = createDefaultMasterKeyProvider(homeDir, process.env);
  const vault = new EncryptedFileVaultProvider({
    vaultFilePath: vaultPath,
    keyProvider,
  });

  if (command === "init") {
    await vault.initialize();
    console.log(
      `Initialized encrypted vault at ${vaultPath} (unlock mode: ${keyProvider.mode}).`,
    );
    return;
  }

  if (command === "list") {
    const accounts = await vault.listAccounts();
    console.log(JSON.stringify(accounts, null, 2));
    return;
  }

  if (command === "add") {
    const accountId = args[1];
    if (!accountId) {
      console.error("Usage: blindkey-local cli add <account_id>");
      process.exit(1);
    }
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
    });
    try {
      const project = await promptVisible(rl, "Project (optional): ");
      const platform = await promptVisible(rl, "Platform (optional): ");
      const email = await promptVisible(rl, "Email (optional): ");
      const username = await promptVisible(rl, "Username (optional): ");
      const loginUrl = await promptVisible(rl, "Login URL (https://..., optional): ");
      rl.close();

      const password = await promptHidden(
        "Password / API Key (hidden, optional - press Enter to skip): ",
      );
      const totpSeed = await promptHidden(
        "TOTP Base32 seed or otpauth:// URI (hidden, optional - press Enter to skip): ",
      );

      await vault.saveAccountMetadata(
        {
          account_id: accountId,
          ...(project ? { project } : {}),
          ...(platform ? { platform } : {}),
          ...(email ? { email } : {}),
          ...(username ? { username } : {}),
          ...(loginUrl ? { login_url: loginUrl } : {}),
        },
        { confirmDestructive: true },
      );

      const secretFields: Record<string, string> = {};
      if (password) {
        secretFields.password = password;
      }
      if (totpSeed) {
        secretFields.totp_secret = totpSeed;
      }
      if (Object.keys(secretFields).length > 0) {
        await vault.setSecretFields(accountId, secretFields, {
          confirmDestructive: true,
        });
      }

      console.log(
        `Saved account '${accountId}' into encrypted vault (${Object.keys(secretFields).length} secret field(s) stored; zero plaintext logged).`,
      );
    } finally {
      rl.close();
    }
    return;
  }

  if (command === "add-ftp") {
    const accountId = args[1];
    if (!accountId) {
      console.error("Usage: blindkey-local cli add-ftp <account_id>");
      process.exit(1);
    }
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
    });
    try {
      const protocolRaw = (
        await promptVisible(rl, "Protocol (ftps or sftp) [ftps]: ")
      ).toLowerCase();
      const protocol = protocolRaw === "sftp" ? "sftp" : "ftps";
      const host = await promptVisible(rl, "Host (e.g. server366.web-hosting.com): ");
      const defaultPort = protocol === "sftp" ? "22" : "21";
      const portRaw = await promptVisible(rl, `Port [${defaultPort}]: `);
      const port = Number(portRaw || defaultPort);
      const baseRemoteDir =
        (await promptVisible(
          rl,
          "Remote target directory [/public_html/blindkey]: ",
        )) || "/public_html/blindkey";
      const username = await promptVisible(rl, "FTP/SFTP Username: ");
      rl.close();

      const password = await promptHidden("FTP/SFTP Password (hidden): ");
      if (!host || !username || !password) {
        console.error("Host, username, and password are required.");
        process.exit(1);
      }

      await vault.saveAccountMetadata(
        {
          account_id: accountId,
          platform: protocol,
          username,
          sftp: {
            protocol,
            host,
            port,
            base_remote_dir: baseRemoteDir,
            ...(protocol === "ftps" ? { tls_verify: true as const } : {}),
          },
        },
        { confirmDestructive: true },
      );

      await vault.setSecretFields(
        accountId,
        { password },
        { confirmDestructive: true },
      );

      console.log(
        `Saved ${protocol.toUpperCase()} account '${accountId}' (${host}:${port} -> ${baseRemoteDir}) with zero plaintext logged.`,
      );
    } finally {
      rl.close();
    }
    return;
  }

  if (command === "import-ftp-env") {
    const accountId = args[1];
    const envFile = getFlagValue(args, "--env-file");
    const envKey = getFlagValue(args, "--env-key");
    const host = getFlagValue(args, "--host");
    const portRaw = getFlagValue(args, "--port");
    const username = getFlagValue(args, "--user");
    const protocolRaw = (getFlagValue(args, "--protocol") ?? "ftps").toLowerCase();
    const protocol = protocolRaw === "sftp" ? "sftp" : "ftps";
    const remoteDir = getFlagValue(args, "--remote-dir") ?? "/";

    if (!accountId || !envFile || !envKey || !host || !username) {
      console.error(
        "Usage: blindkey-local cli import-ftp-env <account_id> --env-file <path> --env-key <KEY> --host <host> --port <port> --user <user> [--protocol ftps|sftp] [--remote-dir /]",
      );
      process.exit(1);
    }

    const port = Number(portRaw ?? (protocol === "sftp" ? "22" : "21"));
    const rawBuf = await readFile(path.resolve(envFile));
    let secretVal: string | undefined;
    try {
      secretVal = extractEnvKeyFromBuffer(rawBuf, envKey);
      if (!secretVal) {
        console.error(`Key '${envKey}' was not found or is empty in env file.`);
        process.exit(1);
      }

      await vault.saveAccountMetadata(
        {
          account_id: accountId,
          platform: protocol,
          username,
          sftp: {
            protocol,
            host,
            port,
            base_remote_dir: remoteDir,
            ...(protocol === "ftps" ? { tls_verify: true as const } : {}),
          },
        },
        { confirmDestructive: true },
      );

      await vault.setSecretFields(
        accountId,
        { password: secretVal },
        { confirmDestructive: true },
      );

      console.log(
        `Imported ${protocol.toUpperCase()} account '${accountId}' (${host}:${port} -> ${remoteDir}) from env file into encrypted vault with zero plaintext logged.`,
      );
    } finally {
      rawBuf.fill(0);
      secretVal = undefined;
    }
    return;
  }

  if (command === "list-remote") {
    const accountId = args[1];
    const remotePath = args[2];
    if (!accountId) {
      console.error("Usage: blindkey-local cli list-remote <account_id> [remote_path]");
      process.exit(1);
    }
    const activityLog = new LocalActivityLog(
      new FileActivityLogSink(path.join(homeDir, "activity.jsonl")),
    );
    const sftp = new SftpExecutor({
      vault,
      activityLog,
      allowedRoots: [process.cwd()],
      vaultHomeDir: homeDir,
    });
    const res = await sftp.list({ accountId, remotePath });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (command === "upload-dir") {
    const accountId = args[1];
    const localDir = args[2];
    if (!accountId || !localDir) {
      console.error(
        "Usage: blindkey-local cli upload-dir <account_id> <local_dir> [--overwrite]",
      );
      process.exit(1);
    }
    const overwrite = args.includes("--overwrite");
    const absDir = path.resolve(localDir);
    const entries = await readdir(absDir, { withFileTypes: true });
    const files = entries.filter((e) => e.isFile()).map((e) => e.name);
    if (files.length === 0) {
      console.error(`No files found in ${absDir}`);
      process.exit(1);
    }

    const activityLog = new LocalActivityLog(
      new FileActivityLogSink(path.join(homeDir, "activity.jsonl")),
    );
    const sftp = new SftpExecutor({
      vault,
      activityLog,
      allowedRoots: [absDir],
      vaultHomeDir: homeDir,
    });

    for (const fileName of files) {
      const res = await sftp.upload({
        accountId,
        localPath: path.join(absDir, fileName),
        remotePath: fileName,
        overwrite,
        confirmDestructive: overwrite,
      });
      console.log(`Uploaded ${fileName} -> ${res.remote_path}`);
    }
    return;
  }

  if (command === "delete") {
    const accountId = args[1];
    if (!accountId) {
      console.error("Usage: blindkey-local cli delete <account_id> --yes");
      process.exit(1);
    }
    const confirmed = args.includes("--yes");
    await vault.deleteAccount(accountId, { confirmDestructive: confirmed });
    console.log(`Deleted account '${accountId}'.`);
    return;
  }

  if (command === "mcp-config") {
    const entryScript = path.resolve("dist/index.js").replaceAll("\\", "/");
    console.log(
      JSON.stringify(
        {
          mcpServers: {
            "blindkey-local": {
              command: "node",
              args: [entryScript],
              env: {
                BLINDKEY_LOCAL_HOME: homeDir.replaceAll("\\", "/"),
                BLINDKEY_LOCAL_ALLOWED_ROOTS: process.cwd().replaceAll("\\", "/"),
              },
            },
          },
        },
        null,
        2,
      ),
    );
    return;
  }

  console.log(
    [
      "blindkey-local CLI (out-of-band secret management)",
      "",
      "Commands:",
      "  init                 Initialize encrypted local vault",
      "  add <account_id>     Interactively add account metadata + hidden secrets",
      "  add-ftp <id>         Interactively add FTPS/SFTP account + hidden password",
      "  import-ftp-env <id>  Import FTPS/SFTP password from an .env file without shell echo",
      "  list-remote <id>     List remote FTPS/SFTP directory via encrypted vault",
      "  upload-dir <id> <dir> [--overwrite]  Upload local static files via encrypted vault",
      "  list                 List accounts (metadata only, zero secrets)",
      "  delete <id> --yes    Remove an account from the vault",
      "  mcp-config           Print Claude Code / Antigravity MCP JSON snippet",
    ].join("\n"),
  );
}
