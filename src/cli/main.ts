import * as os from "node:os";
import * as path from "node:path";
import * as readline from "node:readline";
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
      "  list                 List accounts (metadata only, zero secrets)",
      "  delete <id> --yes    Remove an account from the vault",
      "  mcp-config           Print Claude Code / Antigravity MCP JSON snippet",
    ].join("\n"),
  );
}
