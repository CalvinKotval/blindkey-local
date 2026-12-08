# `blindkey-local` — Secretless Credential & Browser-Login MCP Server

A local-first, zero-enterprise-friction **secretless credential, browser-login, and builder automation MCP server** for solo developers using **Claude Code** and **Google Antigravity**.

- **Zero enterprise ceremony:** No change tickets, no maker-checker approvals, no SIEM boilerplate.
- **Secretless by design:** Passwords, API keys, and TOTP seeds live in an encrypted local AES-256-GCM vault (`%USERPROFILE%\.blindkey-local\vault.enc`, unlocked on Windows via DPAPI or `BLINDKEY_MASTER_PASSPHRASE` + `scrypt`) and **never enter LLM context, tool outputs, errors, or logs**.
- **Isolated browser logins:** `open_authenticated_session` opens a persistent per-account Chromium profile, fills username/password/live 6-digit TOTP directly into the DOM from `SecretBox`, scrubs memory, and pauses cleanly (`NEEDS_HUMAN_CHALLENGE`) if a CAPTCHA appears.
- **Wire-level API proxy & SFTP/IMAP helpers:** `open_ephemeral_proxy`, `sftp_list`, `sftp_upload` (with workspace path jail), and `check_verification_email` (stripped/redacted OTP extraction).

---

## Setup & Out-of-Band Account Onboarding

```bash
npm install
npm run typecheck
npm run build
npm test

# 1. Initialize encrypted vault at ~/.blindkey-local/vault.enc (Windows DPAPI auto-unlock)
node dist/index.js cli init

# 2. Add an account out-of-band (hidden terminal prompt — secrets never touch chat history)
node dist/index.js cli add my-brand-portal
```

---

## Connect to Claude Code & Google Antigravity

Print your ready-to-paste MCP config:

```bash
node dist/index.js cli mcp-config
```

```json
{
  "mcpServers": {
    "blindkey-local": {
      "command": "node",
      "args": ["/path/to/blindkey-local/dist/index.js"],
      "env": {
        "BLINDKEY_LOCAL_HOME": "C:/Users/YourName/.blindkey-local",
        "BLINDKEY_LOCAL_ALLOWED_ROOTS": "C:/Users/YourName/Projects"
      }
    }
  }
}
```

### Environment Variables

| Variable | Description | Default |
| :--- | :--- | :--- |
| `BLINDKEY_LOCAL_HOME` | Vault, browser profiles, and `activity.jsonl` directory | `%USERPROFILE%\.blindkey-local` |
| `BLINDKEY_LOCAL_ALLOWED_ROOTS` | Comma-separated workspace roots permitted for `sftp_upload` | Current working directory |
| `BLINDKEY_MASTER_PASSPHRASE` | Optional passphrase override (`scrypt`) instead of Windows DPAPI | *(Windows DPAPI on Win32)* |
| `BLINDKEY_LOCAL_BROWSER_PATH` | Optional explicit Chromium executable path | Auto-detects Chrome / Edge |

---

## MCP Tool Surface (10 Tools)

1. `list_accounts(project?, brand?, persona?, platform?, search?)` — Metadata and capability flags only.
2. `save_account(...)` — Save or update account metadata (`login_url`, `api_proxy`, `sftp`, `imap`).
3. `generate_secret(account_id, field?, length?, charset?, confirm_destructive?)` — Generates high-entropy secrets in-process and stores them directly in the encrypted vault without returning plaintext.
4. `open_authenticated_session(account_id, headless?, expose_cdp?)` — Persistent isolated Chromium login + RFC 6238 TOTP DOM fill (optional localhost CDP handoff).
5. `close_authenticated_session(session_id)` — Closes a browser session.
6. `open_ephemeral_proxy(account_id, ttl_seconds?)` — Loopback HTTP proxy (`127.0.0.1:<port>`) injecting `Bearer`/`Header`/`Basic` auth on the wire while blocking SSRF and redirects.
7. `close_ephemeral_proxy(proxy_id)` — Tears down proxy and scrubs `SecretBox`.
8. `sftp_list(account_id, remote_path?)` — Secretless SFTP/FTPS directory listing.
9. `sftp_upload(account_id, local_path, remote_path, overwrite?, confirm_destructive?)` — Path-jailed upload (`vault.enc` and `~/.ssh` unconditionally blocked).
10. `check_verification_email(account_id, from_domain?, subject_contains?, since_minutes?, mailbox?)` — Secretless TLS IMAP check returning extracted verification codes + redacted snippets (`untrusted_email_content: true`).

---

## Bitwarden / 1Password Extension Point

All tools depend on `WritableSecretProvider` ([writableSecretProvider.ts](src/vault/writableSecretProvider.ts)). Stub adapters in [externalCliAdapters.ts](src/vault/externalCliAdapters.ts) (`BitwardenCliSecretProvider`, `OnePasswordCliSecretProvider`) provide a clean swap boundary when you want to back `blindkey-local` with Bitwarden (`bw`) or 1Password (`op`).
