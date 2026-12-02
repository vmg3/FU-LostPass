# FU-LostPass

**Small, compact, local, and auditable Linux password manager powered by Python 3 and GnuPG.**

Fork the repo and you have a home. No browser extensions, no auto-fill spyware, no subscriptions, no third-party Python packages, and no cloud middleman. FU-LostPass is free and always will be.

> **Important:** There is **no password recovery**. If you forget your MasterKey passphrase, no amount of anything will unlock your vault — delete it and start fresh. Requirements are GPG and your memory.

---

## Philosophy & Features

- **Minimal & zero-dependency:** Pure Python 3 standard library + vanilla HTML/CSS/JS + your system `gpg` binary (and optional `git`).
- **Two GPG encryption modes (guided setup included):**
  1. **GPG Keypair (Recommended):** Encrypts each entry to your personal GnuPG key (`gpg --full-generate-key`). GPG's native `pinentry` / `gpg-agent` handles unlocking.
  2. **Symmetric Passphrase (AES-256):** No GPG key setup needed — enter a master passphrase (minimum **10 characters**) once per session. Kept in RAM only and dropped from the app on Lock or Quit. Honest limit: Python strings cannot be zeroed, so this means "no longer reachable and no longer cached by gpg-agent", not "bytes scrubbed from RAM".
- **Lock actually locks:** Lock/Quit sends `RELOADAGENT` to `gpg-agent` — the command that clears the cached passphrase (a config reload does not, and the agent otherwise keeps a key usable for its default 10 min / 2 h window). Symmetric mode additionally runs with `--no-symkey-cache` as belt-and-braces.
- **No invisible prompts:** A local web server has no terminal, so a cold key would otherwise hang on a pinentry nobody can see. Reads now use the agent cache first and fail immediately with the exact command to prime it. If a graphical pinentry is configured, it is used instead:
  ```bash
  gpg -d vault/<site>/<account>.gpg >/dev/null   # prime once per session
  # or, to allow dialogs, add to ~/.gnupg/gpg-agent.conf:
  #   pinentry-program /usr/bin/pinentry-gnome3
  ```
- **Simple, transparent vault layout:**
  ```text
  vault/
    github/
      personal.gpg
      work.gpg
    protonmail/
      default.gpg
  ```
  One folder per site, supporting multiple accounts per site. Every entry holds **Site, Account, URL, Email, Username, Password, and optional Notes** inside its own `.gpg` file.
- **Fast search & `grep` (regex) filter:** Searches site folders and account labels instantly without decrypting anything until you click an entry.
- **Built-in password generator:** Cryptographically secure (`python3` `secrets` module) with length slider (10–64), character toggles, and entropy readout.
- **Clean exit & port release:** Clicking **Quit Server** (or pressing `Ctrl+C`) drops in-memory secrets, clears `gpg-agent`'s cached passphrase (`RELOADAGENT`), closes the socket immediately, releases the port, and exits cleanly with zero stray processes.
- **Optional GitHub SSH backup:** One-click **Git Backup** commits *only* encrypted `vault/` files and pushes over SSH to your private fork.
- **Built to be read and tweaked:** Every source file (`fu_lostpass.py`, `fu-lostpass`, `web/index.html`, `web/style.css`, `web/app.js`) is organized into clearly numbered sections with plain-English comments so you can inspect every line and verify nothing untoward is going on.

---

## Requirements (Linux)

- **Linux** (current target platform)
- **Python 3.9+** (`python3`)
- **GnuPG** (`gpg`)
- **Git + SSH** *(optional, for backing up your encrypted `vault/` to a private GitHub fork)*

Install on Debian / Ubuntu / Mint:
```bash
sudo apt update && sudo apt install -y python3 gnupg git
```

Install on Fedora:
```bash
sudo dnf install -y python3 gnupg2 git
```

Install on Arch:
```bash
sudo pacman -S python gnupg git
```

---

## Quick Start

1. **Make the launcher executable (if needed) and start FU-LostPass:**
   ```bash
   chmod +x ./fu-lostpass
   ./fu-lostpass
   ```
   Optional flags:
   - `./fu-lostpass --port 9000` — choose a preferred localhost port (default `8765`, auto-falls back if busy)
   - `./fu-lostpass --no-browser` — start without auto-opening your browser

2. **Follow the guided first-run Setup in your browser:**
   - **Option 1 — GPG Keypair (Recommended):**
     - If you already have a GPG secret key, FU-LostPass detects it automatically so you can pick it from the dropdown.
     - If you don't have one yet, open a terminal and run:
       ```bash
       gpg --full-generate-key
       ```
       Follow the prompts, set a strong **10+ character MasterKey passphrase** you will remember, then click **Re-scan Keys** in the setup screen.
   - **Option 2 — Symmetric Passphrase (AES-256):**
     - Choose **Symmetric Passphrase**, enter a **10+ character** master passphrase, confirm it, and click **Save Setup & Open Vault**.

3. **Add & manage entries:**
   - Click **+ New Entry**, fill in Site, Account, Email, Username, Password (or click **Generate**), and optional Notes.
   - Click **Save & Encrypt** (or press `Ctrl+S`).
   - Use the left search box (press `/` to focus) or tick **grep (regex)** to filter sites and accounts.

4. **Done? Lock & release the port:**
   - Click **Quit Server** in the top-right bar, or press `Ctrl+C` in the terminal.

---

## Optional Backup to GitHub (SSH)

Because `vault/` contains only GPG-encrypted `.gpg` files and `.gitignore` blocks `config.local.json` and plaintext files, you can safely back up your vault to a **private** GitHub fork:

1. Fork or create a **private** repository on GitHub.
2. Make sure SSH auth works with GitHub:
   ```bash
   ssh-keygen -t ed25519 -C "your-label"
   # Add ~/.ssh/id_ed25519.pub to GitHub -> Settings -> SSH and GPG keys
   ssh -T git@github.com
   ```
3. Point your local folder at your private fork:
   ```bash
   git remote add origin git@github.com:<your-username>/FU-LostPass.git
   ```
4. Whenever you add or change passwords, click **Git Backup -> Commit & Push Vault** in the UI (or run `git add vault/ && git commit -m "vault backup" && git push` manually).

---

## Security Model & How to Audit the Code

You don't have to trust a black box — the entire app is ~4 small, plain-text files with numbered sections:

| File | What's inside |
| :--- | :--- |
| `fu-lostpass` | 3-section bash launcher (`exec python3` so only one process runs) |
| `fu_lostpass.py` | 10 numbered sections: config, GPG wrapper, vault storage, CSPRNG generator, Git backup, session tokens, HTTP API, clean shutdown |
| `web/index.html` | 8 numbered UI sections (zero external scripts, fonts, or CDNs) |
| `web/style.css` | 7 numbered offline styling sections |
| `web/app.js` | 10 numbered vanilla-JS sections (zero `localStorage`/`sessionStorage` for secrets) |

Key security properties you can verify directly in `fu_lostpass.py`:
- **Localhost only (`SECTION 9`):** Binds strictly to `127.0.0.1` and verifies the `Host` header.
- **Cross-tab protection (`SECTION 7 & 8`):** Uses a random per-launch token (`/auth?token=...`) to set an `HttpOnly; SameSite=Strict` cookie plus an `X-CSRF-Token` header on every API call.
- **No plaintext on disk (`SECTION 3 & 4`):** Plaintext JSON is piped directly into `gpg` via `stdin`/`stdout` in memory; encrypted `.gpg` bytes are written atomically via `os.replace()` with `0600` permissions.
- **No passphrases in `ps aux` (`SECTION 3`):** Symmetric passphrases are passed over a private OS pipe (`--passphrase-fd`), never as CLI arguments.
- **Nothing personal committed (`.gitignore`):** `config.local.json` (your chosen mode / GPG recipient) is gitignored.

---

## Roadmap

- **Now (Linux):** Core Python 3 + GPG vault, Keypair & Symmetric modes, guided setup, grep/regex search, password generator, clean shutdown, Git SSH backup.
- **Future ideas:** Android / Termux support with optional Google Drive sync, clipboard auto-clear helper, and vault export/import tools.
