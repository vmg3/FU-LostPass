#!/usr/bin/env python3
"""
FU-LostPass — Small, Compact, Local GPG Password Manager (Linux)
================================================================

Designed to be easy to read, audit, and customize. Every section is numbered
so you can jump straight to the part you want to inspect or change, and verify
for yourself that nothing untoward is happening.

Zero external Python packages required (standard library + system `gpg`, plus
optional `git` if you choose to use the SSH backup button).

Security guarantees built into this file:
  - Binds ONLY to 127.0.0.1 (localhost), never exposed to your LAN/internet.
  - Protects API calls with a random per-launch auth token + HttpOnly cookie +
    CSRF header + Host validation (blocks other browser tabs from talking to it).
  - Plaintext passwords NEVER touch disk — all data is piped straight to/from
    `gpg` in memory via stdin/stdout.
  - In symmetric mode, passphrases are sent to `gpg` over a private OS pipe
    (`--passphrase-fd`), never on the command line (invisible to `ps aux`).
  - Clean shutdown via UI "Quit Server" or Ctrl+C immediately closes the socket,
    releases the port, drops in-memory state, and exits cleanly.
  - Lock sends RELOADAGENT to gpg-agent so the cached passphrase is actually
    dropped (gpgconf --reload, the previous behaviour, only reloads config).
  - A cold key never hangs the UI waiting for a pinentry the server cannot show:
    decrypt uses the agent cache first, then fails with the prime command.

Table of Contents:
  SECTION 1:  IMPORTS, CONSTANTS & PATHS
  SECTION 2:  LOCAL CONFIGURATION (config.local.json)
  SECTION 3:  GPG CRYPTOGRAPHY ENGINE (Keypair + Symmetric AES-256)
  SECTION 4:  VAULT STORAGE (vault/<site>/<account>.gpg)
  SECTION 5:  PASSWORD GENERATOR (CSPRNG via Python `secrets`)
  SECTION 6:  OPTIONAL GIT SSH BACKUP
  SECTION 7:  IN-MEMORY SESSION STATE & SECURITY TOKENS
  SECTION 8:  HTTP SERVER HANDLER & JSON API ROUTES
  SECTION 9:  SERVER LIFECYCLE, PORT BINDING & CLEAN SHUTDOWN
  SECTION 10: CLI ENTRYPOINT
"""

# ============================================================================
# SECTION 1: IMPORTS, CONSTANTS & PATHS
# ============================================================================

import argparse
from datetime import datetime, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse
import webbrowser

APP_NAME = "FU-LostPass"
APP_VERSION = "0.1.1"

# Always bind strictly to loopback (this machine only).
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765

# Minimum passphrase length enforced for symmetric mode (per project rules).
MIN_PASSPHRASE_LENGTH = 10

# Maximum accepted JSON request body size (256 KiB is plenty for a single entry).
MAX_REQUEST_BYTES = 256 * 1024

# All paths are anchored to this script's directory so running from anywhere works.
BASE_DIR = Path(__file__).resolve().parent
VAULT_DIR = BASE_DIR / "vault"
TRASH_DIR = VAULT_DIR / ".trash"  # Deleted entries are moved here, not unlinked.
WEB_DIR = BASE_DIR / "web"
CONFIG_FILE = BASE_DIR / "config.local.json"  # Gitignored: never committed.

COOKIE_NAME = "fu_lostpass_session"


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format (seconds precision)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ensure_vault_dirs() -> None:
    """Create vault/ and vault/.trash/ owner-only (0700): file names are metadata."""
    for path in (VAULT_DIR, TRASH_DIR):
        path.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def rel_path(path: Path) -> str:
    """Human-facing path for messages: relative to the app folder, never raw input."""
    try:
        return str(path.resolve().relative_to(BASE_DIR))
    except (OSError, ValueError):
        return path.name


# ============================================================================
# SECTION 2: LOCAL CONFIGURATION (config.local.json)
# ============================================================================
# Your encryption preference (keypair recipient or symmetric mode) lives ONLY
# in `config.local.json`, which is listed in `.gitignore`. That way your email
# or GPG fingerprint is never hardcoded in source code or leaked into commits.
#
# IMPORTANT: In symmetric mode, the master passphrase is NEVER written to
# `config.local.json` or any file on disk. It exists only in RAM while unlocked.

def load_config() -> dict | None:
    """Load local configuration if it exists and is valid JSON, else None."""
    if not CONFIG_FILE.exists():
        return None
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("mode") in ("keypair", "symmetric"):
            return data
    except (OSError, json.JSONDecodeError):
        return None
    return None


def save_config(config: dict) -> dict:
    """Write local configuration with owner-only permissions (0600)."""
    clean = {
        "mode": config["mode"],
        "gpg_recipient": config.get("gpg_recipient", "").strip(),
        "gpg_uid": config.get("gpg_uid", "").strip(),
        "updated_at": utc_now_iso(),
    }
    tmp_path = CONFIG_FILE.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, CONFIG_FILE)
    return clean


# ============================================================================
# SECTION 3: GPG CRYPTOGRAPHY ENGINE (Keypair + Symmetric AES-256)
# ============================================================================
# Every encryption and decryption call pipes plaintext directly into/out of
# the system `gpg` binary in memory. No plaintext file is ever created on disk.

class CryptoError(Exception):
    """Raised when GPG fails to encrypt, decrypt, or parse an entry."""


def get_gpg_info() -> dict:
    """Check whether `gpg` is installed and return its version string."""
    gpg_path = shutil.which("gpg")
    if not gpg_path:
        return {"installed": False, "path": None, "version": None}
    try:
        proc = subprocess.run(
            [gpg_path, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        first_line = proc.stdout.splitlines()[0].strip() if proc.stdout else "gpg"
        return {"installed": True, "path": gpg_path, "version": first_line}
    except (OSError, subprocess.SubprocessError):
        return {"installed": False, "path": gpg_path, "version": None}


def list_gpg_secret_keys() -> list[dict]:
    """
    List private GPG keys available in the user's local keyring.

    Uses GPG's machine-readable `--with-colons` output:
      - `sec` starts a primary secret key block.
      - The FIRST `fpr` immediately following `sec` is that primary key's
        full fingerprint (subkey `ssb` fingerprints are ignored).
      - The FIRST `uid` gives the human-readable "Name <email>" label.
    """
    if not shutil.which("gpg"):
        return []

    proc = subprocess.run(
        ["gpg", "--list-secret-keys", "--with-colons", "--keyid-format", "LONG"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        return []

    keys: list[dict] = []
    current: dict | None = None
    in_primary = False

    for line in proc.stdout.splitlines():
        fields = line.split(":")
        record_type = fields[0] if fields else ""

        if record_type == "sec":
            if current and current.get("fingerprint"):
                keys.append(current)
            current = {
                "key_id": fields[4] if len(fields) > 4 else "",
                "fingerprint": "",
                "uid": "",
                "created": fields[5] if len(fields) > 5 else "",
            }
            in_primary = True
        elif record_type == "ssb":
            # Stop recording primary fingerprint once we reach subkeys.
            in_primary = False
        elif record_type == "fpr" and current is not None and in_primary:
            if not current["fingerprint"] and len(fields) > 9:
                current["fingerprint"] = fields[9]
        elif record_type == "uid" and current is not None:
            # Prefer the first non-revoked UID label.
            validity = fields[1] if len(fields) > 1 else ""
            if not current["uid"] and validity != "r" and len(fields) > 9:
                current["uid"] = fields[9]

    if current and current.get("fingerprint"):
        keys.append(current)

    return keys


def _run_gpg_with_passphrase(
    gpg_args: list[str],
    stdin_bytes: bytes,
    passphrase: str,
) -> subprocess.CompletedProcess:
    """
    Run GPG in loopback mode, feeding the passphrase through a private OS pipe.

    Why a pipe (`--passphrase-fd`) instead of `--passphrase <text>`?
    Command-line arguments are visible to other local processes via `ps aux`
    and `/proc/<pid>/cmdline`. A pipe file descriptor keeps the passphrase
    strictly between Python and GPG in kernel memory.
    """
    if "\n" in passphrase or "\r" in passphrase:
        raise CryptoError("Passphrase cannot contain line breaks.")

    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, (passphrase + "\n").encode("utf-8"))
        os.close(write_fd)
        write_fd = -1

        cmd = [
            "gpg",
            "--batch",
            "--yes",
            "--no-tty",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            str(read_fd),
            *gpg_args,
        ]
        return subprocess.run(
            cmd,
            input=stdin_bytes,
            capture_output=True,
            pass_fds=(read_fd,),
            timeout=30,
            check=False,
        )
    finally:
        if write_fd != -1:
            os.close(write_fd)
        os.close(read_fd)


def encrypt_entry(
    payload: dict,
    config: dict,
    passphrase: str | None = None,
) -> bytes:
    """Encrypt a JSON entry dictionary into raw binary GPG ciphertext."""
    plaintext = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
    mode = config.get("mode")

    if mode == "keypair":
        recipient = config.get("gpg_recipient", "").strip()
        if not recipient:
            raise CryptoError("No GPG recipient key configured. Open Setup to pick a key.")

        # `--trust-model always` ensures encrypting to your own imported key
        # works smoothly even if you haven't manually set ultimate trust yet.
        cmd = [
            "gpg",
            "--batch",
            "--yes",
            "--no-tty",
            "--trust-model",
            "always",
            "--encrypt",
            "--recipient",
            recipient,
        ]
        proc = subprocess.run(
            cmd,
            input=plaintext,
            capture_output=True,
            timeout=30,
            check=False,
        )
    elif mode == "symmetric":
        if not passphrase or len(passphrase) < MIN_PASSPHRASE_LENGTH:
            raise CryptoError(
                f"Vault is locked or passphrase is shorter than {MIN_PASSPHRASE_LENGTH} characters."
            )
        # AES-256 with iterated+salted S2K (SHA-512) for strong brute-force resistance.
        # --no-symkey-cache is belt-and-braces: in our loopback call style the agent
        # cache is not consulted (measured 2026-12-02), but if that ever changes the
        # passphrase must not survive Lock in the agent.
        proc = _run_gpg_with_passphrase(
            [
                "--symmetric",
                "--no-symkey-cache",
                "--cipher-algo",
                "AES256",
                "--s2k-mode",
                "3",
                "--s2k-digest-algo",
                "SHA512",
                "--s2k-count",
                "65011712",
            ],
            stdin_bytes=plaintext,
            passphrase=passphrase,
        )
    else:
        raise CryptoError("Unknown encryption mode. Please run Setup.")

    if proc.returncode != 0 or not proc.stdout:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise CryptoError(f"GPG encryption failed: {err or 'unknown error'}")

    return proc.stdout


def decrypt_entry(
    ciphertext: bytes,
    config: dict,
    passphrase: str | None = None,
) -> dict:
    """Decrypt raw GPG ciphertext back into a Python dict."""
    mode = config.get("mode")

    if mode == "keypair":
        # Never let GPG block on a prompt this process cannot show: the helper
        # uses the agent cache first and fails fast with instructions otherwise.
        proc = _decrypt_with_keypair(ciphertext)
    elif mode == "symmetric":
        if not passphrase:
            raise CryptoError("Vault is locked. Enter your master passphrase to unlock.")
        proc = _run_gpg_with_passphrase(
            # --no-symkey-cache is defensive only: measured 2026-12-02, a wrong
            # passphrase is rejected even without it (loopback never consults the
            # agent cache). Kept so a future GPG change cannot resurrect the cache.
            ["--no-symkey-cache", "--quiet", "--decrypt"],
            stdin_bytes=ciphertext,
            passphrase=passphrase,
        )
    else:
        raise CryptoError("Unknown encryption mode. Please run Setup.")

    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        if "Bad session key" in err or "decryption failed" in err:
            raise CryptoError("Decryption failed — wrong passphrase or wrong GPG key.")
        if "cancelled" in err.lower():
            raise CryptoError("GPG passphrase prompt was cancelled.")
        raise CryptoError(f"GPG decryption failed: {err or 'unknown error'}")

    try:
        data = json.loads(proc.stdout.decode("utf-8"))
        if not isinstance(data, dict):
            raise CryptoError("Decrypted entry is not a valid JSON object.")
        return data
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CryptoError(f"Decrypted file is corrupted or not FU-LostPass JSON: {exc}")


def lock_gpg_agent() -> None:
    """
    Drop cached keypair passphrases from gpg-agent on Lock / Quit.

    IMPORTANT: `gpgconf --reload gpg-agent` does NOT do this — it is a SIGHUP that
    reloads configuration only, and the agent keeps serving the cached key for its
    cache TTL (10 min per use / 2 h max by default). The command that actually
    clears the cache is RELOADAGENT, sent through gpg-connect-agent. We fall back
    to the SIGHUP only if gpg-connect-agent is missing.
    """
    helper = shutil.which("gpg-connect-agent")
    if helper:
        try:
            proc = subprocess.run(
                [helper, "RELOADAGENT", "/bye"],
                capture_output=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                return
        except (OSError, subprocess.SubprocessError):
            pass

    gpgconf = shutil.which("gpgconf")
    if not gpgconf:
        return
    try:
        subprocess.run(
            [gpgconf, "--reload", "gpg-agent"],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _interactive_pinentry_available() -> bool:
    """
    True only when the server could plausibly show a real passphrase dialog.

    A curses pinentry needs a controlling terminal, which a local web server does
    not have — that is why a cold-agent decrypt used to hang until the timeout.
    """
    if not os.environ.get("DISPLAY"):
        return False
    gpgconf = shutil.which("gpgconf")
    if not gpgconf:
        return False
    try:
        proc = subprocess.run(
            [gpgconf, "--list-options", "gpg-agent"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    for line in proc.stdout.splitlines():
        if line.startswith("pinentry-program:"):
            program = line.split(":", 1)[1].strip().strip('"')
            base = os.path.basename(program).lower()
            return bool(base) and "curses" not in base and "tty" not in base
    return False


def _decrypt_with_keypair(ciphertext: bytes) -> subprocess.CompletedProcess:
    """
    Decrypt with the user's GPG key without ever hanging on an invisible prompt.

    Step 1 asks GPG to use the agent's cache only (`--pinentry-mode error`): fast,
    no dialog, works whenever the key was primed earlier in the session.
    Step 2 is attempted only if a graphical pinentry exists and DISPLAY is set, so
    the agent can actually pop a dialog. Otherwise we fail immediately with the
    exact command that primes the agent.
    """
    try:
        last = subprocess.run(
            [
                "gpg",
                "--batch",
                "--yes",
                "--no-tty",
                "--quiet",
                "--pinentry-mode",
                "error",
                "--decrypt",
            ],
            input=ciphertext,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if last.returncode == 0:
            return last

        if _interactive_pinentry_available():
            last = subprocess.run(
                ["gpg", "--quiet", "--decrypt"],
                input=ciphertext,
                capture_output=True,
                timeout=90,
                check=False,
            )
            if last.returncode == 0:
                return last
    except subprocess.TimeoutExpired:
        raise CryptoError(
            "GPG decryption timed out while waiting for a passphrase prompt. "
            "Prime the agent in a terminal, then try again."
        )

    detail = " | ".join(
        line.strip().removeprefix("gpg: ")
        for line in last.stderr.decode("utf-8", errors="replace").splitlines()
        if line.strip()
    )
    raise CryptoError(
        "GPG key is locked: gpg-agent has no cached passphrase and this local server "
        "cannot show a pinentry dialog. Prime the key once in a terminal with:\n"
        "  gpg -d vault/<site>/<account>.gpg >/dev/null\n"
        "then try again. To allow dialogs instead, put\n"
        "  pinentry-program /usr/bin/pinentry-gnome3\n"
        "in ~/.gnupg/gpg-agent.conf and reload the agent."
        + (f"\n[{detail}]" if detail else "")
    )


# ============================================================================
# SECTION 4: VAULT STORAGE (vault/<site>/<account>.gpg)
# ============================================================================
# Layout:
#   vault/
#     github/
#       personal.gpg
#       work.gpg
#     protonmail/
#       default.gpg
#
# Listing and searching sites/accounts reads ONLY folder & file names — zero
# decryption happens until you explicitly click an entry to view it.

def slugify(label: str, fallback: str = "default") -> str:
    """
    Convert any user-supplied Site or Account name into a safe filesystem slug.
    Blocks path traversal (`..`, `/`, `\\`) and strange filename characters.
    """
    text = (label or "").strip().lower()
    # Replace whitespace and slashes with hyphens first.
    text = re.sub(r"[\s/\\]+", "-", text)
    # Keep only safe ASCII letters, digits, dots, underscores, and hyphens.
    text = re.sub(r"[^a-z0-9._-]", "", text)
    # Collapse repeated hyphens/dots and trim leading/trailing punctuation.
    text = re.sub(r"-{2,}", "-", text)
    text = re.sub(r"\.{2,}", ".", text)
    text = text.strip("._-")
    if not text or text in (".", ".."):
        return fallback
    return text[:80]


def safe_vault_path(site_slug: str, account_slug: str) -> Path:
    """
    Resolve `vault/<site_slug>/<account_slug>.gpg` and assert it stays inside
    VAULT_DIR (defense-in-depth against path traversal).
    """
    clean_site = slugify(site_slug, fallback="")
    clean_acct = slugify(account_slug, fallback="")
    if not clean_site or not clean_acct:
        raise ValueError("Site name and account label are required.")

    vault_root = VAULT_DIR.resolve()
    target = (vault_root / clean_site / f"{clean_acct}.gpg").resolve()
    if vault_root not in target.parents or target.parent == vault_root:
        raise ValueError("Invalid vault path.")
    return target


def list_vault_entries(query: str = "", use_regex: bool = False) -> dict:
    """
    Scan `vault/<site>/<account>.gpg` without decrypting anything.
    Supports plain substring search or regex (grep-style) filtering.
    """
    ensure_vault_dirs()
    entries: list[dict] = []
    regex_error: str | None = None
    pattern = None

    q = (query or "").strip()
    if q and use_regex:
        try:
            pattern = re.compile(q, re.IGNORECASE)
        except re.error as exc:
            regex_error = f"Invalid regex: {exc}"
            return {"entries": [], "total": 0, "regex_error": regex_error}

    q_lower = q.lower()

    for site_dir in sorted(VAULT_DIR.iterdir(), key=lambda p: p.name.lower()):
        if not site_dir.is_dir() or site_dir.name.startswith("."):
            continue
        for gpg_file in sorted(site_dir.glob("*.gpg"), key=lambda p: p.name.lower()):
            if not gpg_file.is_file():
                continue
            site_slug = site_dir.name
            account_slug = gpg_file.stem
            search_haystack = f"{site_slug}/{account_slug}"

            if q:
                if use_regex and pattern is not None:
                    if not pattern.search(search_haystack):
                        continue
                else:
                    if q_lower not in search_haystack.lower():
                        continue

            stat = gpg_file.stat()
            entries.append(
                {
                    "site_slug": site_slug,
                    "account_slug": account_slug,
                    "rel_path": f"vault/{site_slug}/{account_slug}.gpg",
                    "size_bytes": stat.st_size,
                    "modified_at": datetime.fromtimestamp(
                        stat.st_mtime, tz=timezone.utc
                    ).strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            )

    return {"entries": entries, "total": len(entries), "regex_error": regex_error}


def find_any_vault_file() -> Path | None:
    """Return the first `.gpg` file in the vault, or None if the vault is empty."""
    if not VAULT_DIR.exists():
        return None
    for site_dir in sorted(VAULT_DIR.iterdir()):
        if site_dir.is_dir() and not site_dir.name.startswith("."):
            for gpg_file in sorted(site_dir.glob("*.gpg")):
                if gpg_file.is_file():
                    return gpg_file
    return None


def save_vault_entry(
    entry_data: dict,
    config: dict,
    passphrase: str | None = None,
    previous_site_slug: str | None = None,
    previous_account_slug: str | None = None,
) -> dict:
    """
    Encrypt and atomically write an entry to `vault/<site>/<account>.gpg`.

    Atomic write: ciphertext is written to a `.tmp` file first and moved into
    place via `os.replace()`, so a crash can never leave a half-written file.
    """
    site_name = (entry_data.get("site") or "").strip()
    if not site_name:
        raise ValueError("Site name is required.")

    raw_account = (
        (entry_data.get("account") or "").strip()
        or (entry_data.get("username") or "").strip()
        or (entry_data.get("email") or "").strip()
        or "default"
    )
    site_slug = slugify(site_name, fallback="")
    account_slug = slugify(raw_account, fallback="default")
    if not site_slug:
        raise ValueError("Site name must contain at least one letter or number.")

    target = safe_vault_path(site_slug, account_slug)
    now = utc_now_iso()

    payload = {
        "schema": 1,
        "site": site_name,
        "account": raw_account,
        "url": (entry_data.get("url") or "").strip(),
        "email": (entry_data.get("email") or "").strip(),
        "username": (entry_data.get("username") or "").strip(),
        "password": entry_data.get("password") or "",
        "notes": entry_data.get("notes") or "",
        "created_at": entry_data.get("created_at") or now,
        "updated_at": now,
    }

    # Encrypt in memory BEFORE touching the filesystem.
    ciphertext = encrypt_entry(payload, config, passphrase=passphrase)

    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target.parent, 0o700)
    except OSError:
        pass
    tmp_path = target.with_suffix(".gpg.tmp")
    # Create with 0600 from the first byte: chmod-after-write leaves a window where
    # the file is world-readable under a permissive umask.
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, ciphertext)
    finally:
        os.close(fd)
    os.replace(tmp_path, target)

    # If the user renamed the site or account label, clean up the old `.gpg` file.
    if previous_site_slug and previous_account_slug:
        old_target = safe_vault_path(previous_site_slug, previous_account_slug)
        if old_target != target and old_target.exists():
            old_target.unlink()
            _cleanup_empty_site_dir(old_target.parent)

    return {
        "site_slug": site_slug,
        "account_slug": account_slug,
        "rel_path": f"vault/{site_slug}/{account_slug}.gpg",
        "entry": payload,
    }


def read_vault_entry(
    site_slug: str,
    account_slug: str,
    config: dict,
    passphrase: str | None = None,
) -> dict:
    """Read and decrypt a single vault entry."""
    target = safe_vault_path(site_slug, account_slug)
    if not target.exists():
        raise FileNotFoundError(f"Entry not found: {rel_path(target)}")

    ciphertext = target.read_bytes()
    entry = decrypt_entry(ciphertext, config, passphrase=passphrase)
    return {
        "site_slug": target.parent.name,
        "account_slug": target.stem,
        "rel_path": f"vault/{target.parent.name}/{target.stem}.gpg",
        "entry": entry,
    }


def delete_vault_entry(site_slug: str, account_slug: str) -> dict:
    """
    Move a single `.gpg` file into `vault/.trash/<timestamp>/` instead of unlinking.

    The trash lives inside vault/ but starts with a dot, so the lister skips it and
    `.gitignore` keeps it out of backups. Deleting is therefore recoverable, which
    matters because the encrypted file is often the only copy.
    """
    target = safe_vault_path(site_slug, account_slug)
    if not target.exists():
        raise FileNotFoundError(f"Entry not found: {rel_path(target)}")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    trash_dir = TRASH_DIR / stamp / target.parent.name
    trash_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(trash_dir, 0o700)
    except OSError:
        pass

    trashed = trash_dir / target.name
    counter = 1
    while trashed.exists():
        trashed = trash_dir / f"{target.stem}.{counter}{target.suffix}"
        counter += 1
    os.replace(target, trashed)

    _cleanup_empty_site_dir(target.parent)
    return {
        "deleted": f"vault/{target.parent.name}/{target.stem}.gpg",
        "trashed_to": rel_path(trashed),
        "note": "Moved to vault/.trash/ — restore by moving it back if this was a mistake.",
    }


def _cleanup_empty_site_dir(site_dir: Path) -> None:
    """Remove a site folder inside VAULT_DIR if no files remain in it."""
    try:
        if site_dir.resolve().parent == VAULT_DIR.resolve():
            if not any(site_dir.iterdir()):
                site_dir.rmdir()
    except OSError:
        pass


# ============================================================================
# SECTION 5: PASSWORD GENERATOR (CSPRNG via Python `secrets`)
# ============================================================================

AMBIGUOUS_CHARS = set("O0Il1|")
CHAR_LOWER = "abcdefghijklmnopqrstuvwxyz"
CHAR_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
CHAR_DIGITS = "0123456789"
CHAR_SYMBOLS = "!@#$%^&*()-_=+[]{}?:~"


def generate_password(
    length: int = 20,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> dict:
    """Generate a cryptographically secure random password using `secrets`."""
    length = max(MIN_PASSPHRASE_LENGTH, min(128, int(length)))

    groups: list[str] = []
    if use_lower:
        groups.append(CHAR_LOWER)
    if use_upper:
        groups.append(CHAR_UPPER)
    if use_digits:
        groups.append(CHAR_DIGITS)
    if use_symbols:
        groups.append(CHAR_SYMBOLS)

    if not groups:
        groups = [CHAR_LOWER, CHAR_UPPER, CHAR_DIGITS]

    if exclude_ambiguous:
        groups = [
            "".join(ch for ch in g if ch not in AMBIGUOUS_CHARS)
            for g in groups
        ]
        groups = [g for g in groups if g]

    pool = "".join(groups)
    # Guarantee at least one character from each enabled character class.
    chars = [secrets.choice(group) for group in groups]
    chars.extend(secrets.choice(pool) for _ in range(length - len(chars)))

    # Cryptographically secure Fisher-Yates shuffle via SystemRandom.
    secrets.SystemRandom().shuffle(chars)
    password = "".join(chars)
    entropy_bits = round(length * math.log2(len(set(pool))), 1)

    return {
        "password": password,
        "length": len(password),
        "entropy_bits": entropy_bits,
    }


# ============================================================================
# SECTION 6: OPTIONAL GIT SSH BACKUP
# ============================================================================
# Completely manual: Git commands ONLY run when you click the Backup button.
# Only the `vault/` directory (which holds encrypted `.gpg` files) is staged.

def _run_git(args: list[str], timeout: int = 25) -> subprocess.CompletedProcess:
    """Run a git command inside BASE_DIR without ever prompting on stdin."""
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        ["git", *args],
        cwd=str(BASE_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def get_git_status() -> dict:
    """Inspect whether this folder is a git repo with an SSH remote configured."""
    if not shutil.which("git"):
        return {"git_installed": False, "is_repo": False}

    in_repo = _run_git(["rev-parse", "--is-inside-work-tree"])
    if in_repo.returncode != 0 or in_repo.stdout.strip() != "true":
        return {"git_installed": True, "is_repo": False}

    branch_proc = _run_git(["rev-parse", "--abbrev-ref", "HEAD"])
    branch = branch_proc.stdout.strip() if branch_proc.returncode == 0 else "main"

    remote_proc = _run_git(["remote", "get-url", "origin"])
    remote_url = remote_proc.stdout.strip() if remote_proc.returncode == 0 else ""

    status_proc = _run_git(["status", "--porcelain", "--", "vault/"])
    changed_files = [
        line.strip()
        for line in status_proc.stdout.splitlines()
        if line.strip()
    ]

    is_ssh = remote_url.startswith("git@") or remote_url.startswith("ssh://")

    return {
        "git_installed": True,
        "is_repo": True,
        "branch": branch,
        "remote_url": remote_url,
        "is_ssh": is_ssh,
        "vault_changes": changed_files,
        "vault_change_count": len(changed_files),
    }


def run_git_backup(commit_message: str | None = None) -> dict:
    """
    Stage `vault/`, commit encrypted changes (if any), and push to `origin`.
    Never stages `config.local.json` or any non-vault files.
    """
    info = get_git_status()
    if not info.get("git_installed"):
        return {"ok": False, "error": "git is not installed on this machine."}
    if not info.get("is_repo"):
        return {"ok": False, "error": "This folder is not a git repository yet."}

    log_lines: list[str] = []

    # Step 1: Stage ONLY vault/ changes.
    add_proc = _run_git(["add", "-A", "--", "vault/"])
    if add_proc.returncode != 0:
        return {"ok": False, "error": add_proc.stderr.strip() or "git add failed"}

    # Step 2: Commit only if vault/ actually has staged changes.
    diff_proc = _run_git(["diff", "--cached", "--quiet", "--", "vault/"])
    committed = False
    if diff_proc.returncode == 1:
        msg = (commit_message or "").strip() or f"vault backup {utc_now_iso()}"
        commit_proc = _run_git(["commit", "-m", msg, "--", "vault/"])
        if commit_proc.returncode != 0:
            err = (commit_proc.stderr or commit_proc.stdout).strip()
            return {"ok": False, "error": f"git commit failed: {err}"}
        committed = True
        log_lines.append(commit_proc.stdout.strip())
    else:
        log_lines.append("No new encrypted vault changes to commit.")

    # Step 3: Push if an `origin` remote is configured.
    pushed = False
    remote_url = info.get("remote_url", "")
    if remote_url:
        push_proc = _run_git(["push", "-u", "origin", info.get("branch", "main")], timeout=45)
        if push_proc.returncode != 0:
            err = (push_proc.stderr or push_proc.stdout).strip()
            return {
                "ok": False,
                "committed": committed,
                "pushed": False,
                "error": f"Commit succeeded, but git push failed: {err}",
                "log": "\n".join(filter(None, log_lines)),
            }
        pushed = True
        log_lines.append((push_proc.stdout or push_proc.stderr).strip() or "Pushed to origin.")
    else:
        log_lines.append(
            "Committed locally. No `origin` remote configured yet — add your "
            "GitHub SSH remote to push backups online."
        )

    return {
        "ok": True,
        "committed": committed,
        "pushed": pushed,
        "log": "\n".join(filter(None, log_lines)),
        "status": get_git_status(),
    }


# ============================================================================
# SECTION 7: IN-MEMORY SESSION STATE & SECURITY TOKENS
# ============================================================================
# Why these tokens exist:
#   Because FU-LostPass runs a local web server on 127.0.0.1, any random tab
#   in your browser could try to send requests to 127.0.0.1:<port>. Requiring
#   a random per-launch cookie PLUS a CSRF header PLUS strict Host checking
#   completely blocks other websites from reading or modifying your vault.

class AppState:
    """Holds ephemeral per-launch secrets and symmetric passphrase in RAM."""

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.launch_token = secrets.token_urlsafe(32)
        self.session_cookie = secrets.token_urlsafe(32)
        self.csrf_token = secrets.token_urlsafe(32)
        self._lock = threading.Lock()
        self._symmetric_passphrase: str | None = None
        self.server: ThreadingHTTPServer | None = None
        self.shutdown_event = threading.Event()

    def get_passphrase(self) -> str | None:
        with self._lock:
            return self._symmetric_passphrase

    def set_passphrase(self, passphrase: str | None) -> None:
        with self._lock:
            self._symmetric_passphrase = passphrase

    def clear_secrets(self) -> None:
        """
        Drop the in-memory passphrase and clear gpg-agent's cached keys.

        Honest limitation: a Python `str` cannot be zeroed — dropping the reference
        only makes the value unreachable. So Lock means "no longer reachable from
        this app and no longer cached by the agent", not "bytes scrubbed from RAM".
        """
        with self._lock:
            self._symmetric_passphrase = None
        lock_gpg_agent()

    def request_shutdown(self) -> None:
        """Trigger a clean, immediate server shutdown from a background thread."""
        if self.shutdown_event.is_set():
            return
        self.shutdown_event.set()
        self.clear_secrets()

        def _stop() -> None:
            # Give the HTTP response a tiny moment to flush to the browser.
            time.sleep(0.15)
            if self.server is not None:
                self.server.shutdown()

        threading.Thread(target=_stop, daemon=True).start()


# ============================================================================
# SECTION 8: HTTP SERVER HANDLER & JSON API ROUTES
# ============================================================================

class LostPassHandler(SimpleHTTPRequestHandler):
    """Serves static UI files from `web/` and handles authenticated `/api/*` calls."""

    state: AppState  # Attached to the handler subclass before server startup.

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, directory=str(WEB_DIR), **kwargs)

    # Silence default noisy stderr request logs (keeps terminal clean and avoids
    # logging any sensitive URL parameters).
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    # --- Security Helpers ---------------------------------------------------

    def _valid_host(self) -> bool:
        """Prevent DNS rebinding attacks by allowing only localhost/127.0.0.1."""
        host = (self.headers.get("Host") or "").strip().lower()
        allowed = {
            f"127.0.0.1:{self.state.port}",
            f"localhost:{self.state.port}",
        }
        return host in allowed

    def _has_valid_session_cookie(self) -> bool:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return False
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
        except Exception:
            return False
        morsel = cookie.get(COOKIE_NAME)
        if not morsel:
            return False
        return secrets.compare_digest(morsel.value, self.state.session_cookie)

    def _has_valid_csrf(self) -> bool:
        header_token = self.headers.get("X-CSRF-Token", "")
        if not header_token:
            return False
        return secrets.compare_digest(header_token, self.state.csrf_token)

    def _send_security_headers(self) -> None:
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        # The launch URL carries ?token=...; never let a click leak it as a referrer.
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        )

    def _send_json(self, payload: dict, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid Content-Length header.")
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ValueError("Request body too large.")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Invalid JSON request body.")
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def _require_api_auth(self, require_csrf: bool = True) -> bool:
        """Verify Host, HttpOnly session cookie, and (by default) CSRF header."""
        if not self._valid_host():
            self._send_json({"error": "Blocked: invalid Host header."}, HTTPStatus.FORBIDDEN)
            return False
        if not self._has_valid_session_cookie():
            self._send_json(
                {
                    "error": "Session not authenticated. Open the launch URL printed in your terminal.",
                    "auth_required": True,
                },
                HTTPStatus.UNAUTHORIZED,
            )
            return False
        if require_csrf and not self._has_valid_csrf():
            self._send_json({"error": "Missing or invalid CSRF token."}, HTTPStatus.FORBIDDEN)
            return False
        return True

    def end_headers(self) -> None:
        # Ensure static files also carry strict no-cache / CSP headers.
        if not getattr(self, "_custom_headers_sent", False):
            self._send_security_headers()
        super().end_headers()

    # --- GET Routes ---------------------------------------------------------

    def do_GET(self) -> None:
        if not self._valid_host():
            self._custom_headers_sent = True
            self._send_json({"error": "Forbidden host."}, HTTPStatus.FORBIDDEN)
            return

        parsed = urlparse(self.path)
        path = parsed.path

        # 1. One-click launch authentication: sets HttpOnly cookie and strips token from URL.
        if path == "/auth":
            params = parse_qs(parsed.query)
            provided = (params.get("token") or [""])[0]
            if not secrets.compare_digest(provided, self.state.launch_token):
                self._custom_headers_sent = True
                self._send_json({"error": "Invalid launch token."}, HTTPStatus.FORBIDDEN)
                return

            self._custom_headers_sent = True
            self.send_response(HTTPStatus.FOUND)
            self._send_security_headers()
            self.send_header(
                "Set-Cookie",
                f"{COOKIE_NAME}={self.state.session_cookie}; Path=/; HttpOnly; SameSite=Strict",
            )
            self.send_header("Location", "/")
            self.end_headers()
            return

        # 2. API GET routes
        if path == "/api/bootstrap":
            self._custom_headers_sent = True
            if not self._require_api_auth(require_csrf=False):
                return
            cfg = load_config()
            mode = cfg.get("mode") if cfg else None
            unlocked = (
                True
                if mode == "keypair"
                else bool(self.state.get_passphrase())
            )
            self._send_json(
                {
                    "app_name": APP_NAME,
                    "app_version": APP_VERSION,
                    "csrf_token": self.state.csrf_token,
                    "configured": cfg is not None,
                    "config": cfg,
                    "gpg": get_gpg_info(),
                    "unlocked": unlocked,
                    "vault_has_entries": find_any_vault_file() is not None,
                    "min_passphrase_length": MIN_PASSPHRASE_LENGTH,
                    "vault_dir": str(VAULT_DIR),
                }
            )
            return

        if path == "/api/gpg/keys":
            self._custom_headers_sent = True
            if not self._require_api_auth(require_csrf=True):
                return
            self._send_json({"keys": list_gpg_secret_keys()})
            return

        if path == "/api/entries":
            self._custom_headers_sent = True
            if not self._require_api_auth(require_csrf=True):
                return
            params = parse_qs(parsed.query)
            query = (params.get("q") or [""])[0]
            use_regex = (params.get("regex") or ["0"])[0] in ("1", "true", "yes")
            self._send_json(list_vault_entries(query=query, use_regex=use_regex))
            return

        if path == "/api/git/status":
            self._custom_headers_sent = True
            if not self._require_api_auth(require_csrf=True):
                return
            self._send_json(get_git_status())
            return

        # 3. Static frontend files (`/` -> `/index.html`, `/style.css`, `/app.js`)
        if path in ("/", "/index.html", "/style.css", "/app.js"):
            self._custom_headers_sent = False
            self.path = "/index.html" if path == "/" else path
            super().do_GET()
            return

        self._custom_headers_sent = True
        self._send_json({"error": "Not found."}, HTTPStatus.NOT_FOUND)

    # --- POST Routes --------------------------------------------------------

    def do_POST(self) -> None:
        self._custom_headers_sent = True
        if not self._require_api_auth(require_csrf=True):
            return

        path = urlparse(self.path).path

        try:
            data = self._read_json_body()
        except ValueError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return

        try:
            # --- Setup / Mode Selection ---
            if path == "/api/setup":
                mode = (data.get("mode") or "").strip()
                if mode == "keypair":
                    recipient = (data.get("gpg_recipient") or "").strip()
                    uid = (data.get("gpg_uid") or "").strip()
                    if not recipient:
                        self._send_json(
                            {"error": "Please select or enter a GPG key fingerprint or email."},
                            HTTPStatus.BAD_REQUEST,
                        )
                        return
                    # Quick dry-run encrypt test in memory to verify the key works!
                    test_cfg = {"mode": "keypair", "gpg_recipient": recipient, "gpg_uid": uid}
                    encrypt_entry({"_setup_check": True}, test_cfg)
                    saved = save_config(test_cfg)
                    self.state.set_passphrase(None)
                    self._send_json({"ok": True, "config": saved, "unlocked": True})
                    return

                if mode == "symmetric":
                    passphrase = data.get("passphrase") or ""
                    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
                        self._send_json(
                            {
                                "error": (
                                    f"Master passphrase must be at least "
                                    f"{MIN_PASSPHRASE_LENGTH} characters long."
                                )
                            },
                            HTTPStatus.BAD_REQUEST,
                        )
                        return
                    test_cfg = {"mode": "symmetric", "gpg_recipient": "", "gpg_uid": ""}
                    # If the vault already has entries, verify this passphrase can decrypt one.
                    existing = find_any_vault_file()
                    if existing is not None:
                        decrypt_entry(existing.read_bytes(), test_cfg, passphrase=passphrase)
                    else:
                        # Otherwise run an in-memory encrypt test to confirm GPG works.
                        encrypt_entry({"_setup_check": True}, test_cfg, passphrase=passphrase)
                    saved = save_config(test_cfg)
                    self.state.set_passphrase(passphrase)
                    self._send_json({"ok": True, "config": saved, "unlocked": True})
                    return

                self._send_json({"error": "Mode must be 'keypair' or 'symmetric'."}, HTTPStatus.BAD_REQUEST)
                return

            # --- Unlock (Symmetric Mode) ---
            if path == "/api/unlock":
                cfg = load_config()
                if not cfg or cfg.get("mode") != "symmetric":
                    self._send_json({"ok": True, "unlocked": True})
                    return
                passphrase = data.get("passphrase") or ""
                if len(passphrase) < MIN_PASSPHRASE_LENGTH:
                    self._send_json(
                        {
                            "error": (
                                f"Passphrase must be at least "
                                f"{MIN_PASSPHRASE_LENGTH} characters."
                            )
                        },
                        HTTPStatus.BAD_REQUEST,
                    )
                    return
                existing = find_any_vault_file()
                if existing is not None:
                    decrypt_entry(existing.read_bytes(), cfg, passphrase=passphrase)
                self.state.set_passphrase(passphrase)
                self._send_json({"ok": True, "unlocked": True})
                return

            # --- Lock Vault ---
            if path == "/api/lock":
                self.state.clear_secrets()
                self._send_json({"ok": True, "unlocked": False})
                return

            # --- Read Single Entry (Decrypts on Demand) ---
            if path == "/api/entry/read":
                cfg = load_config()
                if not cfg:
                    self._send_json({"error": "Run Setup first."}, HTTPStatus.BAD_REQUEST)
                    return
                result = read_vault_entry(
                    site_slug=data.get("site_slug", ""),
                    account_slug=data.get("account_slug", ""),
                    config=cfg,
                    passphrase=self.state.get_passphrase(),
                )
                self._send_json(result)
                return

            # --- Save Single Entry (Encrypts in Memory + Atomic Write) ---
            if path == "/api/entry/save":
                cfg = load_config()
                if not cfg:
                    self._send_json({"error": "Run Setup first."}, HTTPStatus.BAD_REQUEST)
                    return
                result = save_vault_entry(
                    entry_data=data.get("entry") or {},
                    config=cfg,
                    passphrase=self.state.get_passphrase(),
                    previous_site_slug=data.get("previous_site_slug"),
                    previous_account_slug=data.get("previous_account_slug"),
                )
                self._send_json(result)
                return

            # --- Delete Single Entry ---
            # In symmetric mode a locked vault must not be able to delete: the
            # ciphertext is usually the only copy (backups are manual).
            if path == "/api/entry/delete":
                cfg = load_config()
                if (
                    cfg
                    and cfg.get("mode") == "symmetric"
                    and not self.state.get_passphrase()
                ):
                    self._send_json(
                        {
                            "error": "Vault is locked. Unlock it before deleting an entry.",
                            "auth_required": True,
                        },
                        HTTPStatus.FORBIDDEN,
                    )
                    return
                result = delete_vault_entry(
                    site_slug=data.get("site_slug", ""),
                    account_slug=data.get("account_slug", ""),
                )
                self._send_json(result)
                return

            # --- Password Generator ---
            if path == "/api/generate":
                result = generate_password(
                    length=data.get("length", 20),
                    use_upper=bool(data.get("upper", True)),
                    use_lower=bool(data.get("lower", True)),
                    use_digits=bool(data.get("digits", True)),
                    use_symbols=bool(data.get("symbols", True)),
                    exclude_ambiguous=bool(data.get("exclude_ambiguous", False)),
                )
                self._send_json(result)
                return

            # --- Optional Git SSH Backup ---
            if path == "/api/git/backup":
                result = run_git_backup(commit_message=data.get("message"))
                status_code = HTTPStatus.OK if result.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(result, status_code)
                return

            # --- Clean Shutdown (Releases Port & Exits Process) ---
            if path == "/api/shutdown":
                self._send_json({"ok": True, "message": "Vault locked. Server shutting down."})
                self.state.request_shutdown()
                return

            self._send_json({"error": "Unknown API endpoint."}, HTTPStatus.NOT_FOUND)

        except (ValueError, FileNotFoundError) as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except CryptoError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.UNPROCESSABLE_ENTITY)
        except Exception as exc:
            self._send_json({"error": f"Unexpected server error: {exc}"}, HTTPStatus.INTERNAL_SERVER_ERROR)


# ============================================================================
# SECTION 9: SERVER LIFECYCLE, PORT BINDING & CLEAN SHUTDOWN
# ============================================================================

class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    """
    Threaded local HTTP server that:
      - Sets SO_REUSEADDR so restarting immediately never hits 'Address in use'.
      - Marks worker threads as daemons so exit never hangs on keep-alive tabs.
    """

    allow_reuse_address = True
    daemon_threads = True


def bind_local_server(
    host: str,
    preferred_port: int,
    handler_cls: type[LostPassHandler],
) -> tuple[ReusableThreadingHTTPServer, int]:
    """
    Bind strictly to `host` (127.0.0.1). If `preferred_port` is already occupied,
    try the next 10 ports, and finally fall back to an OS-assigned free port.
    """
    candidates = [preferred_port + offset for offset in range(11)] + [0]
    last_err: OSError | None = None
    for port in candidates:
        try:
            server = ReusableThreadingHTTPServer((host, port), handler_cls)
            actual_port = server.server_address[1]
            return server, actual_port
        except OSError as exc:
            last_err = exc
    raise RuntimeError(f"Could not bind local server on {host}: {last_err}")


def run_server(port: int = DEFAULT_PORT, open_browser: bool = True) -> int:
    """Start FU-LostPass, handle signals cleanly, and release the port on exit."""
    ensure_vault_dirs()

    # Create a handler subclass bound to this run's AppState.
    state = AppState(host=DEFAULT_HOST, port=port)

    class BoundHandler(LostPassHandler):
        pass

    BoundHandler.state = state
    server, actual_port = bind_local_server(DEFAULT_HOST, port, BoundHandler)
    state.port = actual_port
    state.server = server

    # Handle Ctrl+C (SIGINT) and kill (SIGTERM) gracefully so the socket closes
    # immediately and no orphaned processes remain.
    def _handle_signal(signum: int, _frame) -> None:
        sig_name = signal.Signals(signum).name
        print(
            f"\n[{APP_NAME}] Received {sig_name} — locking vault and releasing port {actual_port}...",
            flush=True,
        )
        state.request_shutdown()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    launch_url = f"http://{DEFAULT_HOST}:{actual_port}/auth?token={state.launch_token}"

    print("=" * 64)
    print(f"  {APP_NAME} v{APP_VERSION}  (Localhost Only — Linux)")
    print("=" * 64)
    print(f"  Vault folder : {VAULT_DIR}")
    print(f"  Local URL    : {launch_url}")
    print("  Shutdown     : Click 'Quit Server' in the UI or press Ctrl+C")
    print("=" * 64, flush=True)

    if open_browser:
        # Open browser slightly after startup so the socket is guaranteed ready.
        threading.Timer(0.25, lambda: webbrowser.open(launch_url)).start()

    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        # Guarantee secrets are cleared and the TCP socket is closed cleanly.
        state.clear_secrets()
        server.server_close()
        print(f"[{APP_NAME}] Server stopped cleanly. Port {actual_port} released.", flush=True)

    return 0


# ============================================================================
# SECTION 10: CLI ENTRYPOINT
# ============================================================================

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fu-lostpass",
        description="FU-LostPass — Small, compact, local Linux GPG password manager.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Localhost port to bind on 127.0.0.1 (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the web browser on launch.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{APP_NAME} {APP_VERSION}",
    )
    args = parser.parse_args(argv)
    return run_server(port=args.port, open_browser=not args.no_browser)


if __name__ == "__main__":
    sys.exit(main())
