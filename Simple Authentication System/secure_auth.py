"""
secure_auth.py
==============
A professional user authentication system demonstrating a layered
encryption pipeline: SHA-256 → DES-ECB → AES-ECB → RSA-OAEP.

NOTE: This is an educational / demo project. Keys are stored alongside
ciphertext for portability, which is NOT appropriate for production use.

Structure
---------
  config          – constants & paths
  storage         – JSON persistence helpers
  crypto          – hashing & encryption primitives
  user_service    – registration & authentication logic
  gui             – ttkbootstrap UI
  cli             – terminal fallback
  __main__        – entry point
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import tkinter as tk
from tkinter import StringVar

# ---------------------------------------------------------------------------
# Optional modern GUI
# ---------------------------------------------------------------------------
try:
    import ttkbootstrap as tb
    from ttkbootstrap.constants import *      # noqa: F401,F403
    _GUI_AVAILABLE = True
except ImportError:
    _GUI_AVAILABLE = False

# ---------------------------------------------------------------------------
# PyCryptodome
# ---------------------------------------------------------------------------
from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad


# ===========================================================================
# config
# ===========================================================================
class Config:
    """Application-wide constants."""

    USERS_FILE: str = "users.json"
    LEGACY_FILE: str = "users.txt"
    MIN_PASSWORD_LEN: int = 8
    RSA_KEY_BITS: int = 2048
    DES_KEY_BYTES: int = 8
    AES_KEY_BYTES: int = 16
    GUI_THEME: str = "superhero"   # change to "flatly" for light
    WINDOW_TITLE: str = "Secure Authentication"
    WINDOW_SIZE: str = "480x340"


# ===========================================================================
# storage
# ===========================================================================
class UserStorage:
    """Handles loading and persisting the users dictionary as JSON."""

    def __init__(self, path: str = Config.USERS_FILE, legacy: str = Config.LEGACY_FILE) -> None:
        self._path = path
        self._legacy = legacy

    # ------------------------------------------------------------------
    def _migrate_legacy(self) -> None:
        """Migrate a legacy JSON-formatted .txt file to .json if needed."""
        if os.path.exists(self._path) or not os.path.exists(self._legacy):
            return
        try:
            with open(self._legacy, "r", encoding="utf-8") as f:
                data = json.load(f)
            with open(self._path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4)
        except (json.JSONDecodeError, OSError):
            pass  # legacy file unreadable – start fresh

    # ------------------------------------------------------------------
    def load(self) -> dict:
        """Return the users dict; empty dict if file absent or corrupt."""
        self._migrate_legacy()
        if not os.path.exists(self._path) or os.path.getsize(self._path) == 0:
            return {}
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return {}

    def save(self, users: dict) -> None:
        """Persist the users dict."""
        with open(self._path, "w", encoding="utf-8") as f:
            json.dump(users, f, indent=4)


# ===========================================================================
# crypto
# ===========================================================================
class CryptoEngine:
    """Stateless cryptographic primitives used in the pipeline."""

    @staticmethod
    def sha256(data: str) -> bytes:
        return hashlib.sha256(data.encode()).digest()

    @staticmethod
    def des_encrypt(data: bytes, key: bytes) -> bytes:
        cipher = DES.new(key, DES.MODE_ECB)
        return cipher.encrypt(pad(data, DES.block_size))

    @staticmethod
    def aes_encrypt(data: bytes, key: bytes) -> bytes:
        cipher = AES.new(key, AES.MODE_ECB)
        return cipher.encrypt(pad(data, AES.block_size))

    @staticmethod
    def rsa_encrypt(data: bytes, public_key: RSA.RsaKey) -> bytes:
        return PKCS1_OAEP.new(public_key).encrypt(data)

    @staticmethod
    def rsa_decrypt(data: bytes, private_key: RSA.RsaKey) -> bytes:
        return PKCS1_OAEP.new(private_key).decrypt(data)


# ===========================================================================
# user_service
# ===========================================================================
class UserService:
    """
    Business logic for registration and authentication.

    Pipeline (register):
        password ──SHA-256──▶ digest
                  ──DES-ECB──▶ des_ct
                  ──AES-ECB──▶ aes_ct
                  ──RSA-OAEP─▶ stored ciphertext

    Pipeline (authenticate):
        password ──SHA-256──▶ digest
                  ──DES-ECB──▶ des_ct
                  ──AES-ECB──▶ aes_ct  ←── compared after RSA-decrypt of stored
    """

    def __init__(
        self,
        storage: UserStorage | None = None,
        crypto: CryptoEngine | None = None,
    ) -> None:
        self._storage = storage or UserStorage()
        self._crypto = crypto or CryptoEngine()

    # ------------------------------------------------------------------
    def _validate_credentials(self, username: str, password: str) -> tuple[bool, str]:
        if not username or not password:
            return False, "Please fill all fields."
        if len(password) < Config.MIN_PASSWORD_LEN:
            return False, f"Password must be at least {Config.MIN_PASSWORD_LEN} characters."
        return True, ""

    # ------------------------------------------------------------------
    def register(self, username: str, password: str) -> tuple[bool, str]:
        """Register a new user. Returns (success, message)."""
        username = username.strip()
        ok, msg = self._validate_credentials(username, password)
        if not ok:
            return False, msg

        users = self._storage.load()
        if username in users:
            return False, "Username already exists."

        # ---- encryption pipeline ----
        digest = self._crypto.sha256(password)

        des_key = get_random_bytes(Config.DES_KEY_BYTES)
        des_ct = self._crypto.des_encrypt(digest, des_key)

        aes_key = get_random_bytes(Config.AES_KEY_BYTES)
        aes_ct = self._crypto.aes_encrypt(des_ct, aes_key)

        rsa_key = RSA.generate(Config.RSA_KEY_BITS)
        rsa_ct = self._crypto.rsa_encrypt(aes_ct, rsa_key.publickey())

        # ---- persist ----
        users[username] = {
            "username": username,
            "password": base64.b64encode(rsa_ct).decode(),
            "des_key": base64.b64encode(des_key).decode(),
            "aes_key": base64.b64encode(aes_key).decode(),
            "rsa_private": base64.b64encode(rsa_key.export_key()).decode(),
        }
        self._storage.save(users)
        return True, "User registered successfully."

    # ------------------------------------------------------------------
    def authenticate(self, username: str, password: str) -> tuple[bool, str]:
        """Verify credentials. Returns (success, message)."""
        username = username.strip()
        ok, msg = self._validate_credentials(username, password)
        if not ok:
            return False, msg

        users = self._storage.load()
        if not users:
            return False, "No users registered yet."
        if username not in users:
            return False, "User not found."

        record = users[username]

        # ---- re-run pipeline on provided password ----
        digest = self._crypto.sha256(password)
        des_ct = self._crypto.des_encrypt(digest, base64.b64decode(record["des_key"]))
        aes_ct = self._crypto.aes_encrypt(des_ct, base64.b64decode(record["aes_key"]))

        # ---- decrypt stored ciphertext and compare ----
        rsa_private = RSA.import_key(base64.b64decode(record["rsa_private"]))
        try:
            stored_aes_ct = self._crypto.rsa_decrypt(
                base64.b64decode(record["password"]), rsa_private
            )
        except (ValueError, TypeError):
            return False, "Authentication failed."

        if aes_ct == stored_aes_ct:
            return True, "Authentication successful."
        return False, "Authentication failed."


# ===========================================================================
# cli
# ===========================================================================
class CLI:
    """Simple terminal interface (fallback when GUI is unavailable)."""

    def __init__(self, service: UserService | None = None) -> None:
        self._svc = service or UserService()

    def run(self) -> None:
        print("\n╔══════════════════════════╗")
        print("║   Secure Authentication  ║")
        print("╚══════════════════════════╝")
        while True:
            print("\n  1. Register")
            print("  2. Login")
            print("  3. Exit")
            choice = input("\nChoose: ").strip()

            if choice == "1":
                u = input("  Username : ").strip()
                p = input("  Password : ").strip()
                ok, msg = self._svc.register(u, p)
                print(f"{'✅' if ok else '❌'} {msg}")

            elif choice == "2":
                u = input("  Username : ").strip()
                p = input("  Password : ").strip()
                ok, msg = self._svc.authenticate(u, p)
                print(f"{'✅' if ok else '❌'} {msg}")

            elif choice == "3":
                print("  Goodbye 👋")
                sys.exit(0)

            else:
                print("  Invalid choice, try again.")


# ===========================================================================
# gui
# ===========================================================================
class AuthGUI:
    """
    Modern ttkbootstrap GUI for the authentication app.

    Layout
    ------
    ┌─────────────────────────────────┐
    │  🔐  SECURE AUTHENTICATION      │
    │  ─────────────────────────────  │
    │  Username  [___________________]│
    │  Password  [___________] [Show] │
    │                                 │
    │        [Register] [Login]       │
    │  ─────────────────────────────  │
    │  ● Status bar                   │
    └─────────────────────────────────┘
    """

    _ACCENT_OK = "success"
    _ACCENT_ERR = "danger"
    _ACCENT_INFO = "info"

    def __init__(self, service: UserService | None = None, theme: str = Config.GUI_THEME) -> None:
        self._svc = service or UserService()
        self._theme = theme

    # ------------------------------------------------------------------
    def run(self) -> None:
        app = tb.Window(themename=self._theme)
        app.title(Config.WINDOW_TITLE)
        app.geometry(Config.WINDOW_SIZE)
        app.minsize(440, 320)
        app.resizable(True, True)
        self._center(app)
        self._build_ui(app)
        app.mainloop()

    # ------------------------------------------------------------------
    @staticmethod
    def _center(win: tk.Tk) -> None:
        win.update_idletasks()
        w, h = win.winfo_width(), win.winfo_height()
        x = (win.winfo_screenwidth() - w) // 2
        y = (win.winfo_screenheight() - h) // 2
        win.geometry(f"{w}x{h}+{x}+{y}")

    # ------------------------------------------------------------------
    def _build_ui(self, app: tb.Window) -> None:
        app.columnconfigure(0, weight=1)
        app.rowconfigure(0, weight=1)

        # ── outer card ────────────────────────────────────────────────
        card = tb.Frame(app, padding=(28, 24, 28, 16))
        card.grid(row=0, column=0, sticky="nsew", padx=16, pady=(16, 8))
        card.columnconfigure(1, weight=1)

        # ── header ────────────────────────────────────────────────────
        header = tb.Label(
            card,
            text="🔐  Secure Authentication",
            font=("-size", 15, "-weight", "bold"),
            anchor="center",
        )
        header.grid(row=0, column=0, columnspan=3, pady=(0, 4))

        sub = tb.Label(
            card,
            text="SHA-256 → DES → AES → RSA-OAEP pipeline",
            font=("-size", 9),
            bootstyle="secondary",
            anchor="center",
        )
        sub.grid(row=1, column=0, columnspan=3, pady=(0, 14))

        tb.Separator(card).grid(row=2, column=0, columnspan=3, sticky="ew", pady=(0, 16))

        # ── username ──────────────────────────────────────────────────
        tb.Label(card, text="Username", width=10, anchor="e").grid(
            row=3, column=0, sticky="e", padx=(0, 10), pady=6
        )
        username_var = StringVar()
        username_entry = tb.Entry(card, textvariable=username_var, width=28)
        username_entry.grid(row=3, column=1, columnspan=2, sticky="ew", pady=6)

        # ── password ──────────────────────────────────────────────────
        tb.Label(card, text="Password", width=10, anchor="e").grid(
            row=4, column=0, sticky="e", padx=(0, 10), pady=6
        )
        password_var = StringVar()
        password_entry = tb.Entry(card, textvariable=password_var, width=28, show="●")
        password_entry.grid(row=4, column=1, sticky="ew", pady=6)

        show_var = tk.BooleanVar(value=False)

        def _toggle_pw() -> None:
            password_entry.configure(show="" if show_var.get() else "●")

        tb.Checkbutton(
            card,
            text="Show",
            variable=show_var,
            command=_toggle_pw,
            bootstyle="round-toggle",
        ).grid(row=4, column=2, sticky="w", padx=(8, 0))

        # ── status label ──────────────────────────────────────────────
        status_var = StringVar(value="Ready.")
        status_style = StringVar(value="secondary")

        tb.Separator(card).grid(row=5, column=0, columnspan=3, sticky="ew", pady=(18, 10))

        status_lbl = tb.Label(
            card,
            textvariable=status_var,
            font=("-size", 9),
            bootstyle="secondary",
            anchor="w",
        )
        status_lbl.grid(row=6, column=0, columnspan=3, sticky="ew")

        # ── buttons ───────────────────────────────────────────────────
        btn_bar = tb.Frame(app, padding=(0, 0, 0, 14))
        btn_bar.grid(row=1, column=0, sticky="ew")
        btn_bar.columnconfigure((0, 1, 2), weight=1)

        def _set_status(msg: str, ok: bool) -> None:
            icon = "✅" if ok else "❌"
            status_var.set(f"{icon}  {msg}")
            style = "success" if ok else "danger"
            status_lbl.configure(bootstyle=style)

        def _on_register() -> None:
            ok, msg = self._svc.register(
                username_var.get().strip(), password_var.get()
            )
            _set_status(msg, ok)
            if ok:
                password_var.set("")

        def _on_login() -> None:
            ok, msg = self._svc.authenticate(
                username_var.get().strip(), password_var.get()
            )
            _set_status(msg, ok)
            if ok:
                password_var.set("")

        tb.Button(
            btn_bar,
            text="Register",
            width=18,
            command=_on_register,
            bootstyle="success-outline",
        ).grid(row=0, column=0, padx=(16, 6), sticky="e")

        tb.Button(
            btn_bar,
            text="Login",
            width=18,
            command=_on_login,
            bootstyle="primary",
        ).grid(row=0, column=1, padx=(6, 16), sticky="w")

        username_entry.focus_set()

        # bind Enter key to login
        app.bind("<Return>", lambda _e: _on_login())


# ===========================================================================
# entry point
# ===========================================================================
def main() -> None:
    service = UserService()
    if _GUI_AVAILABLE:
        AuthGUI(service=service, theme=Config.GUI_THEME).run()
    else:
        print("ℹ️  ttkbootstrap not found — falling back to CLI mode.")
        CLI(service=service).run()


if __name__ == "__main__":
    main()
