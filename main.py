"""
main.py — Interactive CLI for the Text Encryption Tool
Run: python main.py
"""

import json
import sys
import time

from encryptor import (
    aes_encrypt, aes_decrypt,
    des_encrypt, des_decrypt,
    rsa_generate_keys, rsa_encrypt, rsa_decrypt,
    hybrid_encrypt, hybrid_decrypt,
)

# ─────────────────────────────────────────────
#  Terminal colour helpers (work on Windows too
#  when run from VS Code integrated terminal)
# ─────────────────────────────────────────────

class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    YELLOW = "\033[93m"
    RED    = "\033[91m"
    DIM    = "\033[2m"
    BLUE   = "\033[94m"
    MAGENTA= "\033[95m"

def cprint(text, color=C.RESET, bold=False):
    prefix = (C.BOLD if bold else "") + color
    print(f"{prefix}{text}{C.RESET}")

def header():
    print()
    cprint("╔══════════════════════════════════════════════════╗", C.CYAN)
    cprint("║        Text Encryption Tool  v1.0                ║", C.CYAN, bold=True)
    cprint("║        Pinnacle Labs — Cybersecurity Project      ║", C.CYAN)
    cprint("║        Algorithms: AES-256 · DES · RSA-2048       ║", C.DIM)
    cprint("╚══════════════════════════════════════════════════╝", C.CYAN)
    print()

def menu():
    cprint("  Select an operation:", C.YELLOW, bold=True)
    cprint("  [1]  AES-256-CBC  Encrypt", C.GREEN)
    cprint("  [2]  AES-256-CBC  Decrypt", C.GREEN)
    cprint("  [3]  DES-CBC      Encrypt  (legacy/educational)", C.YELLOW)
    cprint("  [4]  DES-CBC      Decrypt", C.YELLOW)
    cprint("  [5]  RSA-2048     Generate key pair", C.BLUE)
    cprint("  [6]  RSA-2048     Encrypt", C.BLUE)
    cprint("  [7]  RSA-2048     Decrypt", C.BLUE)
    cprint("  [8]  Hybrid RSA+AES  Encrypt  (real-world pattern)", C.MAGENTA)
    cprint("  [9]  Hybrid RSA+AES  Decrypt", C.MAGENTA)
    cprint("  [0]  Exit", C.DIM)
    print()

def ask(prompt, secret=False):
    """Prompt user for input. If secret=True, no echo (Unix only)."""
    try:
        if secret:
            import getpass
            return getpass.getpass(f"  {prompt}: ")
    except Exception:
        pass
    return input(f"  {prompt}: ").strip()

def show_result(label, value, color=C.GREEN):
    print()
    cprint(f"  ── {label} {'─' * (44 - len(label))}", color)
    if isinstance(value, dict):
        for k, v in value.items():
            cprint(f"  {k:<18}: ", C.DIM, bold=False)
            print(f"  {' ' * 20}{C.CYAN}{v}{C.RESET}")
    else:
        cprint(f"  {value}", color)
    cprint("  " + "─" * 46, color)
    print()

def spinner(message, func, *args):
    """Run func(*args) while showing a spinner."""
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    import threading, itertools

    result_holder = [None]
    error_holder  = [None]

    def run():
        try:
            result_holder[0] = func(*args)
        except Exception as e:
            error_holder[0] = e

    t = threading.Thread(target=run)
    t.start()
    i = 0
    while t.is_alive():
        print(f"\r  {C.CYAN}{frames[i % len(frames)]}{C.RESET}  {message} …", end="", flush=True)
        time.sleep(0.08)
        i += 1
    print("\r" + " " * 60 + "\r", end="")

    if error_holder[0]:
        raise error_holder[0]
    return result_holder[0]

# ─────────────────────────────────────────────
#  Global RSA key store (in-session)
# ─────────────────────────────────────────────
rsa_keys = {"public": None, "private": None}

def require_rsa_keys():
    if rsa_keys["public"] is None:
        cprint("  ⚠  No RSA keys loaded. Generate or load keys first (option 5).", C.YELLOW)
        return False
    return True

# ─────────────────────────────────────────────
#  Handlers
# ─────────────────────────────────────────────

def handle_aes_encrypt():
    cprint("\n  ── AES-256-CBC Encryption ──", C.GREEN, bold=True)
    text = ask("Enter plaintext")
    if not text:
        cprint("  ✗ Empty input.", C.RED); return
    pwd  = ask("Enter password (used to derive key)", secret=True)
    result = aes_encrypt(text, pwd)
    show_result("Encrypted payload (save this JSON)", json.dumps(result, indent=2), C.GREEN)

def handle_aes_decrypt():
    cprint("\n  ── AES-256-CBC Decryption ──", C.GREEN, bold=True)
    cprint("  Paste the JSON payload (algorithm/iv/ciphertext), then press Enter twice:", C.DIM)
    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)
    try:
        payload = json.loads("\n".join(lines))
    except json.JSONDecodeError:
        cprint("  ✗ Invalid JSON.", C.RED); return
    pwd = ask("Enter password", secret=True)
    try:
        plain = aes_decrypt(payload, pwd)
        show_result("Decrypted plaintext", plain, C.GREEN)
    except Exception as e:
        cprint(f"  ✗ Decryption failed: {e}", C.RED)

def handle_des_encrypt():
    cprint("\n  ── DES-CBC Encryption ──", C.YELLOW, bold=True)
    cprint("  ⚠  DES uses a 56-bit key and is considered INSECURE.", C.YELLOW)
    cprint("     Included here for educational comparison with AES.", C.DIM)
    text = ask("Enter plaintext")
    if not text:
        cprint("  ✗ Empty input.", C.RED); return
    pwd  = ask("Enter password", secret=True)
    result = des_encrypt(text, pwd)
    show_result("Encrypted payload", json.dumps(result, indent=2), C.YELLOW)

def handle_des_decrypt():
    cprint("\n  ── DES-CBC Decryption ──", C.YELLOW, bold=True)
    cprint("  Paste the JSON payload, then press Enter twice:", C.DIM)
    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)
    try:
        payload = json.loads("\n".join(lines))
    except json.JSONDecodeError:
        cprint("  ✗ Invalid JSON.", C.RED); return
    pwd = ask("Enter password", secret=True)
    try:
        plain = des_decrypt(payload, pwd)
        show_result("Decrypted plaintext", plain, C.YELLOW)
    except Exception as e:
        cprint(f"  ✗ Decryption failed: {e}", C.RED)

def handle_rsa_generate():
    cprint("\n  ── RSA-2048 Key Generation ──", C.BLUE, bold=True)
    cprint("  Generating 2048-bit RSA key pair …", C.DIM)
    pub, priv = spinner("Generating RSA-2048 key pair", rsa_generate_keys, 2048)
    rsa_keys["public"]  = pub
    rsa_keys["private"] = priv
    cprint("  ✓  Keys generated and stored in session.", C.GREEN)

    save = ask("Save keys to files? [y/n]").lower()
    if save == "y":
        with open("public_key.pem", "wb")  as f: f.write(pub.save_pkcs1())
        with open("private_key.pem", "wb") as f: f.write(priv.save_pkcs1())
        cprint("  ✓  Saved: public_key.pem  private_key.pem", C.GREEN)
    else:
        cprint("  Keys are available in this session only.", C.DIM)

def handle_rsa_encrypt():
    cprint("\n  ── RSA-2048 Encryption ──", C.BLUE, bold=True)
    if not require_rsa_keys(): return
    text = ask("Enter plaintext (max ~245 bytes for 2048-bit RSA)")
    if not text:
        cprint("  ✗ Empty input.", C.RED); return
    try:
        result = rsa_encrypt(text, rsa_keys["public"])
        show_result("Encrypted payload", json.dumps(result, indent=2), C.BLUE)
    except Exception as e:
        cprint(f"  ✗ Encryption failed: {e}", C.RED)
        cprint("  Tip: RSA can only encrypt small messages. Use Hybrid (option 8) for longer text.", C.YELLOW)

def handle_rsa_decrypt():
    cprint("\n  ── RSA-2048 Decryption ──", C.BLUE, bold=True)
    if not require_rsa_keys(): return
    cprint("  Paste the JSON payload, then press Enter twice:", C.DIM)
    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)
    try:
        payload = json.loads("\n".join(lines))
        plain = rsa_decrypt(payload, rsa_keys["private"])
        show_result("Decrypted plaintext", plain, C.BLUE)
    except Exception as e:
        cprint(f"  ✗ Decryption failed: {e}", C.RED)

def handle_hybrid_encrypt():
    cprint("\n  ── Hybrid RSA+AES Encryption ──", C.MAGENTA, bold=True)
    cprint("  This mimics how TLS/PGP work:", C.DIM)
    cprint("  → Data encrypted with random AES session key", C.DIM)
    cprint("  → Session key encrypted with RSA public key", C.DIM)
    if not require_rsa_keys(): return
    text = ask("Enter plaintext (any length)")
    if not text:
        cprint("  ✗ Empty input.", C.RED); return
    result = hybrid_encrypt(text, rsa_keys["public"])
    show_result("Encrypted payload", json.dumps(result, indent=2), C.MAGENTA)

def handle_hybrid_decrypt():
    cprint("\n  ── Hybrid RSA+AES Decryption ──", C.MAGENTA, bold=True)
    if not require_rsa_keys(): return
    cprint("  Paste the JSON payload, then press Enter twice:", C.DIM)
    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)
    try:
        payload = json.loads("\n".join(lines))
        plain = hybrid_decrypt(payload, rsa_keys["private"])
        show_result("Decrypted plaintext", plain, C.MAGENTA)
    except Exception as e:
        cprint(f"  ✗ Decryption failed: {e}", C.RED)

# ─────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────

HANDLERS = {
    "1": handle_aes_encrypt,
    "2": handle_aes_decrypt,
    "3": handle_des_encrypt,
    "4": handle_des_decrypt,
    "5": handle_rsa_generate,
    "6": handle_rsa_encrypt,
    "7": handle_rsa_decrypt,
    "8": handle_hybrid_encrypt,
    "9": handle_hybrid_decrypt,
}

def main():
    header()
    while True:
        menu()
        choice = ask("Choose option").strip()
        if choice == "0":
            cprint("\n  Goodbye. Stay secure.\n", C.CYAN)
            sys.exit(0)
        handler = HANDLERS.get(choice)
        if handler:
            try:
                handler()
            except KeyboardInterrupt:
                cprint("\n  ↩  Cancelled.\n", C.DIM)
        else:
            cprint("  ✗ Invalid choice. Try again.", C.RED)
        input(f"\n  {C.DIM}Press Enter to continue …{C.RESET}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        cprint("\n\n  Interrupted. Goodbye.\n", C.DIM)
