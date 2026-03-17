"""
TOTP One-Time Passcode Generator
=================================
Implements RFC 6238 (TOTP) from scratch using:
  - HMAC-SHA1 for code generation
  - PBKDF2 + Fernet (AES) for secure secret storage
  - User-provided Base32 secret key

Usage:
  First run:  Asks for your TOTP secret + a password to protect it.
  Later runs: Asks for your password, decrypts the secret, shows the OTP.
"""

import hmac
import hashlib
import struct
import time
import base64
import json
import os
import getpass

# 'Fernet' provides authenticated encryption (AES-128-CBC + HMAC-SHA256).
# We don't build our own encryption — that's a recipe for security bugs.
from cryptography.fernet import Fernet, InvalidToken

# ──────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────

# Where the encrypted secret is stored on disk.
# The dot prefix makes it a "hidden" file on some systems.
SECRET_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".totp_secret.json")

# PBKDF2 iterations — how many times the password is hashed when deriving
# the encryption key. Higher = slower to brute-force. 480,000 is the current
# OWASP recommendation for PBKDF2-HMAC-SHA256 (as of 2024).
PBKDF2_ITERATIONS = 480_000


# ══════════════════════════════════════════════
# TOTP Core Functions
# ══════════════════════════════════════════════

def get_time_step(period=30):
    """Calculate the current time step (counter value).

    The time step changes every 'period' seconds (default: 30).
    Both the server and your device do this same math independently.

    How it works:
      - time.time() returns current Unix timestamp (seconds since Jan 1, 1970)
      - Integer division (//) by 30 groups time into 30-second windows:
          Seconds  0–29  → step 0
          Seconds 30–59  → step 1
          Seconds 60–89  → step 2
          ...and so on forever
    """
    return int(time.time()) // period


def get_time_remaining(period=30):
    """Return how many seconds until the current OTP expires.

    How it works:
      - time.time() % period = how many seconds INTO the current window we are
      - period minus that = how many seconds are LEFT
      - Example: period=30, 12 seconds in → 30 - 12 = 18 seconds left
    """
    return period - (int(time.time()) % period)


def generate_totp(secret, time_step=None, digits=6):
    """Generate a TOTP code from a Base32 secret and the current time.

    This is the heart of the program — it implements RFC 6238 (TOTP).

    Args:
        secret:    Base32-encoded secret key (string like "JBSWY3DPEHPK3PXP")
        time_step: Override the time step (useful for testing). None = use current time.
        digits:    Number of digits in the output code (default: 6)

    Returns:
        A zero-padded string like "048359"
    """

    # ─── Step 1: Decode the Base32 secret back to raw bytes ───
    #
    # The secret is stored as Base32 text (A-Z, 2-7) for readability.
    # But HMAC needs raw bytes, so we decode it.
    #
    # Base32 strings must be a multiple of 8 characters. If our secret
    # was stripped of padding ('='), we add it back here.
    #   Formula: how many '=' to add = (8 - length % 8) % 8
    #   Example: length 30 → (8 - 30%8) % 8 = (8-6)%8 = 2 → add "=="
    padding = "=" * ((8 - len(secret) % 8) % 8)
    secret_bytes = base64.b32decode(secret.upper() + padding)

    # ─── Step 2: Get the time step ───
    if time_step is None:
        time_step = get_time_step()

    # ─── Step 3: Pack the time step into 8 bytes ───
    #
    # struct.pack(">Q", value) converts an integer to bytes:
    #   ">"  = big-endian (most significant byte first)
    #   "Q"  = unsigned 64-bit integer → always exactly 8 bytes
    #
    # Example: 57832456 → b'\x00\x00\x00\x00\x03\x72\xba\x08'
    #
    # The TOTP standard requires the counter to be an 8-byte value.
    time_bytes = struct.pack(">Q", time_step)

    # ─── Step 4: Compute HMAC-SHA1 ───
    #
    # HMAC = Hash-based Message Authentication Code
    # It takes: a KEY (our secret) + a MESSAGE (the time step)
    # and produces: a 20-byte hash (SHA-1 output size)
    #
    # Only someone with the correct key can produce the correct hash.
    # Even a 1-bit change in the key or message → completely different hash.
    hmac_hash = hmac.new(secret_bytes, time_bytes, hashlib.sha1).digest()

    # ─── Step 5: Dynamic truncation ───
    #
    # We have 20 bytes but only need a small number. The algorithm:
    #
    # 5a. Take the LAST byte of the hash. Use its lower 4 bits (value 0–15)
    #     as an offset — this tells us WHERE to read from in the hash.
    #     The & 0x0F operation keeps only the last 4 bits:
    #       0x3F & 0x0F = 0xF = 15
    #       0xA2 & 0x0F = 0x2 = 2
    offset = hmac_hash[-1] & 0x0F

    # 5b. Read 4 bytes starting at that offset.
    #     struct.unpack(">I", ...) reads 4 bytes as an unsigned 32-bit integer.
    #     [0] extracts the number from the tuple that unpack() returns.
    truncated = struct.unpack(">I", hmac_hash[offset:offset + 4])[0]

    # 5c. Clear the top bit to ensure a positive number.
    #     0x7FFFFFFF in binary = 0 followed by 31 ones.
    #     The & operation zeroes the sign bit while keeping everything else.
    truncated = truncated & 0x7FFFFFFF

    # ─── Step 6: Reduce to 6 digits ───
    #
    # Modulo 10^6 keeps only the last 6 digits:
    #   1234567890 % 1000000 = 567890
    #
    # .zfill(digits) pads with leading zeros if needed:
    #   "48359" → "048359"
    code = truncated % (10 ** digits)
    return str(code).zfill(digits)


# ══════════════════════════════════════════════
# Encryption / Storage Functions
# ══════════════════════════════════════════════

def derive_key(password, salt):
    """Derive a Fernet-compatible encryption key from a password.

    Uses PBKDF2 (Password-Based Key Derivation Function 2):
      1. Takes the password + a random salt
      2. Hashes them together 480,000 times (iterating makes brute-force slow)
      3. Outputs exactly 32 bytes — the right size for a Fernet key

    Why not just use the password directly?
      - Passwords are too short/weak to be encryption keys
      - Same password + different salt = different key (prevents precomputed attacks)
      - The iterations make each guess take real computation time

    Args:
        password: The user's password (string)
        salt:     Random bytes (16 bytes) — stored alongside the encrypted data

    Returns:
        A Fernet key (base64-encoded 32 bytes) ready for encryption/decryption
    """
    # hashlib.pbkdf2_hmac() is a standard library function:
    #   "sha256"     = the hash algorithm used internally
    #   password     = encoded to bytes
    #   salt         = the random salt
    #   iterations   = 480,000 rounds of hashing
    #   dklen=32     = output length: 32 bytes (256 bits)
    key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations=PBKDF2_ITERATIONS,
        dklen=32,
    )

    # Fernet expects the key to be base64-encoded (URL-safe variant).
    # base64.urlsafe_b64encode() converts 32 raw bytes → 44 ASCII characters.
    return base64.urlsafe_b64encode(key)


def encrypt_secret(secret, password):
    """Encrypt a TOTP secret with a password and return the data to store.

    Flow:
      1. Generate a random 16-byte salt (unique per encryption)
      2. Derive an encryption key from (password + salt) using PBKDF2
      3. Encrypt the secret using Fernet (AES-128-CBC + HMAC-SHA256)
      4. Return the salt + encrypted blob (both needed for decryption)

    Returns:
        dict with 'salt' (hex string) and 'encrypted_secret' (string)
    """
    # os.urandom(16) generates 16 cryptographically random bytes.
    # This salt is stored in the file — it's NOT a secret, but it ensures
    # that the same password produces a different key each time.
    salt = os.urandom(16)

    # Derive the encryption key from password + salt
    key = derive_key(password, salt)

    # Create a Fernet cipher object with our derived key
    fernet = Fernet(key)

    # Encrypt the secret. Fernet handles:
    #   - Generating a random IV (initialization vector)
    #   - AES-128-CBC encryption
    #   - HMAC-SHA256 for integrity verification
    #   - Combining it all into one token
    encrypted = fernet.encrypt(secret.encode("utf-8"))

    return {
        # .hex() converts bytes to a hex string for JSON storage
        # Example: b'\xa1\xb2' → "a1b2"
        "salt": salt.hex(),
        # .decode() converts bytes to a string for JSON storage
        "encrypted_secret": encrypted.decode("utf-8"),
    }


def save_secret(data):
    """Write the encrypted secret data to disk as JSON.

    The file contains:
      - salt: needed to re-derive the encryption key
      - encrypted_secret: the Fernet-encrypted TOTP secret
    """
    with open(SECRET_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def load_secret():
    """Read the encrypted secret data from disk.

    Returns:
        dict with 'salt' and 'encrypted_secret', or None if file doesn't exist
    """
    if not os.path.exists(SECRET_FILE):
        return None

    with open(SECRET_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def decrypt_secret(password):
    """Load the encrypted file and decrypt the TOTP secret using the password.

    Flow:
      1. Read the JSON file (salt + encrypted blob)
      2. Re-derive the encryption key from (password + stored salt)
      3. Decrypt with Fernet
      4. Return the plaintext secret

    Raises:
        InvalidToken: If the password is wrong (Fernet detects this automatically)
        FileNotFoundError: If no secret file exists yet

    Returns:
        The original Base32 TOTP secret (string)
    """
    data = load_secret()
    if data is None:
        raise FileNotFoundError("No secret file found. Run setup first.")

    # Convert the salt back from hex string to bytes
    # Example: "a1b2c3..." → b'\xa1\xb2\xc3...'
    salt = bytes.fromhex(data["salt"])

    # Re-derive the same encryption key using the same password + salt.
    # If the password is correct, we get the same key → decryption works.
    # If the password is wrong, we get a different key → Fernet raises InvalidToken.
    key = derive_key(password, salt)

    fernet = Fernet(key)

    # Decrypt the secret. Fernet also verifies integrity here —
    # if the file was tampered with, this will also raise InvalidToken.
    decrypted = fernet.decrypt(data["encrypted_secret"].encode("utf-8"))

    return decrypted.decode("utf-8")


# ══════════════════════════════════════════════
# Input Validation
# ══════════════════════════════════════════════

def validate_base32_secret(secret):
    """Check if a string is a valid Base32-encoded TOTP secret.

    Valid Base32 characters: A-Z and 2-7 (plus optional '=' padding).
    We also accept lowercase (we'll convert to uppercase).

    Why validate? If someone pastes a typo or the wrong kind of key,
    we want to catch it immediately — not when HMAC produces garbage.

    Returns:
        (True, cleaned_secret) if valid, (False, error_message) if invalid
    """
    # Remove spaces and dashes (some services format keys with separators)
    # Example: "JBSW Y3DP EHPK 3PXP" → "JBSWY3DPEHPK3PXP"
    cleaned = secret.replace(" ", "").replace("-", "").upper().rstrip("=")

    if not cleaned:
        return False, "Secret cannot be empty."

    # Check that every character is valid Base32 (A-Z, 2-7)
    valid_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    invalid = set(cleaned) - valid_chars
    if invalid:
        return False, f"Invalid Base32 characters: {', '.join(sorted(invalid))}"

    # Try decoding to make sure the length is valid
    try:
        padding = "=" * ((8 - len(cleaned) % 8) % 8)
        base64.b32decode(cleaned + padding)
    except Exception:
        return False, "Could not decode as Base32. Check the key and try again."

    return True, cleaned


# ══════════════════════════════════════════════
# User Interface
# ══════════════════════════════════════════════

def setup_mode():
    """First-time setup: collect the user's TOTP secret and encrypt it.

    This runs when no encrypted secret file exists yet.
    """
    print()
    print("  FIRST-TIME SETUP")
    print("  " + "─" * 40)
    print()
    print("  Paste the Base32 secret key from your service")
    print("  (e.g., from GitHub, Google, etc.).")
    print()

    # ─── Get and validate the TOTP secret ───
    while True:
        secret = input("  Secret key: ").strip()
        is_valid, result = validate_base32_secret(secret)

        if is_valid:
            secret = result  # Use the cleaned version
            break
        else:
            print(f"  ✗ {result}")
            print("  Please try again.\n")

    # ─── Get a password to protect the secret ───
    print()
    print("  Now create a password to protect your secret.")
    print("  You'll need this password each time you generate a code.")
    print()

    while True:
        # getpass.getpass() reads input WITHOUT showing characters on screen.
        # This prevents shoulder-surfing (someone reading your screen).
        password = getpass.getpass("  Password: ")

        if len(password) < 1:
            print("  ✗ Password cannot be empty.")
            continue

        confirm = getpass.getpass("  Confirm password: ")

        if password != confirm:
            print("  ✗ Passwords don't match. Try again.\n")
            continue

        break

    # ─── Encrypt and save ───
    print()
    print("  Encrypting and saving your secret...")
    encrypted_data = encrypt_secret(secret, password)
    save_secret(encrypted_data)
    print("  ✓ Secret saved securely.")

    return secret


def generate_mode():
    """Regular mode: load the encrypted secret, decrypt it, generate a code.

    This runs when an encrypted secret file already exists.
    """
    print()
    print("  Enter your password to generate an OTP.")
    print()

    password = getpass.getpass("  Password: ")

    print()
    print("  Decrypting...")

    try:
        secret = decrypt_secret(password)
    except InvalidToken:
        # Fernet raises InvalidToken when:
        #   - The password (and thus the derived key) is wrong
        #   - The encrypted file was tampered with
        print("  ✗ Wrong password or corrupted data.")
        return None

    return secret


def display_otp(secret):
    """Generate and display the current TOTP code with time remaining."""
    otp = generate_totp(secret)
    remaining = get_time_remaining()

    print()
    print("  " + "═" * 35)
    print(f"  ║  Your OTP:    {otp}             ║")
    print(f"  ║  Expires in:  {remaining:>2} seconds        ║")
    print("  " + "═" * 35)
    print()


def main():
    """Main entry point — routes to setup or generate mode."""
    print()
    print("=" * 45)
    print("     TOTP One-Time Passcode Generator")
    print("=" * 45)

    # Check if we already have a saved secret
    existing = load_secret()

    if existing is None:
        # No secret file → first-time setup
        secret = setup_mode()
    else:
        # Secret file exists → decrypt and generate
        secret = generate_mode()

    if secret is None:
        # Something went wrong (wrong password, etc.)
        return

    # Show the OTP
    display_otp(secret)

    # Offer to reset (delete the saved secret)
    print("  Options:")
    print("    [Enter] Exit")
    print("    [r]     Reset (delete saved secret)")
    print()
    choice = input("  Choice: ").strip().lower()

    if choice == "r":
        confirm = input("  Are you sure? This deletes your saved secret. (y/n): ").strip().lower()
        if confirm == "y":
            os.remove(SECRET_FILE)
            print("  ✓ Secret deleted. Run the program again to set up a new one.")
        else:
            print("  Reset cancelled.")

    print()


if __name__ == "__main__":
    main()
