"""
TOTP Core Functions (v2)
========================
Extracted from v1's totp_generator.py and adapted for web use.

Contains:
  - TOTP code generation (RFC 6238)
  - Base32 secret validation
  - Password hashing and encryption key derivation (PBKDF2)
  - Fernet encryption/decryption for TOTP secrets
"""

import hmac
import hashlib
import struct
import time
import base64
import os

from cryptography.fernet import Fernet, InvalidToken

# ──────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────

# PBKDF2 iterations — how many times the password is hashed when deriving
# keys. 480,000 is the current OWASP recommendation for PBKDF2-HMAC-SHA256.
PBKDF2_ITERATIONS = 480_000


# ══════════════════════════════════════════════
# TOTP Core Functions
# ══════════════════════════════════════════════

def get_time_step(period=30):
    """Calculate the current TOTP time step (counter value).

    The counter increments every 'period' seconds (default: 30).
    Both server and authenticator app compute this independently.
    """
    return int(time.time()) // period


def get_time_remaining(period=30):
    """Return how many seconds until the current OTP expires.

    Example: if we're 12 seconds into the current 30-second window,
    there are 18 seconds remaining.
    """
    return period - (int(time.time()) % period)


def generate_totp(secret, time_step=None, digits=6):
    """Generate a TOTP code from a Base32 secret and the current time.

    Implements RFC 6238 (TOTP) using HMAC-SHA1.

    Args:
        secret:    Base32-encoded secret key (e.g., "JBSWY3DPEHPK3PXP")
        time_step: Override the time step (None = use current time)
        digits:    Number of digits in the output code (default: 6)

    Returns:
        A zero-padded string like "048359"
    """
    # Step 1: Decode the Base32 secret to raw bytes
    padding = "=" * ((8 - len(secret) % 8) % 8)
    secret_bytes = base64.b32decode(secret.upper() + padding)

    # Step 2: Get the time step
    if time_step is None:
        time_step = get_time_step()

    # Step 3: Pack the time step as an 8-byte big-endian integer
    time_bytes = struct.pack(">Q", time_step)

    # Step 4: Compute HMAC-SHA1(secret, time_bytes)
    hmac_hash = hmac.new(secret_bytes, time_bytes, hashlib.sha1).digest()

    # Step 5: Dynamic truncation — extract a 4-byte chunk from the hash
    offset = hmac_hash[-1] & 0x0F
    truncated = struct.unpack(">I", hmac_hash[offset:offset + 4])[0]
    truncated = truncated & 0x7FFFFFFF  # Clear sign bit

    # Step 6: Reduce to the desired number of digits
    code = truncated % (10 ** digits)
    return str(code).zfill(digits)


# ══════════════════════════════════════════════
# Input Validation
# ══════════════════════════════════════════════

def validate_base32_secret(secret):
    """Check if a string is a valid Base32-encoded TOTP secret.

    Valid characters: A-Z, 2-7 (plus optional '=' padding).
    Spaces and dashes are stripped automatically.

    Returns:
        (True, cleaned_secret) if valid
        (False, error_message) if invalid
    """
    cleaned = secret.replace(" ", "").replace("-", "").upper().rstrip("=")

    if not cleaned:
        return False, "Secret cannot be empty."

    valid_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    invalid = set(cleaned) - valid_chars
    if invalid:
        return False, f"Invalid Base32 characters: {', '.join(sorted(invalid))}"

    try:
        padding = "=" * ((8 - len(cleaned) % 8) % 8)
        base64.b32decode(cleaned + padding)
    except Exception:
        return False, "Could not decode as Base32. Check the key and try again."

    return True, cleaned


# ══════════════════════════════════════════════
# Key Derivation & Encryption
# ══════════════════════════════════════════════

def derive_keys(password, salt):
    """Derive an authentication hash AND an encryption key from one password.

    Uses PBKDF2-HMAC-SHA256 to generate 64 bytes of key material:
      - First 32 bytes  → password hash (stored in DB for login verification)
      - Last 32 bytes   → Fernet encryption key (used to encrypt TOTP secrets)

    Why derive both from one call?
      - Only one slow PBKDF2 computation per login
      - The two halves are cryptographically independent

    Args:
        password: The user's plaintext password (string)
        salt:     16 random bytes (stored alongside the password hash)

    Returns:
        (password_hash_hex, fernet_encryption_key_bytes)
    """
    material = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations=PBKDF2_ITERATIONS,
        dklen=64,
    )

    # First half: hex-encoded hash for password verification
    password_hash = material[:32].hex()

    # Second half: base64-encoded key for Fernet encryption
    encryption_key = base64.urlsafe_b64encode(material[32:64])

    return password_hash, encryption_key


def encrypt_secret(secret, encryption_key):
    """Encrypt a TOTP secret using a Fernet encryption key.

    Fernet handles AES encryption + HMAC integrity verification.
    Each call generates a unique IV, so the same plaintext produces
    different ciphertext every time.

    Args:
        secret:         The Base32 TOTP secret (plaintext string)
        encryption_key: Fernet key (bytes) from derive_keys()

    Returns:
        The encrypted secret as a string (safe to store in DB)
    """
    fernet = Fernet(encryption_key)
    encrypted = fernet.encrypt(secret.encode("utf-8"))
    return encrypted.decode("utf-8")


def decrypt_secret(encrypted_secret, encryption_key):
    """Decrypt a TOTP secret using a Fernet encryption key.

    Args:
        encrypted_secret: The encrypted string from encrypt_secret()
        encryption_key:   Fernet key (bytes) from derive_keys()

    Returns:
        The original Base32 TOTP secret (plaintext string)

    Raises:
        InvalidToken: If the key is wrong or data was tampered with
    """
    fernet = Fernet(encryption_key)
    decrypted = fernet.decrypt(encrypted_secret.encode("utf-8"))
    return decrypted.decode("utf-8")
