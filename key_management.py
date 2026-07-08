import os
import json
import base64
import secrets

from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


# PBKDF2 work factor required by the assignment
DEFAULT_ITERATIONS = 600000


def validate_hex_string(value, expected_len=None, name="Value"):
    """Validate hexadecimal input and optional length."""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a hex string.")

    value = value.strip()

    if expected_len is not None and len(value) != expected_len:
        raise ValueError(f"{name} must be {expected_len} hex characters.")

    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{name} contains invalid hex characters.") from exc

    return value


def generate_secret_key():
    """Generate a random 128-bit Grain secret key."""
    return secrets.token_hex(16)


def ad_to_bytes(associated_data="", associated_data_mode="text"):
    """Convert Associated Data from text or hex into bytes."""
    if associated_data is None:
        associated_data = ""

    associated_data = associated_data.strip()

    if associated_data_mode == "text":
        return associated_data.encode("utf-8")

    if associated_data_mode == "hex":
        if associated_data == "":
            return b""

        try:
            return bytes.fromhex(associated_data)
        except ValueError as exc:
            raise ValueError("Associated Data is set to HEX, but it is not valid hex.") from exc

    raise ValueError("Associated Data mode must be either 'text' or 'hex'.")


def derive_key(password, salt, iterations=DEFAULT_ITERATIONS):
    """Derive a 128-bit wrapping key with PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password cannot be empty.")

    if not isinstance(salt, bytes) or len(salt) != 16:
        raise ValueError("Salt must be 16 bytes.")

    # Derive a 16-byte AES wrapping key
    return PBKDF2(
        password,
        salt,
        dkLen=16,
        count=iterations,
        hmac_hash_module=SHA256
    )


def wrap_key(
    secret_key_hex,
    password,
    associated_data="",
    associated_data_mode="text",
    salt=None,
    nonce=None,
    iterations=DEFAULT_ITERATIONS
):
    """Encrypt and authenticate the Grain key using AES-128-CCM."""

    validate_hex_string(secret_key_hex, 32, "Secret Key")

    if not password:
        raise ValueError("Password cannot be empty.")

    # Generate fresh random values during normal use
    if salt is None:
        salt = get_random_bytes(16)
    else:
        if isinstance(salt, str):
            salt = bytes.fromhex(validate_hex_string(salt, 32, "Salt"))
        if len(salt) != 16:
            raise ValueError("Salt must be 16 bytes.")

    if nonce is None:
        nonce = get_random_bytes(12)
    else:
        if isinstance(nonce, str):
            nonce = bytes.fromhex(validate_hex_string(nonce, 24, "AES-CCM Nonce"))
        if len(nonce) != 12:
            raise ValueError("AES-CCM Nonce must be 12 bytes.")

    ad_bytes = ad_to_bytes(associated_data, associated_data_mode)

    # Derive the AES key from the user password
    wrapping_key = derive_key(password, salt, iterations)

    cipher = AES.new(
        wrapping_key,
        AES.MODE_CCM,
        nonce=nonce,
        mac_len=16
    )

    # AD is authenticated but not encrypted
    cipher.update(ad_bytes)

    secret_key_bytes = bytes.fromhex(secret_key_hex)
    ciphertext = cipher.encrypt(secret_key_bytes)
    tag = cipher.digest()

    # Store binary values as Base64 for JSON compatibility
    return {
        "salt": base64.b64encode(salt).decode("utf-8"),
        "iterations": iterations,
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "tag": base64.b64encode(tag).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }


def unwrap_key(
    data,
    password,
    associated_data="",
    associated_data_mode="text"
):
    """Recover and verify the Grain key from wrapped key data."""

    if not password:
        raise ValueError("Password cannot be empty.")

    if not isinstance(data, dict):
        raise ValueError("Invalid .key file format.")

    try:
        salt = base64.b64decode(data["salt"])
        iterations = int(data.get("iterations", DEFAULT_ITERATIONS))
        nonce = base64.b64decode(data["nonce"])
        tag = base64.b64decode(data["tag"])
        ciphertext = base64.b64decode(data["ciphertext"])
    except Exception as exc:
        raise ValueError("Invalid .key file format.") from exc

    if len(salt) != 16:
        raise ValueError("Invalid salt length in .key file.")

    if len(nonce) != 12:
        raise ValueError("Invalid AES-CCM nonce length in .key file.")

    if len(tag) != 16:
        raise ValueError("Invalid AES-CCM tag length in .key file.")

    ad_bytes = ad_to_bytes(associated_data, associated_data_mode)

    # Recreate the same wrapping key from stored parameters
    wrapping_key = derive_key(password, salt, iterations)

    cipher = AES.new(
        wrapping_key,
        AES.MODE_CCM,
        nonce=nonce,
        mac_len=16
    )

    cipher.update(ad_bytes)

    # Verification fails if password, AD, ciphertext, or tag is wrong
    try:
        secret_key = cipher.decrypt_and_verify(ciphertext, tag)
    except Exception as exc:
        raise ValueError(
            "Authentication failed: wrong password, wrong Associated Data, or modified .key file."
        ) from exc

    if len(secret_key) != 16:
        raise ValueError("Unwrapped key is not 128 bits.")

    return secret_key.hex()


def save_key_file(data, filename):
    """Save wrapped key metadata as a JSON .key file."""
    dirname = os.path.dirname(filename)

    if dirname:
        os.makedirs(dirname, exist_ok=True)

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)


def load_key_file(filename):
    """Load wrapped key metadata from a JSON .key file."""
    with open(filename, "r", encoding="utf-8") as f:
        return json.load(f)