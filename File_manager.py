
import os


def save_encrypted_file(iv_hex, ciphertext_hex, filename):
    """Save the 96-bit IV followed by ciphertext in one .enc file."""
    if not isinstance(iv_hex, str) or len(iv_hex) != 24:
        raise ValueError("IV must be 24 hex characters.")

    if not isinstance(ciphertext_hex, str):
        raise ValueError("Ciphertext must be a hex string.")

    # Ensure both values contain valid hexadecimal data.
    try:
        bytes.fromhex(iv_hex)
        bytes.fromhex(ciphertext_hex)
    except ValueError as exc:
        raise ValueError("IV or ciphertext contains invalid hex characters.") from exc

    # Store the IV first so it can be extracted automatically during decryption.
    combined = iv_hex + ciphertext_hex

    dirname = os.path.dirname(filename)

    if dirname:
        os.makedirs(dirname, exist_ok=True)

    with open(filename, "w", encoding="utf-8") as f:
        f.write(combined)


def load_encrypted_file(filename):
    """Load a .enc file and separate the IV from the ciphertext."""
    with open(filename, "r", encoding="utf-8") as f:
        data = f.read().strip()

    if len(data) < 24:
        raise ValueError("Encrypted file content is too short.")

    # The first 24 hex characters represent the 96-bit IV.
    iv_hex = data[:24]
    ciphertext_hex = data[24:]

    # Reject malformed encrypted files before decryption.
    try:
        bytes.fromhex(iv_hex)

        if ciphertext_hex:
            bytes.fromhex(ciphertext_hex)
    except ValueError as exc:
        raise ValueError("Encrypted file contains invalid hex data.") from exc

    return iv_hex, ciphertext_hex


def save_decrypted_file(plaintext, filename):
    """Save recovered plaintext as binary data or UTF-8 text."""
    dirname = os.path.dirname(filename)

    if dirname:
        os.makedirs(dirname, exist_ok=True)

    # Preserve original bytes when decrypting files.
    if isinstance(plaintext, bytes):
        with open(filename, "wb") as f:
            f.write(plaintext)
    else:
        with open(filename, "w", encoding="utf-8") as f:
            f.write(str(plaintext))
