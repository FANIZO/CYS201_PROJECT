import base64

from key_management import (
    derive_key,
    wrap_key,
    unwrap_key
)


def main():
    # Exact assignment verification inputs
    password = "CYS201!"
    salt_hex = "00112233445566778899aabbccddeeff"
    iterations = 600000

    associated_data_hex = "000102030405060708090a0b0c0d0e0f"
    secret_key_hex = "0123456789abcdef0123456789abcdef"
    aes_nonce_hex = "000102030405060708090a0b"

    print("=" * 65)
    print("KEY WRAPPING VERIFICATION TEST")
    print("=" * 65)

    print("\nINPUTS")
    print("-" * 65)
    print(f"Password             : {password}")
    print(f"Salt                 : {salt_hex}")
    print(f"Iteration Count      : {iterations}")
    print(f"Associated Data      : {associated_data_hex}")
    print(f"Associated Data Mode : HEX")
    print(f"Secret Grain Key     : {secret_key_hex}")
    print(f"AES-CCM Nonce        : {aes_nonce_hex}")

    # ---------------------------------------------------------
    # 1. Derive the 128-bit wrapping key
    # ---------------------------------------------------------
    wrapping_key = derive_key(
        password=password,
        salt=bytes.fromhex(salt_hex),
        iterations=iterations
    )

    # ---------------------------------------------------------
    # 2. Wrap the Grain secret key using fixed salt and nonce
    # ---------------------------------------------------------
    wrapped_data = wrap_key(
        secret_key_hex=secret_key_hex,
        password=password,
        associated_data=associated_data_hex,
        associated_data_mode="hex",
        salt=salt_hex,
        nonce=aes_nonce_hex,
        iterations=iterations
    )

    # Decode Base64 fields stored by key_management.py
    encrypted_secret_key = base64.b64decode(
        wrapped_data["ciphertext"]
    ).hex()

    authentication_tag = base64.b64decode(
        wrapped_data["tag"]
    ).hex()

    stored_salt = base64.b64decode(
        wrapped_data["salt"]
    ).hex()

    stored_nonce = base64.b64decode(
        wrapped_data["nonce"]
    ).hex()

    # ---------------------------------------------------------
    # 3. Unwrap the key to verify correct recovery
    # ---------------------------------------------------------
    recovered_secret_key = unwrap_key(
        data=wrapped_data,
        password=password,
        associated_data=associated_data_hex,
        associated_data_mode="hex"
    )

    recovery_successful = recovered_secret_key == secret_key_hex

    print("\nOUTPUTS")
    print("-" * 65)
    print(f"Derived Wrapping Key : {wrapping_key.hex()}")
    print(f"Encrypted Secret Key : {encrypted_secret_key}")
    print(f"Authentication Tag   : {authentication_tag}")
    print(f"Recovered Secret Key : {recovered_secret_key}")

    print("\nFILE METADATA CHECK")
    print("-" * 65)
    print(f"Stored Salt          : {stored_salt}")
    print(f"Stored AES Nonce     : {stored_nonce}")
    print(f"Stored Iterations    : {wrapped_data['iterations']}")

    print("\nVERIFICATION")
    print("-" * 65)
    print(f"Key Recovery Success : {recovery_successful}")

    if recovery_successful:
        print("RESULT               : PASS")
    else:
        print("RESULT               : FAIL")

    print("=" * 65)


if __name__ == "__main__":
    main()