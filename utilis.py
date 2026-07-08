"""
Bit-conversion utilities for the Grain-128AEADv2 implementation.

The functions use least-significant-bit-first ordering within each byte,
as required by the Grain specification.
"""


def hex_to_bits_lsb(hex_string):
    """Convert hexadecimal bytes into an LSB-first bit list."""
    data = bytes.fromhex(hex_string)
    bits = []

    # Read bit positions 0 to 7 from each byte.
    for byte in data:
        bits.extend((byte >> i) & 1 for i in range(8))

    return bits


def bits_to_hex_lsb(bits):
    """Convert an LSB-first bit list back into hexadecimal bytes."""
    result = bytearray()

    for i in range(0, len(bits), 8):
        byte = 0

        # Rebuild each byte using its original bit positions.
        for j in range(8):
            if i + j < len(bits):
                byte |= bits[i + j] << j

        result.append(byte)

    return result.hex()


def xor_bits(a, b):
    """Return the bitwise XOR of two bit lists."""
    return [x ^ y for x, y in zip(a, b)]
