# Grain-128AEADv2 Secure Encrypted Storage System

This project is a secure encrypted storage system developed for the Modern Cryptography coursework. It implements the confidentiality component of Grain-128AEADv2 together with password-based key wrapping using PBKDF2-HMAC-SHA256 and AES-128-CCM.

The system provides a graphical user interface for encrypting and decrypting text, hexadecimal input, and files. It also supports secure key generation, IV generation, key wrapping, key loading, encrypted file storage, and decrypted file recovery.

## Features

- Grain-128AEADv2 confidentiality-only encryption and decryption
- Least-significant-bit-first processing for Grain inputs and outputs
- 128-bit Grain secret key input and generation
- 96-bit IV input and generation
- Text and hexadecimal plaintext input modes
- Plaintext file encryption support
- Manual and file-based decryption support
- Automatic extraction of IV from `IV || Ciphertext`
- Display of loaded NFSR and LFSR states
- Display of initialized NFSR and LFSR states after 512 initialization rounds
- Password-based key wrapping using PBKDF2-HMAC-SHA256
- AES-128-CCM encryption and authentication for stored Grain keys
- Associated Data support in both text and hexadecimal formats
- `.key`, `.enc`, and `.dec` file support
- Input validation and error handling through the GUI

## Project Structure

```text
CYS201_PROJECT/
├── gui.py
├── grain.py
├── key_management.py
├── File_manager.py
├── utilis.py
├── key_wrapping_verification_test.py
├── key_wrapping_verification.key
└── requirements.txt
