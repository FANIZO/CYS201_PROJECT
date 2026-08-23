# Grain-128AEADv2 Secure Encrypted Storage System

A Python-based secure storage application developed for a **Modern Cryptography coursework project**. The system implements the **confidentiality component of Grain-128AEADv2** and combines it with password-based key management using **PBKDF2-HMAC-SHA256** and **AES-128-CCM**.

The application provides a graphical user interface for encrypting and decrypting text and files, generating cryptographic keys and IVs, protecting Grain secret keys with a password, and storing encrypted data in `.enc` files.

> **Note:** This project is intended for educational and academic purposes. It is not intended to replace professionally reviewed cryptographic software for production use.

---

## Screenshots

### Main Interface

The main interface provides access to key management, IV generation, encryption and decryption workflows, internal Grain state monitoring, and recovered plaintext output.

![Main Interface](screenshots/main-interface.png)

### Encryption and Decryption Workflow

Example of encrypting plaintext using a generated Grain key and IV, including the resulting ciphertext and internal NFSR/LFSR states.

![Encryption Workflow](screenshots/encryption-workflow.png)

### Key Management

The key management interface provides functionality for generating a Grain secret key, protecting it with a password, supplying Associated Data, and saving or loading the protected key.

![Key Management](screenshots/key-management.png)

---

## Overview

The project is divided into three main areas:

1. **Grain-128AEADv2 confidentiality**

   * 128-bit secret key
   * 96-bit IV
   * LSB-first bit processing
   * NFSR and LFSR state initialization
   * 512-round initialization
   * Keystream generation
   * XOR-based encryption and decryption

2. **Password-based key management**

   * PBKDF2-HMAC-SHA256
   * 600,000 PBKDF2 iterations
   * 128-bit AES wrapping key
   * AES-128-CCM
   * Authentication tag verification
   * Salt and nonce generation
   * Associated Data support
   * JSON-based `.key` files

3. **Application and file management**

   * Tkinter graphical interface
   * Text and hexadecimal input
   * Encrypted file creation and loading
   * Automatic IV extraction
   * Decrypted file recovery
   * Input validation and error handling

---

## Features

### Grain-128AEADv2 Confidentiality

* Generate a random 128-bit Grain secret key
* Accept 128-bit key input
* Generate a random 96-bit IV
* Accept 96-bit IV input
* Convert hexadecimal data using LSB-first bit ordering
* Initialize the NFSR with the secret key
* Initialize the LFSR using the IV
* Perform the 512-round initialization procedure
* Generate the encryption keystream
* Encrypt plaintext using bitwise XOR
* Decrypt ciphertext using the same keystream process
* Display loaded NFSR and LFSR states
* Display initialized NFSR and LFSR states

### Key Management

* Generate cryptographically random Grain secret keys
* Derive a 128-bit AES wrapping key from a password
* Use PBKDF2-HMAC-SHA256 for password-based key derivation
* Use 600,000 PBKDF2 iterations
* Generate a random 16-byte salt
* Generate a random 12-byte AES-CCM nonce
* Protect the Grain secret key using AES-128-CCM
* Authenticate Associated Data
* Verify the authentication tag during key recovery
* Detect incorrect passwords or modified key data
* Store wrapped key metadata in JSON-based `.key` files

### Associated Data

Associated Data can be supplied in either:

* **Text mode**
* **Hexadecimal mode**

The Associated Data is authenticated by AES-CCM but is not encrypted.

### File Handling

* Save encrypted data as `.enc`
* Store the IV before the ciphertext
* Automatically extract the IV when loading an encrypted file
* Validate encrypted file contents before decryption
* Save recovered plaintext to files
* Preserve binary data when decrypted plaintext is provided as bytes

### Graphical User Interface

The application includes a Tkinter-based GUI with functionality for:

* Secret key generation
* IV generation
* Text input
* Hexadecimal input
* Encryption
* Decryption
* File encryption
* File decryption
* Key wrapping
* Key loading
* Password authentication
* Associated Data input
* NFSR/LFSR state display
* Input validation
* Error handling

---

## Cryptographic Architecture

The system uses two separate cryptographic layers.

### 1. Data Encryption

```text
                Secret Key + IV
                       │
                       ▼
              Grain-128AEADv2
                       │
                512-round
               initialization
                       │
                       ▼
                Keystream
                       │
                       ▼
Plaintext ──────── XOR ────────> Ciphertext
```

The Grain implementation processes the key and IV using least-significant-bit-first ordering and performs the initialization procedure before generating the keystream.

### 2. Secret Key Protection

The Grain secret key is protected separately using a password:

```text
             User Password
                   │
                   ▼
        PBKDF2-HMAC-SHA256
                   │
             600,000 rounds
                   │
                   ▼
          128-bit AES Key
                   │
                   ▼
            AES-128-CCM
                   │
        ┌──────────┴──────────┐
        ▼                     ▼
 Encrypted Grain Key    Authentication Tag
```

The salt, nonce, iteration count, ciphertext, and authentication tag are stored as metadata in the `.key` file.

---

## Encryption Workflow

```text
User Input
    │
    ▼
Validate Key and IV
    │
    ▼
Convert Hexadecimal → LSB-first Bits
    │
    ▼
Initialize NFSR and LFSR
    │
    ▼
512-Round Initialization
    │
    ▼
Generate Keystream
    │
    ▼
XOR Plaintext with Keystream
    │
    ▼
Ciphertext
    │
    ├───────────────┐
    │               │
    ▼               ▼
 .enc File       Display in GUI
```

---

## Key Wrapping Workflow

```text
Password
   │
   ▼
PBKDF2-HMAC-SHA256
   │
   ├── Salt
   └── 600,000 iterations
   │
   ▼
128-bit AES Wrapping Key
   │
   ▼
AES-128-CCM
   │
   ├── Encrypted Grain Secret Key
   ├── Authentication Tag
   └── Nonce
   │
   ▼
JSON-based .key File
```

During recovery, the application derives the AES wrapping key again and uses AES-CCM authentication to verify the password, Associated Data, and stored key material before returning the original Grain secret key.

---

## File Format

### `.enc` encrypted files

Encrypted files are stored as:

```text
IV || Ciphertext
```

The IV is 96 bits, represented by **24 hexadecimal characters**.

When an `.enc` file is loaded, the application automatically separates the first 24 hexadecimal characters as the IV and treats the remaining data as ciphertext.

### `.key` files

The key-management layer stores JSON metadata containing:

```text
{
    "salt": "...",
    "iterations": 600000,
    "nonce": "...",
    "tag": "...",
    "ciphertext": "..."
}
```

Binary values are Base64 encoded for JSON storage.

---

## Project Structure

```text
CYS201_PROJECT/
│
├── gui.py
│   └── Tkinter graphical user interface
│
├── grain.py
│   └── Grain-128AEADv2 confidentiality implementation
│
├── key_management.py
│   └── Password-based key derivation and AES-128-CCM key wrapping
│
├── File_manager.py
│   └── Encrypted and decrypted file handling
│
├── utilis.py
│   └── LSB-first bit conversion and XOR utilities
│
├── key_wrapping_verification_test.py
│   └── Key wrapping and recovery verification
│
├── key_wrapping_verification.key
│   └── Test key artifact
│
└── README.md
    └── Project documentation
```

The current repository contains these source files and the test key artifact.

---

## Testing and Verification

The project includes a dedicated key-wrapping verification script.

The verification process:

1. Uses a fixed test password.
2. Uses a fixed salt.
3. Uses 600,000 PBKDF2 iterations.
4. Derives the AES wrapping key.
5. Wraps the Grain secret key using AES-128-CCM.
6. Extracts the encrypted key and authentication tag.
7. Recovers the Grain secret key.
8. Compares the recovered key with the original key.
9. Reports whether the recovery was successful.

The verification script also checks the stored salt, nonce, and PBKDF2 iteration count.

Run the verification test with:

```bash
python key_wrapping_verification_test.py
```

A successful verification should report:

```text
Key Recovery Success : True
RESULT               : PASS
```

---

## Installation

### Requirements

* Python 3.x
* PyCryptodome
* Tkinter

### Clone the repository

```bash
git clone https://github.com/FANIZO/CYS201_PROJECT.git
cd CYS201_PROJECT
```

### Install the cryptography dependency

```bash
pip install pycryptodome
```

### Run the application

```bash
python gui.py
```

### Run the verification test

```bash
python key_wrapping_verification_test.py
```

---

## Technologies Used

| Technology         | Purpose                                      |
| ------------------ | -------------------------------------------- |
| Python             | Application and cryptographic implementation |
| PyCryptodome       | PBKDF2, SHA-256, and AES-CCM                 |
| Tkinter            | Graphical user interface                     |
| Grain-128AEADv2    | Data confidentiality implementation          |
| PBKDF2-HMAC-SHA256 | Password-based key derivation                |
| AES-128-CCM        | Secret-key protection and authentication     |
| JSON               | Key metadata storage                         |
| File I/O           | Encrypted/decrypted file handling            |

---

## Security Concepts Demonstrated

This project demonstrates practical implementation of:

* Symmetric-key cryptography
* Stream cipher concepts
* NFSR and LFSR state machines
* Keystream generation
* Bit-level operations
* Password-based key derivation
* Cryptographic key management
* Authenticated encryption
* Authentication tags
* Associated Data
* Random salt generation
* Random nonce generation
* Input validation
* Secure error handling
* Encrypted file storage

---

## Learning Outcomes

Through this project, I gained practical experience in:

* Implementing cryptographic algorithms from a specification
* Working with NFSR and LFSR registers
* Implementing LSB-first bit processing
* Implementing a 512-round cryptographic initialization process
* Generating and processing keystreams
* Applying password-based key derivation
* Implementing cryptographic key wrapping
* Using AES-CCM authentication
* Handling cryptographic keys and nonces
* Developing a security-focused graphical application
* Implementing encrypted file processing
* Designing verification tests
* Validating cryptographic inputs and error conditions

---

## Security Disclaimer

This project was developed for **academic and educational purposes**.

The Grain-128AEADv2 confidentiality implementation and the surrounding key-management system should not be considered a production-ready secure storage solution without further security review, testing, and independent cryptographic validation.

Do not use real passwords, production keys, sensitive personal information, or confidential files with this project.

---

## Author

Irfan Mohamed Abdulrahman

GitHub:
https://github.com/FANIZO

Project Repository:
https://github.com/FANIZO/CYS201_PROJECT
