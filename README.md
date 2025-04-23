# BIP 380 CLI Implementation in Rust

This project implements a command-line utility `bip380` in Rust that wraps around an existing library for Hierarchical Deterministic Wallets (BIP 32) and implements parts of the Bitcoin Improvement Proposal 380 (BIP 380). The utility provides three sub-commands for key derivation, key expression parsing, and script expression parsing, along with checksum verification and computation.

---

## Table of Contents

- [Introduction](#introduction)
- [Features](#features)
- [Usage](#usage)
  - [Help Message](#help-message)
  - [Sub-command `derive-key`](#sub-command-derive-key)
  - [Sub-command `key-expression`](#sub-command-key-expression)
  - [Sub-command `script-expression`](#sub-command-script-expression)
- [Dependencies](#dependencies)
- [Build Instructions](#build-instructions)
- [Testing](#testing)
- [License](#license)

---

## Introduction

The `bip380` utility is designed to handle extended keys, key expressions, and script expressions as defined in BIP 32 and BIP 380. It provides a command-line interface for deriving keys, parsing key expressions, and verifying or computing checksums for script expressions. The project is written in Rust and leverages the [`bip32`](https://docs.rs/bip32/latest/bip32/) crate for BIP 32 functionality.

---

## Features

- **Key Derivation**: Derive extended private and public keys from seeds or existing extended keys using BIP 31.
- **Key Expression Parsing**: Parse and validate key expressions as defined in BIP 380.
- **Script Expression Parsing**: Parse script expressions and optionally verify or compute checksums.
- **Batch Processing**: Support for batch processing of inputs via standard input.
- **Error Handling**: Descriptive error messages for invalid inputs or operations.

---

## Usage

### Help Message

To display the help message, use the `--help` flag:

```bash
./bip380 --help
```

This will show detailed information about the available sub-commands, arguments, and options.

---

### Sub-command `derive-key`

Derive extended keys from a seed or existing extended keys. Supports batch processing via standard input.

```bash
./bip380 derive-key <seed|xpub|xpriv> [--path <derivation_path>]
```

#### Examples

1. Derive master keys from a seed:

    ```bash
    ./bip380 derive-key 000102030405060708090a0b0c0d0e0f
    ```

1. Derive keys from an extended private key with a derivation path:

    ```bash
    ./bip380 derive-key xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi --path 2H/2/1000000000
    ```

---

### Sub-command `key-expression`

Parse and validate key expressions as defined in BIP 380.

```bash
./bip380 key-expression <key_expression>
```

#### Examples

1. Parse a valid key expression:

    ```bash
    ./bip380 key-expression 0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600
    ```

1. Parse a key expression with origin information:

    ```bash
    ./bip380 key-expression [deadbeef/0h/1h/2]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3h/4h/5h/*h
    ```

---

### Sub-command `script-expression`

Parse script expressions and optionally verify or compute checksums.

```bash
./bip380 script-expression <script_expression> [--verify-checksum | --compute-checksum]
```

#### Examples

1. Verify a checksum:

    ```bash
    ./bip380 script-expression --verify-checksum "raw(deadbeef)#89f8spxm"
    ```

1. Compute a checksum:

    ```bash
    ./bip380 script-expression --compute-checksum "raw(deadbeef)"
    ```

---

## Dependencies

The project uses the following Rust crates:

- **`bip32`**: For BIP 32 key derivation and handling.
- **`base58`**: For Base58 encoding and decoding.
- **`sha2`**: For SHA-256 hash computations.
- **`regex`**: For parsing and validating patterns in key and script expressions.

### Development Dependencies

The following crates are used for development and testing purposes:

- **`proptest`**: For property-based testing to ensure robustness and correctness of the implementation.
- **`hex`**: For working with hexadecimal encoding and decoding in tests.

---

## Build Instructions

1. Clone the repository.

1. Navigate to the project directory.

1. Build the project:

    ```bash
    cargo build --release
    ```

1. Run the executable:

    ```bash
    ./target/release/bip380 --help
    ```

---

## Testing

To run the tests, use the following command:

```bash
cargo test
```

The test suite includes unit tests for key derivation, key expression parsing, and script expression parsing, as well as integration tests for the command-line interface.

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
