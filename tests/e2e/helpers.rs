use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use bip32::Prefix;
use proptest::prelude::{prop_oneof, Strategy};
use proptest::string::string_regex;

pub fn get_target_bin_path() -> PathBuf {
    let path = PathBuf::from(env!("CARGO_BIN_EXE_bip380"));
    assert!(path.exists(), "Binary not found at {:?}", path);
    path
}

pub fn run(args: &[&str], stdin_input: Option<&str>) -> Output {
    let mut cmd = Command::new(get_target_bin_path());
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("Failed to start process");
    if let Some(input) = stdin_input {
        let stdin = child.stdin.as_mut().expect("Failed to open stdin");
        stdin
            .write_all(input.as_bytes())
            .expect("Failed to write to stdin");
    }

    child.wait_with_output().expect("Failed to read output")
}

pub fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "Command failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn assert_failure(output: &Output) {
    assert!(
        !output.status.success(),
        "Command succeeded but was expected to fail:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output.stderr.is_empty(),
        "Expected error message on stderr but got none:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.code(), Some(1), "Expected exit code 1");
}

pub fn assert_exact_output(output: &Output, expected: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    assert_eq!(
        stdout, expected,
        "Output did not match exactly\nExpected: '{}'\nGot: '{}'",
        expected, stdout
    );
}

pub fn valid_bip32_seed_strategy() -> impl Strategy<Value = String> {
    // BIP32 seeds are 16-64 bytes, represented as 32-128 hex chars
    // We ensure even length to maintain byte alignment
    prop_oneof![
        // 16 bytes (128 bits) - minimum size
        string_regex("[0-9a-fA-F]{32}").unwrap(),
        // 32 bytes (256 bits) - common size
        string_regex("[0-9a-fA-F]{64}").unwrap(),
        // 64 bytes (512 bits) - maximum size
        string_regex("[0-9a-fA-F]{128}").unwrap(),
        // 64 bytes with random spaces and tabs inserted
        string_regex("[0-9a-fA-F]{64}").unwrap().prop_map(|s| {
            let mut result = String::new();
            for c in s.chars() {
                result.push(c);
                if c.is_digit(16) && c.to_digit(16).unwrap() % 2 == 0 {
                    result.push(if c.to_digit(16).unwrap() % 4 == 0 {
                        ' '
                    } else {
                        '\t'
                    });
                }
            }
            result
        }),
    ]
}

pub fn invalid_bip32_seed_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        // Too short and/or odd length
        string_regex("[0-9a-fA-F]{2,31}").unwrap(),
        // Too long and/or odd length
        string_regex("[0-9a-fA-F]{129,256}").unwrap(),
        // Invalid characters
        string_regex("[g-zG-Z]+").unwrap(),
        // Correct length but odd number of hex chars (invalid byte alignment)
        (16..=32).prop_flat_map(|byte_len| {
            let char_len = byte_len * 2 - 1; // Make odd
            string_regex(&format!("[0-9a-fA-F]{{{}}}", char_len)).unwrap()
        }),
        // Mix of valid and invalid
        string_regex("[0-9a-fA-F]{10}[g-zG-Z]{10}[0-9a-fA-F]{10}").unwrap(),
    ]
}

pub fn valid_bip32_xprv_strategy() -> impl Strategy<Value = String> {
    valid_bip32_seed_strategy().prop_map(|seed| {
        bip32::XPrv::new(hex::decode(format_seed(&seed)).unwrap())
            .unwrap()
            .to_string(Prefix::XPRV)
            .to_string()
    })
}

pub fn invalid_bip32_xprv_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        // 1. Correct prefix ("xprv") but wrong length (not 111 chars after prefix)
        string_regex("xprv[1-9A-HJ-NP-Za-km-z]{1,106}").unwrap(), // Too short
        string_regex("xprv[1-9A-HJ-NP-Za-km-z]{109,}").unwrap(),  // Too long
        // 2. Wrong prefix but correct length (111 chars)
        string_regex("abcd[1-9A-HJ-NP-Za-km-z]{107}").unwrap(), // Random prefix
        // 3. Correct prefix + length but invalid Base58 chars (0, O, I, l)
        string_regex("xprv[1-9A-HJ-NP-Za-km-z]{55}[0OIl][1-9A-HJ-NP-Za-km-z]{51}").unwrap(),
    ]
}

pub fn valid_bip32_xpub_strategy() -> impl Strategy<Value = String> {
    valid_bip32_seed_strategy().prop_map(|seed| {
        bip32::XPrv::new(hex::decode(format_seed(&seed)).unwrap())
            .unwrap()
            .public_key()
            .to_string(Prefix::XPUB)
            .to_string()
    })
}

pub fn invalid_bip32_xpub_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        // 1. Correct prefix ("xpub") but wrong length (not 111 chars after prefix)
        string_regex("xpub[1-9A-HJ-NP-Za-km-z]{1,106}").unwrap(), // Too short
        string_regex("xpub[1-9A-HJ-NP-Za-km-z]{109,}").unwrap(),  // Too long
        // 2. Wrong prefix but correct length (111 chars)
        string_regex("abcd[1-9A-HJ-NP-Za-km-z]{107}").unwrap(), // Random prefix
        // 3. Correct prefix + length but invalid Base58 chars (0, O, I, l)
        string_regex("xpub[1-9A-HJ-NP-Za-km-z]{55}[0OIl][1-9A-HJ-NP-Za-km-z]{51}").unwrap(),
    ]
}

pub fn format_seed(seed: &str) -> String {
    seed.replace(&[' ', '\t'], "")
}
