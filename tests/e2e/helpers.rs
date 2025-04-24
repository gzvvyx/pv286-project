use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use bip32::Prefix;
use proptest::prelude::{any, prop, prop_oneof, Strategy};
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
    assert!(
        output.status.code().is_some_and(|c| c > 0),
        "Expected some exit code that is not 0 but got {:?}:\nSTDOUT:\n{}\nSTDERR:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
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
                if c.is_ascii_hexdigit() && c.to_digit(16).unwrap() % 2 == 0 {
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

pub fn valid_derivation_path_strategy() -> impl Strategy<Value = String> {
    r"(/[0-9]{1,10}[hH']?)*(/\*[hH']?)?"
        .prop_map(|s| s.replace("'", "h")) // Normalize hardening
        .prop_filter("Valid path", |s| s.chars().all(|c| c.is_ascii()))
        .prop_filter("Valid indices", |s| {
            s.split('/')
                .filter(|seg| !seg.is_empty() && !seg.contains('*'))
                .all(|seg| {
                    let digits = seg.trim_end_matches(|c| c == 'h' || c == 'H');
                    digits
                        .parse::<u32>()
                        .map_or(false, |n| n <= i32::MAX as u32)
                })
        })
}

pub fn invalid_derivation_path_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        "/[^0-9*[:ascii:]]+",       // Invalid chars (e.g., "/abc")
        "/\\d+[^hH'\\d[:ascii:]]*", // Invalid hardening (e.g., "/123x")
    ]
    .prop_map(String::from)
}

pub fn valid_origin_strategy() -> impl Strategy<Value = String> {
    r"\[[0-9a-fA-F]{8}(?:/[0-9]+[hH']?){0,10}\]".prop_filter("Valid origin indices", |s| {
        // Trim leading '[', trailing ']', then split by '/'
        let inner = &s[1..s.len() - 1]; // safely removes [ and ]
        let mut parts = inner.split('/');

        let _fingerprint = parts.next(); // skip the 8-char hex fingerprint

        parts.all(|seg| {
            let digits = seg.trim_end_matches(|c| c == 'h' || c == 'H');
            digits
                .parse::<u32>()
                .map_or(false, |n| n <= i32::MAX as u32)
        })
    })
}

pub fn invalid_origin_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        // Missing brackets
        any::<[u8; 4]>().prop_map(hex::encode), // e.g., "deadbeef"
        // Invalid fingerprint
        "[0-9a-fA-F]{7}[^0-9a-fA-F]".prop_map(|s| format!("[{}]", s)), // e.g., "[deadbeeX]"
        // Malformed derivation
        "[0-9a-fA-F]{8}[/\\d+[^hH']]".prop_map(|s| format!("[{}]", s)), // e.g., "[deadbeef/123x]"
    ]
    .prop_filter("No control chars", |s| {
        s.chars().all(|c| c.is_ascii() && !c.is_control())
    })
}

pub fn valid_hex_pubkey_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        // Compressed (strict ASCII hex)
        r"(02|03)[0-9a-fA-F]{64}",
        // Uncompressed (strict ASCII hex)
        r"04[0-9a-fA-F]{128}",
    ]
    .prop_filter("Valid hex", |s| s.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn invalid_hex_pubkey_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        // Wrong single-digit prefixes (00-09 except 02,03,04)
        "0[0156789][0-9a-fA-F]{64}", // Simpler than "(00|01|05...)"
        // Correct prefix but wrong length - compressed
        "(02|03)[0-9a-fA-F]{1,63}", // Too short
        "(02|03)[0-9a-fA-F]{65,}",  // Too long
        // Correct prefix but wrong length - uncompressed
        "04[0-9a-fA-F]{1,127}", // Too short
        "04[0-9a-fA-F]{129,}",  // Too long
    ]
}

pub fn invalid_wif_key_strategy() -> impl Strategy<Value = String> {
    prop_oneof!["[5KL][1-9A-HJ-NP-Za-km-z]{50,51}"]
}

pub fn valid_extended_key_strategy() -> impl Strategy<Value = String> {
    prop_oneof![valid_bip32_xprv_strategy(), valid_bip32_xpub_strategy()]
}

pub fn invalid_extended_key_strategy() -> impl Strategy<Value = String> {
    prop_oneof![invalid_bip32_xprv_strategy(), invalid_bip32_xpub_strategy()]
}

pub fn valid_key_expression_strategy() -> impl Strategy<Value = String> {
    let key_strategy = prop_oneof![
        // Valid public keys can stand alone
        valid_hex_pubkey_strategy(),
        // Extended keys may have derivation paths
        (
            valid_extended_key_strategy(),
            prop::option::of(valid_derivation_path_strategy())
        )
            .prop_map(|(k, d)| format!("{}{}", k, d.unwrap_or_default())),
    ];

    // Combine with optional valid origin
    prop::option::of(valid_origin_strategy()).prop_ind_flat_map(move |origin| {
        key_strategy
            .clone()
            .prop_map(move |key| format!("{}{}", origin.as_deref().unwrap_or(""), key))
    })
}

pub fn invalid_key_expression_strategy() -> impl Strategy<Value = String> {
    let invalid_key_strategies = prop_oneof![
        // Invalid public keys
        invalid_hex_pubkey_strategy(),
        // Invalid WIF keys (always invalid)
        invalid_wif_key_strategy(),
        // Invalid extended keys with optional derivation
        (
            invalid_extended_key_strategy(),
            prop::option::of(prop_oneof![
                valid_derivation_path_strategy(),
                invalid_derivation_path_strategy()
            ])
        )
            .prop_map(|(k, d)| format!("{}{}", k, d.unwrap_or_default())),
    ];

    // Combine with either valid or invalid origin
    prop_oneof![
        // Valid origin + invalid key
        (valid_origin_strategy(), invalid_key_strategies.clone())
            .prop_map(|(o, k)| format!("{}{}", o, k)),
        // Invalid origin + any key
        (
            invalid_origin_strategy(),
            prop_oneof![
                invalid_key_strategies.clone(),
                valid_hex_pubkey_strategy(), // Valid key becomes invalid when combined with bad origin
            ]
        )
            .prop_map(|(o, k)| format!("{}{}", o, k)),
        // No origin, just invalid key
        invalid_key_strategies,
    ]
}

pub fn format_seed(seed: &str) -> String {
    seed.replace([' ', '\t'], "")
}
