#[cfg(test)]
mod tests {
    use crate::e2e::helpers::{
        assert_exact_output, assert_failure, assert_success, invalid_bip32_xprv_strategy,
        invalid_bip32_xpub_strategy, run, valid_bip32_xprv_strategy, valid_bip32_xpub_strategy,
    };

    use proptest::{
        prelude::{any, prop, prop_oneof, proptest, Strategy},
        string::string_regex,
    };

    const KEY_EXPRESSION_CMD: &str = "key-expression";

    const VALID_PUBKEY: [&str; 6] = [
        "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        "04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235",
        "[deadbeef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        "[deadbeef/0'/0'/0']0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        "[deadbeef/0'/0h/0']0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        "[deadbeef/0H/0H/0H]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    ];

    const INVALID_PUBKEY: [&str; 22] = [
        // 33 bytes with random start
        "0460b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        "0860b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        // random symbol
        "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce6*0",
        "04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5-8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235",
        // random size
        "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce6002b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        "2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        // 66 bytes with random start
        "02a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235",
        "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235",
        "54a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235",
        // bad origins
        "[dedbeef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        "[geadbeef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        "[deadbeeef/0'/0'/0']0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        "[deadbeef/a'/0h/0']0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        "[deadbeef/0'/0a/0']0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        // with path and children
        "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce601/h",
        "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce601/*",
        "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce601/1h",
        "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce601/ah",
        "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce601/1h/*",
        "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce601/1h/ah",
        "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce601/1h/1h",
        "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce601/1h/1h/*",
    ];

    const VALID_WIF: [&str; 2] = [
        "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1",
        "5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss",
    ];

    const INVALID_WIF: [&str; 13] = [
        // random symbol
        "L4rK1yDtCWekvXuE6oXD9j*YfFNV2cWRpVuPLBcCU2z8TrisoyY1",
        "5KYZdUEo39z3FPrtuX2Qbb*GnNP5zTd7yyr2SC1j299sBCnWjss",
        // starting with O
        "OKYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss",
        // with origin
        "[deadbeef/0h/0h/0h]L4rK1yDtCWekvXuE6oXD9j*YfFNV2cWRpVuPLBcCU2z8TrisoyY1",
        "[deadbeef/0h/0h/0h]5KYZdUEo39z3FPrtuX2Qbb*GnNP5zTd7yyr2SC1j299sBCnWjss",
        // with path and children
        "L4rK1yDtCWekvXuE6oXD9j*YfFNV2cWRpVuPLBcCU2z8TrisoyY1/h",
        "L4rK1yDtCWekvXuE6oXD9j*YfFNV2cWRpVuPLBcCU2z8TrisoyY1/1h",
        "L4rK1yDtCWekvXuE6oXD9j*YfFNV2cWRpVuPLBcCU2z8TrisoyY1/ah",
        "L4rK1yDtCWekvXuE6oXD9j*YfFNV2cWRpVuPLBcCU2z8TrisoyY1/1h/*",
        "L4rK1yDtCWekvXuE6oXD9j*YfFNV2cWRpVuPLBcCU2z8TrisoyY1/1h/ah",
        "L4rK1yDtCWekvXuE6oXD9j*YfFNV2cWRpVuPLBcCU2z8TrisoyY1/1h/1h",
        "L4rK1yDtCWekvXuE6oXD9j*YfFNV2cWRpVuPLBcCU2z8TrisoyY1/1h/1h/*",
        "L4rK1yDtCWekvXuE6oXD9j*YfFNV2cWRpVuPLBcCU2z8TrisoyY1/h/*",
    ];

    const VALID_XKEY: [&str; 8] = [
        "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        "[deadbeef/0h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        "[deadbeef/0h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3/4/5",
        "[deadbeef/0h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3/4/5/*",
        "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
        "[deadbeef/0h/1h/2h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
        "[deadbeef/0h/1h/2h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3/4/5",
        "[deadbeef/0h/1h/2h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3/4/5/*",
    ];

    const INVALID_XKEY: [&str; 9] = [
        // testnetnet xkeys
        "tprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        "tpubA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        // random symbols
        "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXW*pDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        "xpubA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXW*pDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        // bad origins
        "[dedbeef/0h/0h/0h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        "[geadbeef/0'/0'/0']xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        "[deadbeeef/0'/0h/0']xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        "[deadbeef/a'/0h/0']xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        "[deadbeef/0'/0a/0']xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
    ];

    fn valid_derivation_path_strategy() -> impl Strategy<Value = String> {
        r"(/\d+[hH']?)*(/\*[hH']?)?"
            .prop_map(|s| s.replace("'", "h")) // Normalize hardening
            .prop_filter("Valid path", |s| s.chars().all(|c| c.is_ascii()))
    }

    fn invalid_derivation_path_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            "/[^0-9*[:ascii:]]+",       // Invalid chars (e.g., "/abc")
            "/\\d+[^hH'\\d[:ascii:]]*", // Invalid hardening (e.g., "/123x")
        ]
        .prop_map(String::from)
    }

    fn valid_origin_strategy() -> impl Strategy<Value = String> {
        string_regex(r"\[[0-9a-fA-F]{8}(?:/\d+[hH']?)*\]").expect("Invalid origin regex")
    }

    fn invalid_origin_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            // Missing brackets
            any::<[u8; 4]>().prop_map(|bytes| hex::encode(bytes)), // e.g., "deadbeef"
            // Invalid fingerprint
            "[0-9a-fA-F]{7}[^0-9a-fA-F]".prop_map(|s| format!("[{}]", s)), // e.g., "[deadbeeX]"
            // Malformed derivation
            "[0-9a-fA-F]{8}[/\\d+[^hH']]".prop_map(|s| format!("[{}]", s)), // e.g., "[deadbeef/123x]"
        ]
        .prop_filter("No control chars", |s| {
            s.chars().all(|c| c.is_ascii() && !c.is_control())
        })
    }

    fn valid_hex_pubkey_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            // Compressed (strict ASCII hex)
            r"(02|03)[0-9a-fA-F]{64}",
            // Uncompressed (strict ASCII hex)
            r"04[0-9a-fA-F]{128}",
        ]
        .prop_filter("Valid hex", |s| s.chars().all(|c| c.is_ascii_hexdigit()))
    }

    fn invalid_hex_pubkey_strategy() -> impl Strategy<Value = String> {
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

    fn invalid_wif_key_strategy() -> impl Strategy<Value = String> {
        prop_oneof!["[5KL][1-9A-HJ-NP-Za-km-z]{50,51}"]
    }

    fn valid_extended_key_strategy() -> impl Strategy<Value = String> {
        prop_oneof![valid_bip32_xprv_strategy(), valid_bip32_xpub_strategy()]
    }

    fn invalid_extended_key_strategy() -> impl Strategy<Value = String> {
        prop_oneof![invalid_bip32_xprv_strategy(), invalid_bip32_xpub_strategy()]
    }

    fn valid_key_expression_strategy() -> impl Strategy<Value = String> {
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

    fn invalid_key_expression_strategy() -> impl Strategy<Value = String> {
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

    fn test_value_valid_inputs(valid_inputs: &[&str]) {
        for input in valid_inputs {
            println!("Testing: {}", input);
            let output = run(&[KEY_EXPRESSION_CMD, input], None);
            assert_success(&output);
            assert_exact_output(&output, input);
        }
    }

    fn test_stdin_valid_inputs(valid_inputs: &[&str]) {
        for input in valid_inputs {
            println!("Testing via stdin: {}", input);
            let output = run(&[KEY_EXPRESSION_CMD, "-"], Some(input));
            assert_success(&output);
            assert_exact_output(&output, input);
        }
    }

    fn test_value_invalid_inputs(invalid_inputs: &[&str]) {
        for input in invalid_inputs {
            println!("Testing invalid: {}", input);
            let output = run(&[KEY_EXPRESSION_CMD, input], None);
            assert_failure(&output);
        }
    }

    fn test_stdin_invalid_inputs(invalid_inputs: &[&str]) {
        for input in invalid_inputs {
            println!("Testing invalid via stdin: {}", input);
            let output = run(&[KEY_EXPRESSION_CMD, "-"], Some(input));
            assert_failure(&output);
        }
    }

    fn test_stdin_multiline_valid_inputs(valid_inputs: &[&str]) {
        let inputs: Vec<String> = valid_inputs.iter().map(|input| input.to_string()).collect();

        let output = run(&[KEY_EXPRESSION_CMD, "-"], Some(inputs.join("\n").as_str()));
        assert_success(&output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected_stdout = inputs.join("\n");
        assert_eq!(
            stdout.trim(),
            expected_stdout.trim(),
            "Output did not match expected output\nExpected: '{}'\nGot: '{}'",
            expected_stdout,
            stdout
        );
    }

    fn test_stdin_multiline_valid_inputs_followed_by_invalid(
        valid_inputs: &[&str],
        invalid_inputs: &[&str],
    ) {
        let mut inputs: Vec<String> = valid_inputs.iter().map(|input| input.to_string()).collect();

        inputs.push(invalid_inputs.first().unwrap().to_string());

        let output = run(&[KEY_EXPRESSION_CMD, "-"], Some(inputs.join("\n").as_str()));
        assert_failure(&output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected_stdout = valid_inputs.join("\n");
        assert!(
            stdout.starts_with(&expected_stdout),
            "Output did start with expected text\nExpected at start: '{}'\nGot: '{}'",
            expected_stdout,
            stdout
        );
    }

    fn test_stdin_multiline_valid_inputs_with_invalid_in_middle(
        valid_inputs: &[&str],
        invalid_inputs: &[&str],
    ) {
        let mut inputs: Vec<String> = valid_inputs.iter().map(|input| input.to_string()).collect();

        let bad_inserted_at = inputs.len() / 2;
        inputs.insert(bad_inserted_at, invalid_inputs.first().unwrap().to_string());

        let output = run(&[KEY_EXPRESSION_CMD, "-"], Some(inputs.join("\n").as_str()));
        assert_failure(&output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected_stdout = inputs[..bad_inserted_at].join("\n");
        assert!(
            stdout.starts_with(&expected_stdout),
            "Output did start with expected text\nExpected at start: '{}'\nGot: '{}'",
            expected_stdout,
            stdout
        );
    }

    fn test_stdin_multiline_invalid_inputs(invalid_inputs: &[&str]) {
        let output = run(
            &[KEY_EXPRESSION_CMD, "-"],
            Some(invalid_inputs.join("\n").as_str()),
        );
        assert_failure(&output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.is_empty(),
            "Output was not empty\nExpected: ''\nGot: '{}'",
            stdout
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.is_empty(),
            "Expected error message on stderr but got none:\nSTDOUT:\n{}\nSTDERR:\n{}",
            String::from_utf8_lossy(&output.stdout),
            stderr
        );
    }

    // --- Proptest tests ---
    proptest! {
        #[test]
        fn test_prop_valid_key_expressions(expr in valid_key_expression_strategy()) {
            let output = run(&[KEY_EXPRESSION_CMD, &expr], None);
            assert_success(&output);
        }

        #[test]
        fn test_prop_invalid_key_expressions(expr in invalid_key_expression_strategy()) {
            let output = run(&[KEY_EXPRESSION_CMD, &expr], None);
            assert_failure(&output);
        }
    }

    // --- Pubkey tests ---
    #[test]
    fn test_value_valid_pubkeys() {
        test_value_valid_inputs(&VALID_PUBKEY);
    }
    #[test]
    fn test_stdin_valid_pubkeys() {
        test_stdin_valid_inputs(&VALID_PUBKEY);
    }
    #[test]
    fn test_value_invalid_pubkeys() {
        test_value_invalid_inputs(&INVALID_PUBKEY);
    }
    #[test]
    fn test_stdin_invalid_pubkeys() {
        test_stdin_invalid_inputs(&INVALID_PUBKEY);
    }
    #[test]
    fn test_stdin_multiline_valid_pubkeys() {
        test_stdin_multiline_valid_inputs(&VALID_PUBKEY);
    }
    #[test]
    fn test_stdin_multiline_valid_pubkeys_followed_by_invalid() {
        test_stdin_multiline_valid_inputs_followed_by_invalid(&VALID_PUBKEY, &INVALID_PUBKEY);
    }
    #[test]
    fn test_stdin_multiline_valid_pubkeys_with_invalid_in_middle() {
        test_stdin_multiline_valid_inputs_with_invalid_in_middle(&VALID_PUBKEY, &INVALID_PUBKEY);
    }
    #[test]
    fn test_stdin_multiline_invalid_pubkeys() {
        test_stdin_multiline_invalid_inputs(&INVALID_PUBKEY);
    }
    // --- WIF tests ---
    #[test]
    fn test_value_valid_wifs() {
        test_value_valid_inputs(&VALID_WIF);
    }
    #[test]
    fn test_stdin_valid_wifs() {
        test_stdin_valid_inputs(&VALID_WIF);
    }
    #[test]
    fn test_value_invalid_wifs() {
        test_value_invalid_inputs(&INVALID_WIF);
    }
    #[test]
    fn test_stdin_invalid_wifs() {
        test_stdin_invalid_inputs(&INVALID_WIF);
    }
    #[test]
    fn test_stdin_multiline_valid_wifs() {
        test_stdin_multiline_valid_inputs(&VALID_WIF);
    }
    #[test]
    fn test_stdin_multiline_valid_wifs_followed_by_invalid() {
        test_stdin_multiline_valid_inputs_followed_by_invalid(&VALID_WIF, &INVALID_WIF);
    }
    #[test]
    fn test_stdin_multiline_valid_wifs_with_invalid_in_middle() {
        test_stdin_multiline_valid_inputs_with_invalid_in_middle(&VALID_WIF, &INVALID_WIF);
    }
    #[test]
    fn test_stdin_multiline_invalid_wifs() {
        test_stdin_multiline_invalid_inputs(&INVALID_WIF);
    }
    // --- XKEY tests ---
    #[test]
    fn test_value_valid_xkeys() {
        test_value_valid_inputs(&VALID_XKEY);
    }
    #[test]
    fn test_stdin_valid_xkeys() {
        test_stdin_valid_inputs(&VALID_XKEY);
    }
    #[test]
    fn test_value_invalid_xkeys() {
        test_value_invalid_inputs(&INVALID_XKEY);
    }
    #[test]
    fn test_stdin_invalid_xkeys() {
        test_stdin_invalid_inputs(&INVALID_XKEY);
    }
    #[test]
    fn test_stdin_multiline_valid_xkeys() {
        test_stdin_multiline_valid_inputs(&VALID_XKEY);
    }
    #[test]
    fn test_stdin_multiline_valid_xkeys_followed_by_invalid() {
        test_stdin_multiline_valid_inputs_followed_by_invalid(&VALID_XKEY, &INVALID_XKEY);
    }
    #[test]
    fn test_stdin_multiline_valid_xkeys_with_invalid_in_middle() {
        test_stdin_multiline_valid_inputs_with_invalid_in_middle(&VALID_XKEY, &INVALID_XKEY);
    }
    #[test]
    fn test_stdin_multiline_invalid_xkeys() {
        test_stdin_multiline_invalid_inputs(&INVALID_XKEY);
    }
    // --- Miscellaneous tests ---
    #[test]
    fn test_value_empty() {
        let output = run(&[KEY_EXPRESSION_CMD, ""], None);
        assert_failure(&output);
    }
    #[test]
    fn test_value_only_origin() {
        let output = run(&[KEY_EXPRESSION_CMD, "[deadbeef/0h/0h/0h]"], None);
        assert_failure(&output);
    }
    #[test]
    fn test_multiple_values_fail() {
        let output = run(
            &[KEY_EXPRESSION_CMD, VALID_PUBKEY[0], VALID_PUBKEY[0]],
            None,
        );
        assert_failure(&output);
    }
    #[test]
    fn test_multiple_stdin_flags_fail() {
        let output = run(&[KEY_EXPRESSION_CMD, "-", "-"], Some(""));
        assert_failure(&output);
    }
    #[test]
    fn test_stdin_flag_with_multiple_values_fail() {
        let cmd = KEY_EXPRESSION_CMD;
        let (pubkey1, pubkey2) = (VALID_PUBKEY[0], VALID_PUBKEY[0]);
        let stdin_flag = "-";
        let args_combos = [
            vec![cmd, stdin_flag, pubkey1, pubkey2],
            vec![cmd, pubkey1, stdin_flag, pubkey2],
            vec![cmd, stdin_flag, pubkey1, pubkey2],
        ];

        for args in args_combos {
            println!("Testing invalid args: {:?}", args);
            let output = run(&args, Some(""));
            assert_failure(&output);
        }
    }
    #[test]
    fn test_value_with_multiple_stdin_flags_fail() {
        let cmd = KEY_EXPRESSION_CMD;
        let pubkey = VALID_PUBKEY[0];
        let stdin_flag = "-";
        let args_combos = [
            vec![cmd, pubkey, stdin_flag, stdin_flag],
            vec![cmd, stdin_flag, pubkey, stdin_flag],
            vec![cmd, stdin_flag, stdin_flag, pubkey],
        ];

        for args in args_combos {
            println!("Testing invalid args: {:?}", args);
            let output = run(&args, None);
            assert_failure(&output);
        }
    }
}
