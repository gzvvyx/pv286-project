#[cfg(test)]
mod tests {
    use crate::e2e::helpers::{assert_exact_output, assert_failure, assert_success, run};

    const VALID_SEEDS: [(&str, &str); 5] = [
        (
            "000102030405060708090a0b0c0d0e0f", // No spaces
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8:xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        ),
        (
            "00 0102030405060708090a0b0c0d0e0f", // Single space
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8:xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        ),
        (
            "00   01\t02030405060708090a0b0c0d0e0f", // Mixed spaces and tabs
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8:xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        ),
        (
            "00 0102030405060708090A0B0c0d0E0F",
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8:xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        ),
        (
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", // 64-byte seed
            "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB:xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U"
        ),
    ];

    const INVALID_SEEDS: [&str; 8] = [
        // Non-hex characters
        "invalid_seed",
        "00g102030405060708090a0b0c0d0e0f",
        // Wrong length
        "00",                             // Too short (1 byte)
        "000102030405060708090a0b0c0d0e", // 15 bytes
        // 65+ bytes case removed since assignment says 512-bit (64-byte) max is valid

        // Invalid whitespace/formatting
        "00\r0102030405060708090a0b0c0d0e0f", // Contains carriage return
        "00\n0102030405060708090a0b0c0d0e0f", // Contains newline in middle
        "00 01 02-03 04 05",                  // Hyphen separator
        // From assignment's invalid examples
        "00\r0102030405060708090a0b0c0d0e0f", // \r in middle
    ];

    const VALID_XPRVS: [(&str, &str); 1] = [
    (
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8:xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
    ),
    ];

    const INVALID_XPRVS: [&str; 4] = [
        "invalid_xprv",
        // Non-hex characters
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHiG",
        // Wrong length
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMP", // 63 bytes
        // Invalid whitespace/formatting
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPP qjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi", // Space in middle
    ];

    const VALID_XPUBS: [(&str, &str); 1] = [
        (
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8:"
        ),
    ];

    const INVALID_XPUBS: [&str; 4] = [
        "invalid_xpub",
        // Non-hex characters
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8G",
        // Wrong length
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet", // 63 bytes
        // Invalid whitespace/formatting
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2 gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8", // Space in middle
    ];

    fn test_value_valid_inputs(valid_inputs: &[(&str, &str)]) {
        for (input, expected) in valid_inputs {
            println!("Testing: {}", input);
            let output = run(&["derive-key", input], None);
            assert_success(&output);
            assert_exact_output(&output, expected);
        }
    }

    fn test_stdin_valid_inputs(valid_inputs: &[(&str, &str)]) {
        for (input, expected) in valid_inputs {
            println!("Testing via stdin: {}", input);
            let output = run(&["derive-key", "-"], Some(input));
            assert_success(&output);
            assert_exact_output(&output, expected);
        }
    }

    fn test_value_invalid_inputs(invalid_inputs: &[&str]) {
        for input in invalid_inputs {
            println!("Testing invalid: {}", input);
            let output = run(&["derive-key", input], None);
            assert_failure(&output);
        }
    }

    fn test_stdin_invalid_inputs(invalid_inputs: &[&str]) {
        for input in invalid_inputs {
            println!("Testing invalid via stdin: {}", input);
            let output = run(&["derive-key", "-"], Some(input));
            assert_failure(&output);
        }
    }

    fn test_stdin_multiline_valid_inputs(valid_inputs: &[(&str, &str)]) {
        let (inputs, expected_outputs): (Vec<String>, Vec<String>) = valid_inputs
            .iter()
            .map(|(input, expected)| (input.to_string(), expected.to_string()))
            .unzip();

        let output = run(&["derive-key", "-"], Some(inputs.join("\n").as_str()));
        assert_success(&output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected_stdout = expected_outputs.join("\n");
        assert_eq!(
            stdout.trim(),
            expected_stdout.trim(),
            "Output did not match expected output\nExpected: '{}'\nGot: '{}'",
            expected_stdout,
            stdout
        );
    }

    fn test_stdin_multiline_valid_inputs_followed_by_invalid(
        valid_inputs: &[(&str, &str)],
        invalid_inputs: &[&str],
    ) {
        let (mut inputs, expected_outputs): (Vec<String>, Vec<String>) = valid_inputs
            .iter()
            .map(|(input, expected)| (input.to_string(), expected.to_string()))
            .unzip();

        inputs.push(invalid_inputs.first().unwrap().to_string());

        let output = run(&["derive-key", "-"], Some(inputs.join("\n").as_str()));
        assert_failure(&output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected_stdout = expected_outputs.join("\n");
        assert!(
            stdout.starts_with(&expected_stdout),
            "Output did start with expected text\nExpected at start: '{}'\nGot: '{}'",
            expected_stdout,
            stdout
        );
    }

    fn test_stdin_multiline_valid_inputs_with_invalid_in_middle(
        valid_inputs: &[(&str, &str)],
        invalid_inputs: &[&str],
    ) {
        let (mut inputs, expected_outputs): (Vec<String>, Vec<String>) = valid_inputs
            .iter()
            .map(|(input, expected)| (input.to_string(), expected.to_string()))
            .unzip();

        let bad_inserted_at = inputs.len() / 2;
        inputs.insert(bad_inserted_at, invalid_inputs.first().unwrap().to_string());

        let output = run(&["derive-key", "-"], Some(inputs.join("\n").as_str()));
        assert_failure(&output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected_stdout = expected_outputs[..bad_inserted_at].join("\n");
        assert!(
            stdout.starts_with(&expected_stdout),
            "Output did start with expected text\nExpected at start: '{}'\nGot: '{}'",
            expected_stdout,
            stdout
        );
    }

    fn test_stdin_multiline_invalid_inputs(invalid_inputs: &[&str]) {
        let output = run(
            &["derive-key", "-"],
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

    // --- Seeds ---

    #[test]
    fn test_value_valid_seeds() {
        test_value_valid_inputs(&VALID_SEEDS);
    }

    #[test]
    fn test_stdin_valid_seeds() {
        test_stdin_valid_inputs(&VALID_SEEDS);
    }

    #[test]
    fn test_value_invalid_seeds() {
        test_value_invalid_inputs(&INVALID_SEEDS);
    }

    #[test]
    fn test_stdin_invalid_seeds() {
        test_stdin_invalid_inputs(&INVALID_SEEDS);
    }

    #[test]
    fn test_stdin_multiline_valid_seeds() {
        test_stdin_multiline_valid_inputs(&VALID_SEEDS);
    }

    #[test]
    fn test_stdin_multiline_valid_seeds_followed_by_one_invalid() {
        test_stdin_multiline_valid_inputs_followed_by_invalid(&VALID_SEEDS, &INVALID_SEEDS);
    }

    #[test]
    fn test_stdin_multiline_valid_seeds_with_one_invalid_in_middle() {
        test_stdin_multiline_valid_inputs_with_invalid_in_middle(&VALID_SEEDS, &INVALID_SEEDS);
    }

    #[test]
    fn test_stdin_multiline_invalid_seeds() {
        test_stdin_multiline_invalid_inputs(&INVALID_SEEDS);
    }

    // --- XPRVs ---

    #[test]
    fn test_value_valid_xprvs() {
        test_value_valid_inputs(&VALID_XPRVS);
    }

    #[test]
    fn test_stdin_valid_xprvs() {
        test_stdin_valid_inputs(&VALID_XPRVS);
    }

    #[test]
    fn test_value_invalid_xprvs() {
        test_value_invalid_inputs(&INVALID_XPRVS);
    }

    #[test]
    fn test_stdin_invalid_xprvs() {
        test_stdin_invalid_inputs(&INVALID_XPRVS);
    }

    #[test]
    fn test_stdin_multiline_valid_xprvs() {
        test_stdin_multiline_valid_inputs(&VALID_XPRVS);
    }

    #[test]
    fn test_stdin_multiline_valid_xprvs_followed_by_one_invalid() {
        test_stdin_multiline_valid_inputs_followed_by_invalid(&VALID_XPRVS, &INVALID_XPRVS);
    }

    #[test]
    fn test_stdin_multiline_valid_xprvs_with_one_invalid_in_middle() {
        test_stdin_multiline_valid_inputs_with_invalid_in_middle(&VALID_XPRVS, &INVALID_XPRVS);
    }

    #[test]
    fn test_stdin_multiline_invalid_xprvs() {
        test_stdin_multiline_invalid_inputs(&INVALID_XPRVS);
    }

    // --- XPUBs ---

    #[test]
    fn test_value_valid_xpubs() {
        test_value_valid_inputs(&VALID_XPUBS);
    }

    #[test]
    fn test_stdin_valid_xpubs() {
        test_stdin_valid_inputs(&VALID_XPUBS);
    }

    #[test]
    fn test_value_invalid_xpubs() {
        test_value_invalid_inputs(&INVALID_XPUBS);
    }

    #[test]
    fn test_stdin_invalid_xpubs() {
        test_stdin_invalid_inputs(&INVALID_XPUBS);
    }

    #[test]
    fn test_stdin_multiline_valid_xpubs() {
        test_stdin_multiline_valid_inputs(&VALID_XPUBS);
    }

    #[test]
    fn test_stdin_multiline_valid_xpubs_followed_by_one_invalid() {
        test_stdin_multiline_valid_inputs_followed_by_invalid(&VALID_XPUBS, &INVALID_XPUBS);
    }

    #[test]
    fn test_stdin_multiline_valid_xpubs_with_one_invalid_in_middle() {
        test_stdin_multiline_valid_inputs_with_invalid_in_middle(&VALID_XPUBS, &INVALID_XPUBS);
    }

    #[test]
    fn test_stdin_multiline_invalid_xpubs() {
        test_stdin_multiline_invalid_inputs(&INVALID_XPUBS);
    }

    // --- Miscellaneous ---

    #[test]
    fn test_multiple_values_fail() {
        let output = run(&["derive-key", VALID_SEEDS[0].0, VALID_SEEDS[0].0], None);
        assert_failure(&output);
    }

    #[test]
    fn test_multiple_stdin_flags_fail() {
        let output = run(&["derive-key", "-", "-"], Some(""));
        assert_failure(&output);
    }

    #[test]
    fn test_stdin_flag_and_multiple_values_fail() {
        let cmd = "derive-key";
        let (seed1, seed2) = (VALID_SEEDS[0].0, VALID_SEEDS[0].0);
        let stdin_flag = "-";
        let args_combos = [
            vec![cmd, stdin_flag, seed1, seed2],
            vec![cmd, seed1, stdin_flag, seed2],
            vec![cmd, stdin_flag, seed1, seed2],
        ];

        for args in args_combos {
            println!("Testing invalid args: {:?}", args);
            let output = run(&args, Some(""));
            assert_failure(&output);
        }
    }

    #[test]
    fn test_value_and_multiple_stdin_flags_fail() {
        let cmd = "derive-key";
        let seed = VALID_SEEDS[0].0;
        let stdin_flag = "-";
        let args_combos = [
            vec![cmd, seed, stdin_flag, stdin_flag],
            vec![cmd, stdin_flag, seed, stdin_flag],
            vec![cmd, stdin_flag, stdin_flag, seed],
        ];

        for args in args_combos {
            println!("Testing invalid args: {:?}", args);
            let output = run(&args, Some(""));
            assert_failure(&output);
        }
    }
}
