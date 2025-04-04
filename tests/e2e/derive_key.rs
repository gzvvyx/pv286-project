#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use crate::consts::{
        INVALID_SEEDS, INVALID_XPRVS, INVALID_XPUBS, VALID_SEEDS, VALID_XPRVS, VALID_XPUBS,
    };
    use crate::e2e::helpers::{assert_exact_output, assert_failure, assert_success, run};

    use bip32::{DerivationPath, Prefix};
    use proptest::prelude::*;
    use proptest::string::string_regex;

    fn bip32_derivation_path_strategy() -> impl Strategy<Value = String> {
        // Strategy for each path component: [0-9]+(')?
        let component = prop_oneof![
            // Hardened (with apostrophe)
            (1..=0x7FFFFFFFu32).prop_map(|n| format!("{}'", n)),
            // Normal (without apostrophe)
            (0..=0x7FFFFFFFu32).prop_map(|n| n.to_string()),
        ];

        // Generate 1 to 5 components and join with "/"
        prop::collection::vec(component, 1..=5)
            .prop_map(|components| format!("/{}", components.join("/")))
    }

    fn valid_bip32_seed_strategy() -> impl Strategy<Value = String> {
        // BIP32 seeds are 16-64 bytes, represented as 32-128 hex chars
        // We ensure even length to maintain byte alignment
        prop_oneof![
            // 16 bytes (128 bits) - minimum size
            string_regex("[0-9a-fA-F]{32}").unwrap(),
            // 32 bytes (256 bits) - common size
            string_regex("[0-9a-fA-F]{64}").unwrap(),
            // 64 bytes (512 bits) - maximum size
            string_regex("[0-9a-fA-F]{128}").unwrap(),
        ]
    }

    fn invalid_bip32_seed_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            // Too short (odd length)
            string_regex("[0-9a-fA-F]{1,31}").unwrap(),
            // Too short (even length but less than 32 chars)
            string_regex("[0-9a-fA-F]{2,30}").unwrap(),
            // Too long
            string_regex("[0-9a-fA-F]{130,256}").unwrap(),
            // Invalid characters
            string_regex("[g-zG-Z]+").unwrap(),
            // Correct length but odd number of hex chars (invalid byte alignment)
            (16..=64).prop_flat_map(|byte_len| {
                let char_len = byte_len * 2 - 1; // Make odd
                string_regex(&format!("[0-9a-fA-F]{{{}}}", char_len)).unwrap()
            }),
            // Mix of valid and invalid
            string_regex("[0-9a-fA-F]{10}[g-zG-Z]{10}[0-9a-fA-F]{10}").unwrap(),
        ]
    }

    fn expected_output_from_seed(seed: &str, path: Option<&str>) -> String {
        let derivation_path = if let Some(p) = path {
            DerivationPath::from_str(&format!("m{}", p)).unwrap()
        } else {
            DerivationPath::default()
        };
        let xprv =
            bip32::XPrv::derive_from_path(hex::decode(seed).unwrap(), &derivation_path).unwrap();
        let xpub = xprv.public_key();

        format!(
            "{}:{}",
            xpub.to_string(Prefix::XPUB).as_str(),
            xprv.to_string(Prefix::XPRV).as_str()
        )
    }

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

    proptest! {
        #[test]
        fn test_prop_valid_derivation_paths(path in bip32_derivation_path_strategy()) {
            let output = run(&["derive-key", VALID_SEEDS[0].0, "--path", &path], None);
            assert_success(&output);

            // Verify output is a valid derived key
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(stdout.trim(), expected_output_from_seed(VALID_SEEDS[0].0, Some(&path)));
        }
    }

    proptest! {
        #[test]
        fn test_prop_valid_seeds(seed in valid_bip32_seed_strategy()) {
            let output = run(&["derive-key", &seed], None);
            assert_success(&output);

            // Verify output is a valid derived key
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(stdout.trim(), expected_output_from_seed(&seed, None));
        }
    }

    proptest! {
        #[test]
        fn test_prop_invalid_seeds(seed in invalid_bip32_seed_strategy()) {
            let output = run(&["derive-key", &seed], None);
            assert_failure(&output);
        }
    }

    proptest! {
        #[test]
        fn test_prop_seed_case_insensitivity(seed in valid_bip32_seed_strategy()) {
            // Convert to mixed case
            let mixed_case_seed: String = seed.chars()
                .enumerate()
                .map(|(i, c)| if i % 2 == 0 { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() })
                .collect();

            let output = run(&["derive-key", &mixed_case_seed], None);
            assert_success(&output);

            // Verify output matches lowercase version
            let lowercase_output = run(&["derive-key", &seed.to_lowercase()], None);
            assert_success(&lowercase_output);

            let stdout = String::from_utf8_lossy(&output.stdout);
            let lowercase_stdout = String::from_utf8_lossy(&lowercase_output.stdout);

            assert_eq!(
                stdout,
                lowercase_stdout,
                "Mixed case seed should produce same output as lowercase version"
            );

            assert_eq!(stdout.trim(), expected_output_from_seed(&seed, None));
        }
    }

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
