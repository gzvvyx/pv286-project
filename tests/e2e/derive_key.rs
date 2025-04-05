#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use crate::consts::{
        INVALID_SEEDS, INVALID_XPRVS, INVALID_XPUBS, VALID_SEEDS, VALID_XPRVS, VALID_XPUBS,
    };
    use crate::e2e::helpers::{assert_exact_output, assert_failure, assert_success, run};

    use bip32::{ChildNumber, DerivationPath, Prefix};
    use proptest::prelude::*;
    use proptest::string::string_regex;

    const DERIVE_KEY_CMD: &str = "derive-key";

    fn bip32_normal_derivation_path_strategy() -> impl Strategy<Value = String> {
        // Strategy for normal path components: [0-9]+
        let component = (0..=0x7FFFFFFFu32).prop_map(|n| n.to_string());

        // Generate 1 to 5 components and join with "/"
        prop::collection::vec(component, 1..=5).prop_map(|components| {
            let path = components.join("/");
            // Optionally add a leading "/"
            if components.len() % 2 == 0 {
                format!("/{}", path)
            } else {
                path
            }
        })
    }

    fn bip32_hardened_derivation_path_strategy() -> impl Strategy<Value = String> {
        // Strategy for hardened path components: [0-9]+(')
        let component = (1..=0x7FFFFFFFu32).prop_map(|n| format!("{}'", n));

        // Generate 1 to 5 components and join with "/"
        prop::collection::vec(component, 1..=5).prop_map(|components| {
            let path = components.join("/");
            // Optionally add a leading "/"
            if components.len() % 2 == 0 {
                format!("/{}", path)
            } else {
                path
            }
        })
    }

    fn bip32_mixed_derivation_path_strategy() -> impl Strategy<Value = String> {
        // Strategy for mixed path components: [0-9]+ or [0-9]+(')
        let component = prop_oneof![
            (1..=0x7FFFFFFFu32).prop_map(|n| format!("{}'", n)), // Hardened
            (0..=0x7FFFFFFFu32).prop_map(|n| n.to_string()),     // Normal
        ];

        // Generate 1 to 5 components and join with "/"
        prop::collection::vec(component, 1..=5).prop_map(|components| {
            let path = components.join("/");
            // Optionally add a leading "/"
            if components.len() % 2 == 0 {
                format!("/{}", path)
            } else {
                path
            }
        })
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

    fn invalid_bip32_seed_strategy() -> impl Strategy<Value = String> {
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

    fn valid_bip32_xprv_strategy() -> impl Strategy<Value = String> {
        valid_bip32_seed_strategy().prop_map(|seed| {
            bip32::XPrv::new(hex::decode(format_seed(&seed)).unwrap())
                .unwrap()
                .to_string(Prefix::XPRV)
                .to_string()
        })
    }

    fn invalid_bip32_xprv_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            // 1. Correct prefix ("xprv") but wrong length (not 111 chars after prefix)
            string_regex("xprv[1-9A-HJ-NP-Za-km-z]{1,110}").unwrap(), // Too short
            string_regex("xprv[1-9A-HJ-NP-Za-km-z]{112,}").unwrap(),  // Too long
            // 2. Wrong prefix but correct length (111 chars)
            string_regex("abcd[1-9A-HJ-NP-Za-km-z]{111}").unwrap(), // Random prefix
            // 3. Correct prefix + length but invalid Base58 chars (0, O, I, l)
            string_regex("xprv[1-9A-HJ-NP-Za-km-z]{55}[0OIl][1-9A-HJ-NP-Za-km-z]{55}").unwrap(),
        ]
    }

    fn valid_bip32_xpub_strategy() -> impl Strategy<Value = String> {
        valid_bip32_seed_strategy().prop_map(|seed| {
            bip32::XPrv::new(hex::decode(format_seed(&seed)).unwrap())
                .unwrap()
                .public_key()
                .to_string(Prefix::XPUB)
                .to_string()
        })
    }

    fn invalid_bip32_xpub_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            // 1. Correct prefix ("xpub") but wrong length (not 111 chars after prefix)
            string_regex("xpub[1-9A-HJ-NP-Za-km-z]{1,110}").unwrap(), // Too short
            string_regex("xpub[1-9A-HJ-NP-Za-km-z]{112,}").unwrap(),  // Too long
            // 2. Wrong prefix but correct length (111 chars)
            string_regex("abcd[1-9A-HJ-NP-Za-km-z]{111}").unwrap(), // Random prefix
            // 3. Correct prefix + length but invalid Base58 chars (0, O, I, l)
            string_regex("xpub[1-9A-HJ-NP-Za-km-z]{55}[0OIl][1-9A-HJ-NP-Za-km-z]{55}").unwrap(),
        ]
    }

    fn format_seed(seed: &str) -> String {
        seed.replace(&[' ', '\t'], "")
    }

    fn format_path(path: &str) -> String {
        if path.starts_with("/") {
            path.to_string()
        } else {
            format!("/{}", path)
        }
    }

    fn parse_derivation_path(path: &str) -> Vec<ChildNumber> {
        path.split('/')
            .skip(1) // Skip empty first element from leading '/'
            .map(ChildNumber::from_str)
            .collect::<Result<Vec<_>, _>>()
            .expect(&format!("Failed to parse derivation path: {}", path))
    }

    fn expected_output_from_seed(seed: &str, path: Option<&str>) -> String {
        let derivation_path = if let Some(p) = path {
            DerivationPath::from_str(&format!("m{}", format_path(p))).unwrap()
        } else {
            DerivationPath::default()
        };
        let xprv = bip32::XPrv::derive_from_path(
            hex::decode(format_seed(seed)).unwrap(),
            &derivation_path,
        )
        .unwrap();
        let xpub = xprv.public_key();

        format!(
            "{}:{}",
            xpub.to_string(Prefix::XPUB).as_str(),
            xprv.to_string(Prefix::XPRV).as_str()
        )
    }

    fn expected_output_from_xprv(xprv: &str, path: Option<&str>) -> String {
        let mut xprv = bip32::XPrv::from_str(xprv).unwrap();
        if let Some(p) = path {
            for child_num in parse_derivation_path(&format_path(p)) {
                xprv = xprv.derive_child(child_num).unwrap();
            }
        }
        let xpub = xprv.public_key();
        format!(
            "{}:{}",
            xpub.to_string(Prefix::XPUB).as_str(),
            xprv.to_string(Prefix::XPRV).as_str()
        )
    }

    fn expected_output_from_xpub(xpub: &str, path: Option<&str>) -> String {
        let mut xpub = bip32::XPub::from_str(xpub).unwrap();
        if let Some(p) = path {
            for child_num in parse_derivation_path(&format_path(p)) {
                xpub = xpub.derive_child(child_num).unwrap();
            }
        }
        format!("{}:", xpub.to_string(Prefix::XPUB).as_str())
    }

    fn test_value_valid_inputs(valid_inputs: &[(&str, &str)]) {
        for (input, expected) in valid_inputs {
            println!("Testing: {}", input);
            let output = run(&[DERIVE_KEY_CMD, input], None);
            assert_success(&output);
            assert_exact_output(&output, expected);
        }
    }

    fn test_stdin_valid_inputs(valid_inputs: &[(&str, &str)]) {
        for (input, expected) in valid_inputs {
            println!("Testing via stdin: {}", input);
            let output = run(&[DERIVE_KEY_CMD, "-"], Some(input));
            assert_success(&output);
            assert_exact_output(&output, expected);
        }
    }

    fn test_value_invalid_inputs(invalid_inputs: &[&str]) {
        for input in invalid_inputs {
            println!("Testing invalid: {}", input);
            let output = run(&[DERIVE_KEY_CMD, input], None);
            assert_failure(&output);
        }
    }

    fn test_stdin_invalid_inputs(invalid_inputs: &[&str]) {
        for input in invalid_inputs {
            println!("Testing invalid via stdin: {}", input);
            let output = run(&[DERIVE_KEY_CMD, "-"], Some(input));
            assert_failure(&output);
        }
    }

    fn test_stdin_multiline_valid_inputs(valid_inputs: &[(&str, &str)]) {
        let (inputs, expected_outputs): (Vec<String>, Vec<String>) = valid_inputs
            .iter()
            .map(|(input, expected)| (input.to_string(), expected.to_string()))
            .unzip();

        let output = run(&[DERIVE_KEY_CMD, "-"], Some(inputs.join("\n").as_str()));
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

        let output = run(&[DERIVE_KEY_CMD, "-"], Some(inputs.join("\n").as_str()));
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

        let output = run(&[DERIVE_KEY_CMD, "-"], Some(inputs.join("\n").as_str()));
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
            &[DERIVE_KEY_CMD, "-"],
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
        fn test_prop_seed_valid_derivation_paths(path in bip32_mixed_derivation_path_strategy()) {
            let seed = VALID_SEEDS[0].0;
            let output = run(&[DERIVE_KEY_CMD, seed, "--path", &path], None);
            assert_success(&output);

            // Verify output is a valid derived key
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(stdout.trim(), expected_output_from_seed(seed, Some(&path)));
        }
    }

    proptest! {
        #[test]
        fn test_prop_valid_seeds(seed in valid_bip32_seed_strategy()) {
            let output = run(&[DERIVE_KEY_CMD, &seed], None);
            assert_success(&output);

            // Verify output is a valid derived key
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(stdout.trim(), expected_output_from_seed(&seed, None));
        }
    }

    proptest! {
        #[test]
        fn test_prop_invalid_seeds(seed in invalid_bip32_seed_strategy()) {
            let output = run(&[DERIVE_KEY_CMD, &seed], None);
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

            let output = run(&[DERIVE_KEY_CMD, &mixed_case_seed], None);
            assert_success(&output);

            // Verify output matches lowercase version
            let lowercase_output = run(&[DERIVE_KEY_CMD, &seed.to_lowercase()], None);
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

    proptest! {
        #[test]
        fn test_prop_xprv_valid_derivation_paths(path in bip32_mixed_derivation_path_strategy()) {
            let xprv = VALID_XPRVS[0].0;
            println!("Testing valid xprv: {} - {}", xprv, path);

            let output = run(&[DERIVE_KEY_CMD, xprv, "--path", &path], None);
            assert_success(&output);

            // Verify output is a valid derived key
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(stdout.trim(), expected_output_from_xprv(xprv, Some(&path)));
        }
    }

    proptest! {
        #[test]
        fn test_prop_valid_xprvs(xprv in valid_bip32_xprv_strategy()) {
            let output = run(&[DERIVE_KEY_CMD, &xprv], None);
            assert_success(&output);

            // Verify output is valid
            let stdout = String::from_utf8_lossy(&output.stdout);
            prop_assert_eq!(stdout.trim(), expected_output_from_xprv(&xprv, None));
        }
    }

    proptest! {
        #[test]
        fn test_prop_invalid_xprvs(xprv in invalid_bip32_xprv_strategy()) {
            let output = run(&[DERIVE_KEY_CMD, &xprv], None);
            assert_failure(&output);
        }
    }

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

    proptest! {
        #[test]
        fn test_prop_xpub_valid_derivation_paths(path in bip32_normal_derivation_path_strategy()) {
            let xpub = VALID_XPUBS[0].0;
            let output = run(&[DERIVE_KEY_CMD, xpub, "--path", &path], None);
            assert_success(&output);

            // Verify output is a valid derived key
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(stdout.trim(), expected_output_from_xpub(xpub, Some(&path)));
        }
    }

    proptest! {
        #[test]
        fn test_prop_xpub_invalid_derivation_paths(path in bip32_hardened_derivation_path_strategy()) {
            let xpub = VALID_XPUBS[0].0;
            let output = run(&[DERIVE_KEY_CMD, xpub, "--path", &path], None);
            assert_failure(&output);
        }
    }

    proptest! {
        #[test]
        fn test_prop_valid_xpubs(xpub in valid_bip32_xpub_strategy()) {
            let output = run(&[DERIVE_KEY_CMD, &xpub], None);
            assert_success(&output);

            // Verify output is valid
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(stdout.trim(), expected_output_from_xpub(&xpub, None));
        }
    }

    proptest! {
        #[test]
        fn test_prop_invalid_xpubs(xpub in invalid_bip32_xpub_strategy()) {
            let output = run(&[DERIVE_KEY_CMD, &xpub], None);
            assert_failure(&output);
        }
    }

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
        let output = run(&[DERIVE_KEY_CMD, VALID_SEEDS[0].0, VALID_SEEDS[0].0], None);
        assert_failure(&output);
    }

    #[test]
    fn test_multiple_stdin_flags_fail() {
        let output = run(&[DERIVE_KEY_CMD, "-", "-"], Some(""));
        assert_failure(&output);
    }

    #[test]
    fn test_stdin_flag_and_multiple_values_fail() {
        let cmd = DERIVE_KEY_CMD;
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
        let cmd = DERIVE_KEY_CMD;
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
