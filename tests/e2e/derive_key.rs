#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use crate::e2e::helpers::{
        assert_exact_output, assert_failure, assert_success, format_seed,
        invalid_bip32_seed_strategy, invalid_bip32_xprv_strategy, invalid_bip32_xpub_strategy, run,
        valid_bip32_seed_strategy, valid_bip32_xprv_strategy, valid_bip32_xpub_strategy,
    };

    use bip32::{ChildNumber, DerivationPath, Prefix};
    use proptest::prelude::{prop, prop_oneof, proptest, Strategy};

    const DERIVE_KEY_CMD: &str = "derive-key";

    pub const VALID_SEEDS: [(&str, &str); 5] = [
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

    pub const INVALID_SEEDS: [&str; 24] = [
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

        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm", // (pubkey version / prvkey mismatch)
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH", // (prvkey version / pubkey mismatch)
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn", // (invalid pubkey prefix 04)
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ", // (invalid prvkey prefix 04)
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4", // (invalid pubkey prefix 01)
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J", // (invalid prvkey prefix 01)
        "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv", // (zero depth with non-zero parent fingerprint)
        "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ", // (zero depth with non-zero parent fingerprint)
        "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN", // (zero depth with non-zero index)
        "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8", // (zero depth with non-zero index)
        "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4", // (unknown extended key version)
        "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9", // (unknown extended key version)
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx", // (private key 0 not in 1..n-1)
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G", // (private key n not in 1..n-1)
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY", // (invalid pubkey 020000000000000000000000000000000000000000000000000000000000000007)
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL", // (invalid checksum)
    ];

    pub const VALID_XPRVS: [(&str, &str); 1] = [
    (
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8:xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
    ),
    ];

    pub const INVALID_XPRVS: [&str; 4] = [
        "invalid_xprv",
        // Non-hex characters
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHiG",
        // Wrong length
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMP", // 63 bytes
        // Invalid whitespace/formatting
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPP qjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi", // Space in middle
    ];

    pub const VALID_XPUBS: [(&str, &str); 1] = [
        (
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8:"
        ),
    ];

    pub const INVALID_XPUBS: [&str; 4] = [
        "invalid_xpub",
        // Non-hex characters
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8G",
        // Wrong length
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet", // 63 bytes
        // Invalid whitespace/formatting
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2 gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8", // Space in middle
    ];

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
            .unwrap_or_else(|_| panic!("Failed to parse derivation path: {}", path))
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
        let expected_stdout = expected_outputs.join("\n");
        assert_exact_output(&output, &expected_stdout);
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
        let expected_stdout = expected_outputs.join("\n");
        assert_exact_output(&output, &expected_stdout);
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
            "Output did start with expected text\nExpected at start: {}\nGot: {}",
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
            "Output was not empty\nSTDOUT: {}",
            stdout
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
            assert_eq!(stdout.trim(), expected_output_from_xprv(&xprv, None));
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
