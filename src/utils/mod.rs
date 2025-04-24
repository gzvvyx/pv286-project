use bip32::{ChildNumber, ExtendedKey};

use crate::error::Bip380Error;
use bip32::{ChildNumber, ExtendedKey};
use std::str::FromStr;

pub fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, Bip380Error> {
    if hex.len() % 2 != 0 {
        return Err(Bip380Error::InvalidInput(
            "Hex string must have even length".to_string(),
        ));
    }

    if hex.chars().any(|c| !c.is_ascii_hexdigit()) {
        return Err(Bip380Error::InvalidInput(
            "Hex string contains non-hexadecimal characters".to_string(),
        ));
    }

    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| {
                Bip380Error::InvalidInput(format!("Invalid hex byte at position {}: {}", i / 2, e))
            })
        })
        .collect()
}

pub fn remove_tabs_and_spaces(input: &str) -> String {
    input
        .split(|c| [' ', '\t'].contains(&c))
        .collect::<Vec<&str>>()
        .join("")
}

/// Function to validate the extended key as bip32-0.5.3 crate does not currently properly validate
/// the extended key as per BIP380.
pub fn additional_extended_key_validation(extended_key: &ExtendedKey) -> Result<(), Bip380Error> {
    if extended_key.attrs.depth == 0
        && (extended_key.attrs.parent_fingerprint != [0; 4]
            || extended_key.attrs.child_number != ChildNumber::from(0))
    {
        return Err(Bip380Error::InvalidInput(
            "Extended key with depth 0 must have parent fingerprint and child number both set to 0"
                .to_string(),
        ));
    }
    Ok(())
}

pub fn remove_hardened_indicators(input: &str) -> String {
    let input = input
        .chars()
        .filter(|c| !['\'', 'h', 'H', '*'].contains(c))
        .collect::<String>();

    // Remove trailing slash from indicator denoting children
    match input.ends_with('/') {
        true => input[..input.len() - 1].to_string(),
        false => input,
    }
}

pub fn parse_derivation_path(path: &str) -> Result<Vec<ChildNumber>, Bip380Error> {
    path.split('/')
        .skip(1) // Skip empty first element from leading '/'
        .map(ChildNumber::from_str)
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    use proptest::prelude::proptest;

    proptest! {
        #[test]
        fn test_prop_doesnt_crash(hex in "\\PC*") {
            // This test is just to ensure that the function doesn't panic or crash
            // when given a random string. It doesn't check for correctness.
            let _ = hex_to_bytes(&hex);
        }

        #[test]
        fn test_prop_invalid_hex(hex in "[^0-9a-fA-F]+") {
            // This test is to ensure that the function returns an error for invalid hex strings
            let result = hex_to_bytes(&hex);
            assert!(result.is_err(), "Expected error for invalid hex string");
        }
    }

    proptest! {
        #[test]
        fn test_prop_spaces_and_tabs_removed(input in ".*") {
            // This test is to ensure that the function correctly removes spaces and tabs
            println!("Input: {:?}", input);
            let result = remove_tabs_and_spaces(&input);
            assert!(!result.contains(' '), "Expected no spaces in result");
            assert!(!result.contains('\t'), "Expected no tabs in result");
        }
    }

    #[test]
    fn test_hex_to_bytes() {
        assert_eq!(hex_to_bytes("48656c6c6f").unwrap(), b"Hello".to_vec());
        assert_eq!(
            hex_to_bytes("48656c6c6f20776f726c6421").unwrap(),
            b"Hello world!".to_vec()
        );
        assert!(hex_to_bytes("48656c6c6f20776f726c642g").is_err());
        assert!(hex_to_bytes("123").is_err());
    }

    #[test]
    fn test_hex_to_bytes_invalid_length() {
        assert!(hex_to_bytes("123").is_err());
        assert!(hex_to_bytes("1234g").is_err());
        assert!(hex_to_bytes("12345").is_err());
    }

    #[test]
    fn test_hex_to_bytes_invalid_char() {
        assert!(hex_to_bytes("1234g").is_err());
        assert!(hex_to_bytes("1234G").is_err());
        assert!(hex_to_bytes("1234Z").is_err());
    }

    #[test]
    fn test_hex_to_bytes_empty() {
        assert_eq!(hex_to_bytes("").unwrap(), vec![]);
    }

    #[test]
    fn test_hex_empty() {
        let input = "";
        assert_eq!(hex_to_bytes(input).unwrap(), vec![]);
    }

    #[test]
    fn test_hex_nonascii() {
        let input = "aábc";
        assert!(
            hex_to_bytes(input).is_err(),
            "Expected error for non-ASCII input"
        );
    }
}
