use crate::error::Bip380Error;

// TODO check this?
pub fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, Bip380Error> {
    if hex.len() % 2 != 0 {
        return Err(Bip380Error::InvalidInput(
            "Hex string must have even length".to_string(),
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
