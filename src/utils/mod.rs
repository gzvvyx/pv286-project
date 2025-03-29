pub mod input;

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
