use core::hash;
use std::io::{BufRead, Write};

use crate::bip::KeyFingerprint;
use crate::commands::args::{InputSource, KeyExpressionArgs};
use crate::error::Bip380Error;
use crate::utils::{bytes_to_hex, hex_to_bytes};

use base58::{FromBase58, ToBase58};
use sha2::{Digest, Sha256};

pub fn handle_key_expression(args: KeyExpressionArgs) -> Result<(), Bip380Error> {
    match args.input {
        InputSource::Stdin => {
            let stdin = std::io::stdin();
            let mut handle = stdin.lock();

            loop {
                let mut value = String::new();
                let bytes_read = handle.read_line(&mut value)?;
                if bytes_read == 0 {
                    break; // EOF
                }
                let value = value.trim().to_string();
                if value.is_empty() {
                    continue; // Ignore empty lines
                }
                let expr = evaulate_expression_key(&value)?;
                print_expression_key(&expr);
            }
        }
        InputSource::Cli(value) => {
            let expr = evaulate_expression_key(&value)?;
            print_expression_key(&expr);
        }
    };

    Ok(())
}

fn print_expression_key(expr: &str) {
    println!("{}", expr);
}

fn evaulate_expression_key(expr: &str) -> Result<&str, Bip380Error> {
    if expr.starts_with("[") {
        // Expression starts with key origin information
        let (origin, key) = expr[1..].split_once("]").ok_or_else(|| {
            Bip380Error::InvalidInput(format!("Invalid expression format: {}", expr))
        })?;
        evaulate_key_origin(origin)?;
        evaulate_key(key)
    } else {
        // Expression is just (extended) key
        evaulate_key(expr)
    }
}

fn evaulate_key(key: &str) -> Result<&str, Bip380Error> {
    match hex_to_bytes(key) {
        Ok(bytes) => {
            if bytes.len() == 33 && (bytes[0] == 0x02 || bytes[0] == 0x03) {
                // hex encoded compressed pubkey
                return Ok(key);
            } else if bytes.len() == 65 && bytes[0] == 0x04 {
                // hex encoded uncompressed pubkey
                return Ok(key);
            }
        }
        Err(_) => {
            // WIF or extended priv/pub key
            if wif_to_private(key)?.len() == 32 {
                // wif encoded private key
                return Ok(key);
            }
        }
    }

    Err(Bip380Error::InvalidInput(format!(
        "Invalid key format: {}",
        key
    )))
}

fn wif_to_private(wif: &str) -> Result<Vec<u8>, Bip380Error> {
    let bytes = wif
        .from_base58()
        .map_err(|_| Bip380Error::InvalidInput(format!("Invalid WIF format: {}", wif)))?;

    // Check if the first byte is 0x80 (mainnet)
    if bytes[0] != 0x80 {
        return Err(Bip380Error::InvalidInput(format!(
            "Invalid WIF format, missing 0x80: {}",
            wif
        )));
    }

    // Check if the last 4 bytes are a checksum
    let checksum = &bytes[bytes.len() - 4..];

    let hash = Sha256::digest(&bytes[..bytes.len() - 4]);
    let hash = Sha256::digest(&hash);
    let checksum_calculated = &hash[..4];

    if checksum != checksum_calculated {
        return Err(Bip380Error::InvalidInput(format!(
            "Invalid WIF format, checksum: {}",
            wif
        )));
    }

    // bytes_to_hex(bytes[1..bytes.len() - 4].to_vec())
    Ok(bytes[1..bytes.len() - 4].to_vec())
}


fn evaulate_key_origin(origin: &str) -> Result<&str, Bip380Error> {
    let fingerprint = origin.get(..8).ok_or_else(|| {
        Bip380Error::InvalidInput(format!("Invalid key origin format: {}", origin))
    })?;
    evaulate_key_fingerprint(fingerprint)?;

    let derivation_steps = origin.get(8..).ok_or_else(|| {
        Bip380Error::InvalidInput(format!("Invalid key origin format: {}", origin))
    })?;
    evaulate_derivation_steps(derivation_steps)?;

    Ok(origin)
}

fn evaulate_key_fingerprint(fingerprint: &str) -> Result<KeyFingerprint, Bip380Error> {
    // Parse each byte (2 hex chars at a time)
    let bytes = hex_to_bytes(fingerprint).map_err(|e| {
        Bip380Error::InvalidInput(format!(
            "Invalid fingerprint format: {}: {}",
            fingerprint, e
        ))
    })?;

    KeyFingerprint::from_bytes(&bytes).map_err(|e| {
        Bip380Error::InvalidInput(format!(
            "Invalid fingerprint format: {}: {}",
            fingerprint, e
        ))
    })
}

fn evaulate_derivation_steps(steps: &str) -> Result<Vec<u32>, Bip380Error> {
    let hardened_indicators = ['H', '\'', 'h'];
    todo!()
}

#[cfg(test)]
mod tests {}
