use regex::Regex;
use std::io::BufRead;

use crate::commands::args::{InputSource, KeyExpressionArgs};
use crate::commands::derive_key::derive_keys_from;
use crate::error::Bip380Error;
use crate::utils::hex_to_bytes;

use base58::FromBase58;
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
                let _ = evaulate_expression_key(&value)?;
                print_expression_key(&value);
            }
        }
        InputSource::Cli(value) => {
            let _ = evaulate_expression_key(&value)?;
            print_expression_key(&value);
        }
    };

    Ok(())
}

fn print_expression_key(expr: &str) {
    println!("{}", expr);
}

fn create_key_regex() -> Regex {
    Regex::new(
        r"(?x)
            ^
            # Optional key origin
            (?P<origin>\[
                ([0-9a-fA-F]{8})((?:/\d+(h|')?)*)
            \])?
            
            # The actual key
            (?P<key>
                # Hex public key (compressed or uncompressed)
                (?:0[2-3][0-9a-fA-F]{64}|04[0-9a-fA-F]{128})
                |
                # WIF private key (compressed or uncompressed)
                [5KL][1-9A-HJ-NP-Za-km-z]{50,51}
                |
                # xpub/xprv extended key
                [tx]prv[a-km-zA-HJ-NP-Z1-9]{107,108}|[tx]pub[a-km-zA-HJ-NP-Z1-9]{107,108}
            )
            
            # Optional derivation path (named capture)
            (?P<derivation_path>(?:/\d+h?)*)
            
            # Optional final wildcard (named capture)
            (?P<wildcard>/\*h?)?
            $
            ",
    )
    .expect("Regex failed to compile")
}

fn evaulate_expression_key(expr: &str) -> Result<&str, Bip380Error> {
    let re = create_key_regex();

    if let Some(captures) = re.captures(expr) {
        if let Some(key) = captures.name("key").map(|k| k.as_str()) {
            if !(key.starts_with("xprv") || key.starts_with("xpub"))
                && (captures
                    .name("derivation_path")
                    .is_some_and(|deriv_path| !deriv_path.as_str().is_empty())
                    || captures
                        .name("wildcard")
                        .is_some_and(|wildcard| !wildcard.as_str().is_empty()))
            {
                return Err(Bip380Error::InvalidInput(format!(
                    "Derivation path is not allowed for non-extended keys: {}",
                    expr
                )));
            }

            evaulate_key(key)
        } else {
            Err(Bip380Error::InvalidInput(format!(
                "Invalid key format: {}",
                expr
            )))
        }
    } else {
        Err(Bip380Error::InvalidInput(format!(
            "Invalid expression format: {}",
            expr
        )))
    }
}

fn evaulate_key(key: &str) -> Result<&str, Bip380Error> {
    match hex_to_bytes(key) {
        Ok(bytes) => {
            if bytes.len() == 33 && (bytes[0] == 0x02 || bytes[0] == 0x03) {
                Ok(key)
            } else if bytes.len() == 65 && bytes[0] == 0x04 {
                Ok(key)
            } else {
                Err(Bip380Error::InvalidInput(format!(
                    "Invalid hex key format: {}",
                    key
                )))
            }
        }
        Err(_) => {
            // WIF or extended priv/pub key
            if key.starts_with("xprv") || key.starts_with("xpub") {
                // BIP32 extended key (xprv/xpub)
                match derive_keys_from(key, &None) {
                    Ok(_) => Ok(key),
                    Err(_) => Err(Bip380Error::InvalidInput(format!(
                        "Invalid extended key format: {}",
                        key
                    ))),
                }
            } else {
                let priv_key = wif_to_private(key)?;
                // Valid WIF key (32-byte or 33-byte compressed)
                if priv_key.len() == 32 || (priv_key.len() == 33 && priv_key.ends_with(&[0x01])) {
                    Ok(key)
                } else {
                    Err(Bip380Error::InvalidInput(format!(
                        "Invalid key format: {}",
                        key
                    )))
                }
            }
        }
    }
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

    Ok(bytes[1..bytes.len() - 4].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_good_evaulate_key_expression(input: &str) -> bool {
        evaulate_expression_key(input).is_ok()
    }

    fn test_bad_evaulate_key_expression(input: &str) -> bool {
        evaulate_expression_key(input).is_err()
    }

    macro_rules! good_tests {
        ($($name:ident: $input:expr),* $(,)?) => {
            $(
                #[test]
                fn $name() {
                    assert!(test_good_evaulate_key_expression($input));
                }
            )*
        };
    }

    macro_rules! bad_tests {
        ($($name:ident: $input:expr),* $(,)?) => {
            $(
                #[test]
                fn $name() {
                    assert!(test_bad_evaulate_key_expression($input));
                }
            )*
        };
    }

    good_tests! {
        compressed_pubkey: "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        uncompressed_pubkey: "04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235",
        pubkey_with_origin_h: "[deadbeef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        pubkey_with_origin_apos: "[deadbeef/0'/0'/0']0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        pubkey_with_mixed_origin: "[deadbeef/0'/0h/0']0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        wif_uncompressed: "5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss",
        wif_compressed: "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1",
        xpub: "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
        xpub_with_origin: "[deadbeef/0h/1h/2h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
        xpub_with_derivation: "[deadbeef/0h/1h/2h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3/4/5",
        xpub_with_derivation_children: "[deadbeef/0h/1h/2h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3/4/5/*",
        xprv: "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        xprv_with_origin: "[deadbeef/0h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        xprv_with_derivation: "[deadbeef/0h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3/4/5",
        xprv_with_derivation_children: "[deadbeef/0h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3/4/5/*",
    }

    bad_tests! {
        childred_in_origin: "[deadbeef/0h/0h/0h/*]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        trailing_slash_in_origin: "[deadbeef/0h/0h/0h/]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        short_fingerprint: "[deadbef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        long_fingerprint: "[deadbeeef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        invalid_hardened_indicators_f: "[deadbeef/0f/0f/0f]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        invalid_hardened_indicators_caps_capital_h: "[deadbeef/0H/0H/0H]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        invalid_hardened_indicators_neg: "[deadbeef/-0/-0/-0]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        privkey_with_derivation: "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1/0",
        privkey_with_derivation_children: "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1/*",
        multiple_key_origins: "[aaaaaaaa][aaaaaaaa]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0",
        missing_key_origin_start: "aaaaaaaa]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0",
        non_hex_fingerprint: "[gaaaaaaa]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0",
        key_origin_no_key: "[deadbeef]",
        invalid_key_format: "invalidkeyformat",
        empty_key: "",
    }
}
