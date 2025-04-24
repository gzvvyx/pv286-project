use regex::Regex;
use std::io::BufRead;
use std::str::FromStr;
use std::sync::LazyLock;

use crate::commands::args::{InputSource, KeyExpressionArgs};
use crate::error::Bip380Error;
use crate::utils::{
    additional_extended_key_validation, parse_derivation_path, remove_hardened_indicators,
};

use base58::FromBase58;
use bip32::{ExtendedKey, XPrv, XPub};
use sha2::{Digest, Sha256};

static KEY_EXPRESSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)  # Enable verbose mode with whitespace and comments
            ^

            # [Optional] Key origin information (BIP-380)
            (?P<origin>\[
                # Exactly 8 hex chars for fingerprint (BIP-380: 8 hex characters)
                (?:[0-9a-fA-F]{8})

                # [Optional] Derivation path (BIP-380: /NUM or /NUMh path elements)
                (?<origin_path>(?:/[0-9]+[hH']?)*)  # Supports h, H, or ' for hardened derivation
            \])?  # Closing bracket (entire origin is optional)

            # The actual key (BIP-380: public or private key)
            (?:
                # Hex public key (BIP-380: 66 hex chars (02/03) or 130 chars (04))
                (?P<pub_key>
                    0[2-3][0-9a-fA-F]{64}  # Compressed public key
                    |
                    04[0-9a-fA-F]{128}      # Uncompressed public key
                )
                |
                # WIF private key (BIP-380: WIF encoded private key)
                (?P<wif_key>
                    [5KL][1-9A-HJ-NP-Za-km-z]{50,51}  # Base58 encoded
                )
                |
                # Extended key (BIP-380: xpub or xprv encoded key)
                (?P<ext_key>
                    xprv[a-km-zA-HJ-NP-Z1-9]{107,108}  # Extended private
                    |
                    xpub[a-km-zA-HJ-NP-Z1-9]{107,108}  # Extended public
                )
                # [Optional] Derivation path (BIP-380: derivation steps after extended key)
                (?P<derivation_path>
                    (?:/[0-9]+[hH']?)*       # Standard steps with h/H/' hardening
                    (?:/(?:\*[hH']?|\*))? # Wildcard: /* /*h /*H /*'
                )?
            )
            $
            ",
    )
    .expect("Regex failed to compile")
});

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
                evaluate_expression_key(&value)?;
                print_expression_key(&value);
            }
        }
        InputSource::Cli(value) => {
            evaluate_expression_key(&value)?;
            print_expression_key(&value);
        }
    };

    Ok(())
}

fn print_expression_key(expr: &str) {
    println!("{}", expr);
}

pub fn evaluate_expression_key(expr: &str) -> Result<&str, Bip380Error> {
    let captures = KEY_EXPRESSION_RE
        .captures(expr)
        .ok_or_else(|| Bip380Error::InvalidInput(format!("Invalid expression format: {}", expr)))?;

    if let Some(path) = captures.name("derivation_path") {
        check_overflow_in_path(&remove_hardened_indicators(path.as_str()))?;
    }
    if let Some(path) = captures.name("origin_path") {
        check_overflow_in_path(&remove_hardened_indicators(path.as_str()))?;
    }

    // Double-check, we dont trust regex
    if let Some(pub_key) = captures.name("pub_key") {
        evaluate_pubkey(pub_key.as_str())
    } else if let Some(wif_key) = captures.name("wif_key") {
        evaluate_wif_key(wif_key.as_str())
    } else if let Some(ext_key) = captures.name("ext_key") {
        evaluate_ext_key(ext_key.as_str())
    } else {
        // Should be unreachable due to regex
        Err(Bip380Error::InvalidInput(format!(
            "Invalid key format: {}",
            expr
        )))
    }
}

fn check_overflow_in_path(path: &str) -> Result<(), Bip380Error> {
    let parts = parse_derivation_path(path)?;

    for part in parts {
        if part.is_hardened() {
            return Err(Bip380Error::InvalidInput(format!(
                "Invalid child number: {}",
                part
            )));
        }
    }
    Ok(())
}

fn evaluate_pubkey(key: &str) -> Result<&str, Bip380Error> {
    if (key.len() == 66 && (key.starts_with("02") || key.starts_with("03")))
        || (key.len() == 130 && key.starts_with("04"))
    {
        Ok(key)
    } else {
        Err(Bip380Error::InvalidInput(format!(
            "Invalid public key format: {}",
            key
        )))
    }
}

fn evaluate_wif_key(key: &str) -> Result<&str, Bip380Error> {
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

fn evaluate_ext_key(key: &str) -> Result<&str, Bip380Error> {
    match ExtendedKey::from_str(key) {
        Ok(extended_key) => {
            additional_extended_key_validation(&extended_key)?;
            if extended_key.prefix.is_private() {
                XPrv::try_from(extended_key)?;
                Ok(key)
            } else if extended_key.prefix.is_public() {
                XPub::try_from(extended_key)?;
                Ok(key)
            } else {
                return Err(Bip380Error::InvalidInput(format!(
                    "Invalid extended key format: {}",
                    key
                )));
            }
        }
        Err(_) => Err(Bip380Error::InvalidInput(format!(
            "Invalid extended key format: {}",
            key
        ))),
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
    let hash = Sha256::digest(hash);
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

    fn test_good_evaluate_key_expression(input: &str) -> bool {
        evaluate_expression_key(input).is_ok()
    }

    fn test_bad_evaluate_key_expression(input: &str) -> bool {
        evaluate_expression_key(input).is_err()
    }

    macro_rules! good_tests {
        ($($name:ident: $input:expr),* $(,)?) => {
            $(
                #[test]
                fn $name() {
                    assert!(test_good_evaluate_key_expression($input));
                }
            )*
        };
    }

    macro_rules! bad_tests {
        ($($name:ident: $input:expr),* $(,)?) => {
            $(
                #[test]
                fn $name() {
                    assert!(test_bad_evaluate_key_expression($input));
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
        valid_hardened_indicators_caps_capital_h: "[deadbeef/0H/0H/0H]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    }

    bad_tests! {
        childred_in_origin: "[deadbeef/0h/0h/0h/*]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        trailing_slash_in_origin: "[deadbeef/0h/0h/0h/]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        short_fingerprint: "[deadbef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        long_fingerprint: "[deadbeeef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        invalid_hardened_indicators_f: "[deadbeef/0f/0f/0f]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        invalid_hardened_indicators_neg: "[deadbeef/-0/-0/-0]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
        privkey_with_derivation: "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1/0",
        privkey_with_derivation_children: "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1/*",
        multiple_key_origins: "[aaaaaaaa][aaaaaaaa]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0",
        missing_key_origin_start: "aaaaaaaa]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0",
        non_hex_fingerprint: "[gaaaaaaa]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0",
        key_origin_no_key: "[deadbeef]",
        invalid_key_format: "invalidkeyformat",
        empty_key: "",
        xpub_prvkey_mismatch: "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm",
        xprv_pubkey_mismatch: "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH",
        invalid_pubkey_prefix_04: "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn",
        invalid_prvkey_prefix_04: "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ",
        invalid_pubkey_prefix_01: "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4",
        invalid_prvkey_prefix_01: "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J",
        zero_depth_nonzero_parent_fingerprint_xprv: "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv",
        zero_depth_nonzero_parent_fingerprint_xpub: "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ",
        zero_depth_nonzero_index_xprv: "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN",
        zero_depth_nonzero_index_xpub: "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8",
        unknown_extended_key_version_1: "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4",
        unknown_extended_key_version_2: "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9",
        private_key_zero: "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx",
        private_key_n: "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G",
        invalid_pubkey: "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY",
        invalid_checksum: "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL",
        overflow_in_derivation_path: "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/2147483648/1",
        overflow_in_origin: "[deadbeef/1h/2147483648h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3/4/5",
    }
}
