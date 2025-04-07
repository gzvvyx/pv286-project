use std::io;
use std::io::Read;
use std::str::FromStr;

use crate::commands::args::{InputSource, ScriptExpressionArgs};
use crate::commands::key_expression::evaluate_expression_key;
use crate::error::Bip380Error;

const INPUT_CHARSET: &str = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const CHECKSUM_CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATOR: [u64; 5] = [
    0xf5dee51989,
    0xa9fdca3312,
    0x1bab10e32d,
    0x3706b1677a,
    0x644d626ffd,
];
enum Method {
    ComputeCheckSum,
    VerifyCheckSum,
}

pub fn handle_script_expression(args: ScriptExpressionArgs) -> Result<(), Bip380Error> {
    let method = if args.compute_checksum {
        Method::ComputeCheckSum
    } else if args.verify_checksum {
        Method::VerifyCheckSum
    } else {
        return Err(Bip380Error::InvalidInput(
            "Must specify --compute-checksum or --verify-checksum".into(),
        ));
    };

    if let Some(input) = args.expr {
        let res = match input {
            InputSource::Stdin => {
                // Read from standard input
                let mut buffer = String::new();
                let _ = io::stdin()
                    .read_to_string(&mut buffer)
                    .map_err(|_| Bip380Error::IoError);
                let expression = buffer.trim();

                let (script, _) = match expression.split_once('#') {
                    Some((script, checksum)) => (script.to_string(), Some(checksum)),
                    None => (expression.to_string(), None),
                };

                // Perform syntax check
                match expression_syntax_check(script.clone()) {
                    Ok(_) => {}
                    Err(err_msg) => return Err(err_msg),
                };

                match method {
                    Method::ComputeCheckSum => compute_checksum(script),
                    Method::VerifyCheckSum => verify_checksum(expression.to_string()),
                }
                // return Ok(());
            }
            InputSource::Cli(expression) => {
                let (script, _) = match expression.clone().split_once('#') {
                    Some((script, checksum)) => (script.to_string(), Some(checksum)),
                    None => (expression.clone(), None),
                };
                match expression_syntax_check(script.clone()) {
                    Ok(_) => {}
                    Err(err_msg) => return Err(err_msg),
                };
                match method {
                    Method::ComputeCheckSum => compute_checksum(script.clone()),
                    Method::VerifyCheckSum => verify_checksum(expression),
                }
            }
        };

        match res {
            Ok(_) => {
                return Ok(());
            }
            Err(err) => {
                return Err(err);
            }
        }
    }

    // fixme
    Ok(())
}

fn expression_syntax_check(expression: String) -> Result<(), Bip380Error> {
    match is_valid_expr(&expression, 0) {
        Ok(_) => Ok(()),
        Err(message) => Err(Bip380Error::InvalidInput(message)),
    }
}

// Handles flag for computing checksum
fn compute_checksum(expression: String) -> Result<(), Bip380Error> {
    let computed_checksum = calculate_checksum(expression)
        .ok_or_else(|| Bip380Error::InvalidInput("failed to calculate checksum".to_string()))?;
    println!("{}", computed_checksum.clone());
    Ok(())
}

/// Handles flag for verifying checksum
fn verify_checksum(expression: String) -> Result<(), Bip380Error> {
    let (script, input_checksum) = match expression.clone().split_once('#') {
        Some((script, input_checksum)) => (script.to_string(), input_checksum.to_string()),
        None => (expression.clone(), "".to_string()),
    };

    if input_checksum.is_empty() {
        return Err(Bip380Error::InvalidInput("Invalid checksum".to_string()));
    }

    if !descsum_check(&expression) {
        return Err(Bip380Error::InvalidInput(
            "Checksum is not valid".to_string(),
        ));
    }

    let new_checksum = match calculate_checksum(script)
        .ok_or_else(|| Bip380Error::InvalidInput("failed to calculate checksum".to_string()))?
        .split_once('#')
    {
        Some((_, new_checksum)) => new_checksum.to_string(),
        None => return Err(Bip380Error::InvalidInput("Invalid checksum".to_string())),
    };

    if new_checksum == input_checksum {
        println!("OK");
        Ok(())
    } else {
        Err(Bip380Error::InvalidInput(
            "Checksums do not match".to_string(),
        ))
    }
}

fn calculate_checksum(input: String) -> Option<String> {
    let input = input.trim_matches('"');
    descsum_create(input)
}

fn descsum_create(s: &str) -> Option<String> {
    let mut symbols = descsum_expand(s)?;

    // Append 8 zero symbols (checksum padding)
    symbols.resize(symbols.len() + 8, 0);

    let polymod = descsum_polymod(&symbols) ^ 1;

    let mut checksum = String::from("#");
    for i in 0..8 {
        let index = ((polymod >> (5 * (7 - i))) & 0x1f) as usize;
        checksum.push(CHECKSUM_CHARSET.chars().nth(index)?);
    }

    Some(format!("{}{}", s, checksum))
}

/// Convert descriptor string into symbol values used for polymod checksum.
fn descsum_expand(s: &str) -> Option<Vec<u8>> {
    let mut symbols = Vec::new();
    let mut groups = Vec::new();

    for c in s.chars() {
        let v = INPUT_CHARSET.find(c)? as u8;
        symbols.push(v & 31); // lower 5 bits
        groups.push(v >> 5); // upper 2 bits

        if groups.len() == 3 {
            symbols.push(groups[0] * 9 + groups[1] * 3 + groups[2]);
            groups.clear();
        }
    }

    match groups.len() {
        1 => symbols.push(groups[0]),
        2 => symbols.push(groups[0] * 3 + groups[1]),
        _ => {}
    }

    Some(symbols)
}

/// Compute the polymod checksum value
fn descsum_polymod(symbols: &[u8]) -> u64 {
    let mut chk: u64 = 1;

    for &value in symbols {
        let top = chk >> 35;
        chk = ((chk & 0x7FFFFFFFF) << 5) ^ value as u64;

        for (i, generated) in GENERATOR.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= generated;
            }
        }
    }

    chk
}

/// Verify checksum at the end of the descriptor
fn descsum_check(s: &str) -> bool {
    if s.len() < 9 || !s.chars().nth(s.len() - 9).map_or(false, |c| c == '#') {
        return false;
    }

    let (payload, checksum_part) = s.split_at(s.len() - 8);
    let payload = &payload[..payload.len() - 1]; // remove '#' before checksum

    if !checksum_part.chars().all(|c| CHECKSUM_CHARSET.contains(c)) {
        return false;
    }

    let mut symbols = match descsum_expand(payload) {
        Some(sym) => sym,
        None => return false,
    };

    for c in checksum_part.chars() {
        match CHECKSUM_CHARSET.find(c) {
            Some(idx) => symbols.push(idx as u8),
            None => return false,
        }
    }

    descsum_polymod(&symbols) == 1
}

/// Expression syntax parser
fn is_valid_expr(expr: &str, sh_depth: usize) -> Result<(), String> {
    let expr = expr.replace(" ", "");

    if let Some(inner) = expr.strip_prefix("pk(").and_then(|s| s.strip_suffix(")")) {
        return check_key(inner);
    }
    if let Some(inner) = expr.strip_prefix("pkh(").and_then(|s| s.strip_suffix(")")) {
        return check_key(inner);
    }
    if let Some(inner) = expr.strip_prefix("raw(").and_then(|s| s.strip_suffix(")")) {
        return check_hex(inner);
    }
    if let Some(inner) = expr.strip_prefix("sh(").and_then(|s| s.strip_suffix(")")) {
        if sh_depth >= 1 {
            return Err("Nested sh(sh(...)) expressions are not allowed".into());
        }
        if inner.starts_with("raw(") {
            return Err("Wrapping raw(...) in sh(...) is not allowed".into());
        }
        return is_valid_expr(inner, sh_depth + 1);
    }
    if let Some(inner) = expr
        .strip_prefix("multi(")
        .and_then(|s| s.strip_suffix(")"))
    {
        return check_multi(inner);
    }

    Err("Unknown or invalid expression".into())
}

fn check_key(s: &str) -> Result<(), String> {
    let trimmed = s.trim();

    match evaluate_expression_key(trimmed) {
        Ok(_) => Ok(()),
        Err(_) => Err("Invalid key".to_string()),
    }
}

fn check_hex(s: &str) -> Result<(), String> {
    let mut hex_chars = s.chars().filter(|c| !c.is_whitespace());
    if hex_chars.clone().count() == 0 {
        return Err("Empty hex".into());
    }
    if hex_chars.all(|c| c.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err("Invalid hex characters".into())
    }
}

fn check_multi(s: &str) -> Result<(), String> {
    let parts: Vec<&str> = s.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        return Err("multi() must have k and at least one key".into());
    }

    let k = usize::from_str(parts[0]).map_err(|_| "Invalid k in multi()".to_string())?;

    if k == 0 {
        return Err("multi() threshold k cannot be 0".into());
    }

    if k > 15 {
        return Err("multi() threshold k cannot be higher than 15".into());
    }

    let keys = &parts[1..];

    if keys.len() < k {
        return Err(format!(
            "multi(): k={} but only {} keys provided",
            k,
            keys.len()
        ));
    }

    for key in keys {
        check_key(key)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_good_expr(input: &str) -> bool {
        is_valid_expr(input, 0).is_ok()
    }

    fn test_bad_expr(input: &str) -> bool {
        is_valid_expr(input, 0).is_err()
    }

    macro_rules! good_tests {
           ($($name:ident: $input:expr),* $(,)?) => {
               $(
                   #[test]
                   fn $name() {
                       assert!(test_good_expr($input), "Expected OK for input: {}", $input);
                   }
               )*
           };
       }

    macro_rules! bad_tests {
           ($($name:ident: $input:expr),* $(,)?) => {
               $(
                   #[test]
                   fn $name() {
                       assert!(test_bad_expr($input), "Expected Err for input: {}", $input);
                   }
               )*
           };
       }

    good_tests! {
        test_valid_pk: "pk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        test_valid_pkh: "pkh(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        test_valid_raw: "raw(1234abcd)",
        test_valid_multi: "multi(1,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        test_valid_sh_nested: "sh(pk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        test_valid_sh_nested_pkh: "sh(pkh(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        test_valid_multi_1of2: "multi(1,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        test_valid_multi_2of3: "multi(2,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        test_valid_multi_2of2: "multi(2,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        test_valid_nested_sh_multi: "sh(multi(2,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        test_valid_spaces: "  sh(  pk( 0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600 ) ) ",
    }

    bad_tests! {
        test_unknown_prefix: "spk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        test_malformed_expr: "pkabcdef",
        test_missing_parens: "pk(abcdef",
        test_empty_expr: "",
        test_empty_pk: "pk()",
        raw_with_nohex: "raw(zzzz)",
        test_sh_nested_raw: "sh(raw(deadbeef))",
        multi_no_keys: "multi(2)",
        test_multi_missing_args: "multi()",
        test_multi_threshold_larger: "multi(3,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        test_multi_threshold_zero: "multi(0,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        test_invalid_threshold: "multi(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        multi_missing_threshold: "multi(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        multi_threshold_too_high: "multi(3,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        multi_threshold_zero: "multi(0,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        multi_not_enough_keys: "multi(2,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        multi_invalid_key: "multi(1,!!nothex!!)",
        sh_invalid_inner: "sh(pz(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        nested_sh_missing_paren: "sh(pk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        raw_empty: "raw()",
        pk_empty: "pk( )",
        pkh_empty: "pkh()",
        sh_empty: "sh()",
        multi_no_args: "multi()",
        malformed_nested: "pk(sh(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        sh_with_key : "sh(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        sh_with_hex : "sh(abdef123)",
        sh_in_sh : "sh(sh(raw(beef)))",
        spaces_in_keyword : "p h k(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)",
        spaces_in_keyword_in_sh : "sh(p h k(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        spaces_in_sh_keyword : " s h (phk(0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600))",
        test_sh_wrapping_raw_direct: "sh(raw(deadbeef))",
        test_sh_wrapping_raw_empty: "sh(raw())",
        test_sh_wrapping_raw_weird: "sh(raw(  deadbeef  ))"
    }
}
