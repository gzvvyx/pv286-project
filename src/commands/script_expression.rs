use std::io::BufRead;
use std::str::FromStr;

use crate::commands::args::{InputSource, ScriptExpressionArgs};
use crate::error::Bip380Error;
use std::collections::HashMap;

use bip32;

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
    println!(
        "[PLACEHOLDER] Handling script-expression with args: {:?}",
        args
    );

    let method = if args.compute_checksum == true {
        Method::ComputeCheckSum
    } else {
        Method::VerifyCheckSum
    };

    if let Some(input) = args.expr {
        let _ = match input {
            InputSource::Stdin => Ok("checksum".to_string()),
            InputSource::Cli(expression) => {
                println!("expr: {:?}", expression);
                // extract script part
                let script_expr = expression.split("#");
                let (script, checksum) = match expression.clone().split_once('#') {
                    Some((script, checksum)) => (script.to_string(), Some(checksum)),
                    None => (expression.clone(), None),
                };
                println!("script {:?} og expression {:?}", script, expression);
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
    }

    Ok(())
}

fn expression_syntax_check(expression: String) -> Result<(), Bip380Error> {
    match is_valid_expr(&expression) {
        Ok(result) => Ok(()),
        Err(message) => Err(Bip380Error::InvalidInput(message)),
    }
}

fn compute_checksum(expression: String) -> Result<String, Bip380Error> {
    println!("{:?}", calculate_checksum(expression.clone()));
    Ok(calculate_checksum(expression))
}

fn verify_checksum(expression: String) -> Result<String, Bip380Error> {
    let (script, input_checksum) = match expression.clone().split_once('#') {
        Some((script, input_checksum)) => (script.to_string(), input_checksum.to_string()),
        None => (expression.clone(), "".to_string()),
    };

    let new_checksum = calculate_checksum(script);
    println!("new checksum {:?}", new_checksum);
    let new_checksum = match new_checksum.clone().split_once('#') {
        Some((_, new_checksum)) => (new_checksum.to_string()),
        None => ("".to_string()),
    };

    println!("new checksum {:?}", new_checksum.clone());

    if new_checksum == input_checksum {
        println!("OK");
        Ok("OK".to_string())
    } else {
        println!("Error invalid checksum");
        Err(Bip380Error::InvalidInput(
            "Error: invalid checksum".to_string(),
        ))
    }
}

fn calculate_checksum(input: String) -> String {
    let charset: Vec<char> = "0123456789()[],'/*abcdefgh@:$%{}
    IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~
    ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
        .chars()
        .collect();
    let checksum_charset: Vec<char> = "qpzry9x8gf2tvdw0s3jn54khce6mua7l".chars().collect();
    let generator: [&str; 5] = [
        "0xf5dee51989",
        "0xa9fdca3312",
        "0x1bab10e32d",
        "0x3706b1677a",
        "0x644d626ffd",
    ];

    let input = input.trim_matches('"');

    println!("computing checksum for {:?}", input);

    println!(" is checksum valid? {:?}", descsum_check(&input));

    println!("checksum created {:?}", descsum_create(&input));

    match descsum_create(&input) {
        Some(output) => output.to_string(),
        None => "None".to_string(),
    }
}
fn descsum_create(s: &str) -> Option<String> {
    let mut symbols = descsum_expand(s)?;

    // Append 8 zero symbols (checksum padding)
    for _ in 0..8 {
        symbols.push(0);
    }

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

        for i in 0..5 {
            if ((top >> i) & 1) != 0 {
                chk ^= GENERATOR[i];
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
fn is_valid_expr(expr: &str) -> Result<(), String> {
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
        return is_valid_expr(inner);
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
    if s.contains(|c: char| c.is_whitespace() || c == ',' || c == '(' || c == ')') {
        Err("Invalid key syntax".into())
    } else {
        Ok(())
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
