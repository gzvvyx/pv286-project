use std::str::FromStr;

use crate::commands::args::{
    check_for_help, DeriveKeyArgs, InputSource, KeyExpressionArgs, ScriptExpressionArgs,
};
use crate::error::Bip380Error;
use crate::utils::input::read_line_ignore_space_and_tab;

use bip32::{DerivationPath, ExtendedKey, ExtendedPrivateKey, Prefix, PrivateKey, Seed, XPrv};

enum Command {
    DeriveKey,
    KeyExpression,
    ScriptExpression,
}

pub fn handle(args: &[String]) -> Result<(), Bip380Error> {
    check_for_help(args)?;

    let command = parse_command(args)?;
    let cmd_args = &args[1..];

    match command {
        Command::DeriveKey => {
            let parsed_args = DeriveKeyArgs::parse(cmd_args)?;
            handle_derive_key(parsed_args)
        }
        Command::KeyExpression => {
            let parsed_args = KeyExpressionArgs::parse(cmd_args)?;
            handle_key_expression(parsed_args)
        }
        Command::ScriptExpression => {
            let parsed_args = ScriptExpressionArgs::parse(cmd_args)?;
            handle_script_expression(parsed_args)
        }
    }
}

fn parse_command(args: &[String]) -> Result<Command, Bip380Error> {
    match args.get(0).map(|s| s.as_str()) {
        Some("derive-key") => Ok(Command::DeriveKey),
        Some("key-expression") => Ok(Command::KeyExpression),
        Some("script-expression") => Ok(Command::ScriptExpression),
        Some(cmd) => Err(Bip380Error::UnknownSubCommand(cmd.to_string())),
        None => Err(Bip380Error::MissingArgument(
            "No sub-command provided".to_string(),
        )),
    }
}

// Placeholder handlers (to be implemented in their respective modules)
fn handle_derive_key(args: DeriveKeyArgs) -> Result<(), Bip380Error> {
    // If no derivation path is provided, use the default "m"
    let derivation_path = match args.path {
        Some(path) => path,
        None => {
            DerivationPath::from_str("m").map_err(|e| Bip380Error::InvalidPath(e.to_string()))?
        }
    };

    const VALUE_MAX_LENGTH: usize = 64; // 512 bits
    match args.input {
        InputSource::Stdin => {
            let value = read_line_ignore_space_and_tab(VALUE_MAX_LENGTH)?;
            todo!()
        }
        InputSource::Cli(value) => {
            derive_and_print_key_from(&value, derivation_path)?;
        }
    };

    todo!("Implement derive_key logic");
}

fn handle_key_expression(args: KeyExpressionArgs) -> Result<(), Bip380Error> {
    println!(
        "[PLACEHOLDER] Handling key-expression with args: {:?}",
        args
    );
    Ok(())
}

fn handle_script_expression(args: ScriptExpressionArgs) -> Result<(), Bip380Error> {
    println!(
        "[PLACEHOLDER] Handling script-expression with args: {:?}",
        args
    );
    Ok(())
}

// TODO incorporate derivation path
fn derive_and_print_key_from(
    input: &str,
    derivation_path: DerivationPath,
) -> Result<(), Bip380Error> {
    if input.starts_with("xprv") {
        todo!(
            "outputs the extended private key, i.e., echos itself, and the corresponding extended public key"
        )
    } else if input.starts_with("xpub") {
        todo!("outputs the extended public key, i.e., echos itself")
    } else {
        let seed = seed_from_str(input);
        // TODO there might be some issue with the seed conversion?
        println!("Input: {:?}", input);
        println!(
            "Seed: {:?}",
            seed.as_bytes()
                .iter()
                .map(|&b| b as char)
                .collect::<String>()
        );
        let xprv = XPrv::derive_from_path(seed, &derivation_path)?;
        let xpub = xprv.public_key();

        println!(
            "{}:{}",
            xpub.to_string(Prefix::XPUB).as_str(),
            xprv.to_string(Prefix::XPRV).as_str(),
        );

        todo!("outputs the master private and public key")
    }
}

// TODO: ensure this is actually working and is safe
pub fn seed_from_str(seed: &str) -> Seed {
    let mut seed_bytes = [0u8; 64];
    let bytes = seed.as_bytes();
    let len = bytes.len().min(64);
    seed_bytes[..len].copy_from_slice(&bytes[..len]);

    Seed::new(seed_bytes)
}
