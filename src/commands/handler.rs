use std::str::FromStr;

use crate::commands::args::{
    check_for_help, DeriveKeyArgs, InputSource, KeyExpressionArgs, ScriptExpressionArgs,
};
use crate::error::Bip380Error;
use crate::utils::hex_to_bytes;
use crate::utils::input::read_line_ignore_space_and_tab;

use bip32::{
    ChildNumber, DerivationPath, ExtendedKey, ExtendedPrivateKey, Prefix, PrivateKey, XPrv, XPub,
};

fn print_xpub_xprv_keys(xpub: &XPub, xprv: Option<&XPrv>) {
    println!(
        "{}:{}",
        xpub.to_string(Prefix::XPUB).as_str(),
        xprv.map_or("".to_string(), |x| x
            .to_string(Prefix::XPRV)
            .as_str()
            .to_string())
    );
}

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
    const VALUE_MAX_LENGTH: usize = 64; // 512 bits
    match args.input {
        InputSource::Stdin => {
            let value = read_line_ignore_space_and_tab(VALUE_MAX_LENGTH)?;
            todo!()
        }
        InputSource::Cli(value) => {
            derive_and_print_key_from(&value, args.path)?;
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

fn derive_and_print_key_from(
    input: &str,
    derivation_path: Option<String>,
) -> Result<(), Bip380Error> {
    if input.starts_with("xprv") {
        match derivation_path {
            Some(path) => {
                let child_numbers: Vec<ChildNumber> = path
                    .split('/')
                    .skip(1) // Skip the first empty string created by splitting the path, as it always starts with "/"
                    .map(ChildNumber::from_str)
                    .collect::<Result<_, _>>()?;

                let xprv = child_numbers
                    .into_iter()
                    .try_fold(XPrv::from_str(input)?, |xprv, child| {
                        xprv.derive_child(child)
                    })?;
                let xpub = xprv.public_key();
                print_xpub_xprv_keys(&xpub, Some(&xprv));
            }
            None => {
                let xprv = XPrv::from_str(input)?;
                let xpub = xprv.public_key();
                print_xpub_xprv_keys(&xpub, Some(&xprv));
            }
        };
    } else if input.starts_with("xpub") {
        match derivation_path {
            Some(path) => {
                let child_numbers: Vec<ChildNumber> = path
                    .split('/')
                    .skip(1) // Skip the first empty string created by splitting the path, as it always starts with "/"
                    .map(ChildNumber::from_str)
                    .collect::<Result<_, _>>()?;

                let xpub = child_numbers
                    .into_iter()
                    .try_fold(XPub::from_str(input)?, |xpub, child| {
                        xpub.derive_child(child)
                    })?;
                print_xpub_xprv_keys(&xpub, None);
            }
            None => {
                let xpub = XPub::from_str(input)?;
                print_xpub_xprv_keys(&xpub, None);
            }
        };
    } else {
        let derivation_path = match derivation_path {
            Some(path) => {
                // In case of a seed we need to prepend "m"
                DerivationPath::from_str(&format!("m{}", path))?
            }
            None => {
                // Simply derive master key
                DerivationPath::default()
            }
        };

        let bytes = hex_to_bytes(input)?;
        let root_xprv = XPrv::derive_from_path(bytes, &derivation_path)?;
        let xpub = root_xprv.public_key();

        print_xpub_xprv_keys(&xpub, Some(&root_xprv));
    }

    Ok(())
}
