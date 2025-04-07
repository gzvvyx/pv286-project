mod args;
mod derive_key;
mod key_expression;
mod script_expression;

use crate::commands::args::{
    check_for_help, DeriveKeyArgs, KeyExpressionArgs, ScriptExpressionArgs,
};
use crate::commands::derive_key::handle_derive_key;
use crate::commands::key_expression::handle_key_expression;
use crate::commands::script_expression::handle_script_expression;
use crate::error::Bip380Error;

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
    match args.first().map(|s| s.as_str()) {
        Some("derive-key") => Ok(Command::DeriveKey),
        Some("key-expression") => Ok(Command::KeyExpression),
        Some("script-expression") => Ok(Command::ScriptExpression),
        Some(cmd) => Err(Bip380Error::UnknownSubCommand(cmd.to_string())),
        None => Err(Bip380Error::MissingArgument(
            "No sub-command provided".to_string(),
        )),
    }
}

// // TODO move to its own file
// fn handle_key_expression(args: KeyExpressionArgs) -> Result<(), Bip380Error> {
//     println!("[PLACEHOLDER] Handling key-expression with args: {:?}",);
//     Ok(())
// }
// fn handle_script_expression(args: ScriptExpressionArgs) -> Result<(), Bip380Error> {
//     println!(
//         "[PLACEHOLDER] Handling script-expression with args: {:?}",
//         args
//     );
//     Ok(())
// }
