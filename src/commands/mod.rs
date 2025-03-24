pub mod derive_key;
pub mod key_expression;
pub mod script_expression;
pub mod traits;

use self::traits::CommandHandler;
use crate::errors::Bip380Error;

/// Dispatches the sub-command to the appropriate handler
pub fn dispatch_command(sub_command: &str, args: Vec<String>) -> Result<(), Bip380Error> {
    match sub_command {
        "derive-key" => derive_key::DeriveKeyCommand.handle(args),
        "key-expression" => key_expression::KeyExpressionCommand.handle(args),
        "script-expression" => script_expression::ScriptExpressionCommand.handle(args),
        _ => Err(Bip380Error::UnknownSubCommand(sub_command.to_string())),
    }
}
