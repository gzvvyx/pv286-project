use crate::commands::traits::CommandHandler;
use crate::errors::Bip380Error;
use crate::utils::validation::is_valid_key_expression;

pub struct KeyExpressionCommand;

impl CommandHandler for KeyExpressionCommand {
    fn handle(&self, args: Vec<String>) -> Result<(), Bip380Error> {
        // TODO: Implement the 'key-expression' command
        Ok(())
    }
}
