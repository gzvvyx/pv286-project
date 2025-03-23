use crate::errors::Bip380Error;

/// Trait for handling sub-commands
pub trait CommandHandler {
    /// Handles the sub-command with the given arguments.
    fn handle(&self, args: Vec<String>) -> Result<(), Bip380Error>;
}
