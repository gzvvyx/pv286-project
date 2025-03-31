use crate::utils::input::ReadError;
use std::fmt;

#[derive(Debug)]
pub enum Bip380Error {
    Help,
    MissingArgument(String),
    InvalidInput(String),
    InvalidPath(String),
    InvalidExpression(String),
    UnknownSubCommand(String),
    UnknownOrDuplicateArgument(String),
    IoError(std::io::Error),
}

impl fmt::Display for Bip380Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Bip380Error::Help => write!(f, "Help requested"),
            Bip380Error::MissingArgument(msg) => write!(f, "Missing argument: {}", msg),
            Bip380Error::InvalidInput(msg) => write!(f, "Invalid input: {}", msg),
            Bip380Error::InvalidPath(msg) => write!(f, "Invalid path: {}", msg),
            Bip380Error::InvalidExpression(msg) => write!(f, "Invalid expression: {}", msg),
            Bip380Error::UnknownSubCommand(msg) => write!(f, "Unknown sub-command: {}", msg),
            Bip380Error::UnknownOrDuplicateArgument(msg) => {
                write!(f, "Unknown or duplicate argument: {}", msg)
            }
            Bip380Error::IoError(err) => write!(f, "IO error: {}", err),
        }
    }
}

impl std::error::Error for Bip380Error {}

// Convenience function to create a `Bip380Error::IoError`
impl From<std::io::Error> for Bip380Error {
    fn from(err: std::io::Error) -> Self {
        Bip380Error::IoError(err)
    }
}

// Convenience function to create a `Bip380Error::InvalidInput`
impl From<ReadError> for Bip380Error {
    fn from(err: ReadError) -> Self {
        Bip380Error::InvalidInput(err.to_string())
    }
}

impl From<bip32::Error> for Bip380Error {
    fn from(err: bip32::Error) -> Self {
        Bip380Error::InvalidInput(format!("BIP32 error: {}", err))
    }
}
