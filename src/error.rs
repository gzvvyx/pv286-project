use std::fmt;

#[derive(Debug)]
pub enum Bip380Error {
    Help,
    MissingArgument(String),
    InvalidInput(String),
    UnknownSubCommand(String),
    UnknownOrDuplicateArgument(String),
    IoError(std::io::Error),
}

impl PartialEq for Bip380Error {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Bip380Error::Help, Bip380Error::Help) => true,
            (Bip380Error::MissingArgument(a), Bip380Error::MissingArgument(b)) => a == b,
            (Bip380Error::InvalidInput(a), Bip380Error::InvalidInput(b)) => a == b,
            (Bip380Error::UnknownSubCommand(a), Bip380Error::UnknownSubCommand(b)) => a == b,
            (
                Bip380Error::UnknownOrDuplicateArgument(a),
                Bip380Error::UnknownOrDuplicateArgument(b),
            ) => a == b,
            (Bip380Error::IoError(_), Bip380Error::IoError(_)) => false, // Cannot compare std::io::Error
            _ => false,
        }
    }
}

impl fmt::Display for Bip380Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Bip380Error::Help => write!(f, "Help requested"),
            Bip380Error::MissingArgument(msg) => write!(f, "Missing argument: {}", msg),
            Bip380Error::InvalidInput(msg) => write!(f, "Invalid input: {}", msg),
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

impl From<bip32::Error> for Bip380Error {
    fn from(err: bip32::Error) -> Self {
        Bip380Error::InvalidInput(format!("BIP32 error: {}", err))
    }
}
