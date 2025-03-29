use crate::error::Bip380Error;
use bip32::DerivationPath;
use std::str::FromStr;

pub fn check_for_help(args: &[String]) -> Result<(), Bip380Error> {
    if args.iter().any(|arg| arg == "--help") {
        return Err(Bip380Error::Help);
    }
    Ok(())
}

// --- Input Sources ---
#[derive(Debug)]
pub enum InputSource {
    Cli(String),
    Stdin,
}

// --- DeriveKey Args ---
#[derive(Debug)]
pub struct DeriveKeyArgs {
    pub input: InputSource,
    pub path: Option<DerivationPath>,
}

impl DeriveKeyArgs {
    pub fn parse(args: &[String]) -> Result<Self, Bip380Error> {
        check_for_help(args)?;
        let mut args_iter = args.iter().peekable();

        // TODO: can the dash be anywhere or does it have to be always the last argument?
        let input = if args.contains(&"-".to_string()) {
            InputSource::Stdin
        } else if let Some(value) = args_iter.next() {
            InputSource::Cli(
                value
                    .split(|c| c == ' ' || c == '\t')
                    .collect::<Vec<&str>>()
                    .join(""),
            )
        } else {
            return Err(Bip380Error::MissingArgument(
                "derive-key requires a seed, xprv, or xpub".into(),
            ));
        };

        let path = if let Some(arg) = args_iter.peek() {
            if *arg == "--path" {
                args_iter.next(); // Skip "--path"
                let path_str = args_iter.next().ok_or_else(|| {
                    Bip380Error::MissingArgument("--path requires a derivation path".into())
                })?;
                DerivationPath::from_str(path_str)
                    .map_err(|e| Bip380Error::InvalidPath(e.to_string()))?
                    .into()
            } else {
                None
            }
        } else {
            None
        };

        Ok(Self { input, path })
    }
}

// --- KeyExpression Args ---
#[derive(Debug)]
pub struct KeyExpressionArgs {
    pub expr: InputSource,
}

impl KeyExpressionArgs {
    pub fn parse(args: &[String]) -> Result<Self, Bip380Error> {
        check_for_help(args)?;
        let expr = match args.get(0) {
            Some(value) if value == "-" => InputSource::Stdin,
            Some(value) => InputSource::Cli(value.clone()),
            None => {
                return Err(Bip380Error::MissingArgument(
                    "key-expression requires an expression".into(),
                ))
            }
        };
        Ok(Self { expr })
    }
}

// --- ScriptExpression Args ---
#[derive(Debug)]
pub struct ScriptExpressionArgs {
    pub expr: InputSource,
    pub verify_checksum: bool,
    pub compute_checksum: bool,
}

impl ScriptExpressionArgs {
    pub fn parse(args: &[String]) -> Result<Self, Bip380Error> {
        check_for_help(args)?;
        let mut args_iter = args.iter().peekable();
        let expr = match args_iter.next() {
            Some(value) if value == "-" => InputSource::Stdin,
            Some(value) => InputSource::Cli(value.clone()),
            None => {
                return Err(Bip380Error::MissingArgument(
                    "script-expression requires an expression".into(),
                ))
            }
        };

        // Flags
        let mut verify_checksum = false;
        let mut compute_checksum = false;

        while let Some(arg) = args_iter.next() {
            match arg.as_str() {
                "--verify-checksum" => verify_checksum = true,
                "--compute-checksum" => compute_checksum = true,
                _ => return Err(Bip380Error::UnknownArgument(arg.clone())),
            }
        }

        if verify_checksum && compute_checksum {
            return Err(Bip380Error::InvalidInput(
                "Cannot use --verify-checksum and --compute-checksum together".into(),
            ));
        }

        Ok(Self {
            expr,
            verify_checksum,
            compute_checksum,
        })
    }
}
