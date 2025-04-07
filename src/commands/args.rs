use crate::error::Bip380Error;

pub fn check_for_help(args: &[String]) -> Result<(), Bip380Error> {
    if args.iter().any(|arg| arg == "--help") {
        return Err(Bip380Error::Help);
    }
    Ok(())
}

fn format_path(path: &str) -> String {
    let mut formatted = path.to_string();

    // Ensure path starts with "/"
    if !formatted.starts_with("/") {
        formatted = format!("/{}", formatted);
    }

    // The bip32 library supports only `h` as hardened marker, so replace `H` and `'` with `h`
    formatted = formatted.replace('H', "h");
    formatted = formatted.replace('\'', "h");

    formatted
}

#[derive(Debug)]
pub enum InputSource {
    Cli(String),
    Stdin,
}

// --- DeriveKey Args ---
#[derive(Debug)]
pub struct DeriveKeyArgs {
    pub input: InputSource,
    pub path: Option<String>,
}

impl DeriveKeyArgs {
    pub fn parse(args: &[String]) -> Result<Self, Bip380Error> {
        check_for_help(args)?;

        let mut args_iter = args.iter().peekable();
        let mut input: Option<InputSource> = None;
        let mut path: Option<String> = None;

        // Process other arguments
        while let Some(arg) = args_iter.next() {
            match arg.as_str() {
                "--path" => {
                    if path.is_some() {
                        return Err(Bip380Error::InvalidInput(
                            "Cannot use --path multiple times".into(),
                        ));
                    }

                    // Handle path argument
                    let next_arg = args_iter
                        .next()
                        .ok_or_else(|| {
                            Bip380Error::MissingArgument("--path requires a derivation path".into())
                        })
                        .map(|s| format_path(s))?;

                    path = Some(next_arg);
                }
                "-" if input.is_none() => {
                    // Handle stdin input
                    input = Some(InputSource::Stdin);
                }
                value if input.is_none() => {
                    // Handle seed/xpub/xpriv value (not a flag)
                    input = Some(InputSource::Cli(value.to_string()));
                }
                "--help" => {
                    // Help is already checked at the beginning but just to be safe return it here too
                    return Err(Bip380Error::Help);
                }
                _ => {
                    // Handle unknown argument
                    return Err(Bip380Error::UnknownOrDuplicateArgument(arg.clone()));
                }
            }
        }

        // Validate we got required input
        let input = input.ok_or_else(|| {
            Bip380Error::MissingArgument("derive-key requires a seed, xprv, or xpub".into())
        })?;

        Ok(Self { input, path })
    }
}

// --- KeyExpression Args ---
#[derive(Debug)]
pub struct KeyExpressionArgs {
    pub input: InputSource,
}

impl KeyExpressionArgs {
    pub fn parse(args: &[String]) -> Result<Self, Bip380Error> {
        check_for_help(args)?;

        let args_iter = args.iter();
        let mut input: Option<InputSource> = None;

        for arg in args_iter {
            match arg.as_str() {
                "-" if input.is_none() => {
                    // Handle stdin input
                    input = Some(InputSource::Stdin);
                }
                expr if input.is_none() => {
                    // Handle expression value (not a flag)
                    input = Some(InputSource::Cli(expr.to_string()));
                }
                "--help" => {
                    // Help is already checked at the beginning but just to be safe return it here too
                    return Err(Bip380Error::Help);
                }
                _ => {
                    // Handle unknown argument
                    return Err(Bip380Error::UnknownOrDuplicateArgument(arg.clone()));
                }
            }
        }

        // Validate we got required input
        let input = input.ok_or_else(|| {
            Bip380Error::MissingArgument(
                "key-expression requires an expression or stdin flag".into(),
            )
        })?;

        Ok(Self { input })
    }
}

// --- ScriptExpression Args ---
#[derive(Debug)]
pub struct ScriptExpressionArgs {
    pub expr: Option<InputSource>,
    pub verify_checksum: bool,
    pub compute_checksum: bool,
}

impl ScriptExpressionArgs {
    pub fn parse(args: &[String]) -> Result<Self, Bip380Error> {
        check_for_help(args)?;
        let mut args_iter = args.iter().peekable();
        let mut expr: Option<InputSource> = None;
        let mut _path: Option<String> = None;
        let mut verify_checksum = false;
        let mut compute_checksum = false;

        while let Some(arg) = args_iter.next() {
            match arg.as_str() {
                "--verify-checksum" => verify_checksum = true,
                "--compute-checksum" => compute_checksum = true,
                "-" if expr.is_none() => {
                    expr = Some(InputSource::Stdin);
                }
                value if expr.is_none() => {
                    expr = Some(InputSource::Cli(value.to_string()));
                }
                "--help" => {
                    return Err(Bip380Error::Help);
                }
                _ => return Err(Bip380Error::UnknownOrDuplicateArgument(arg.clone())),
            }
        }

        if verify_checksum && compute_checksum {
            return Err(Bip380Error::InvalidInput(
                "Cannot use --verify-checksum and --compute-checksum together".into(),
            ));
        }

        if expr.is_none() {
            return Err(Bip380Error::MissingArgument(
                "--verify-checksum or --compute-checksum require a script".into(),
            ));
        }

        Ok(Self {
            expr,
            verify_checksum,
            compute_checksum,
        })
    }
}
