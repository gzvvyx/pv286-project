use std::io::BufRead;
use std::str::FromStr;

use crate::commands::args::{InputSource, ScriptExpressionArgs};
use crate::error::Bip380Error;

use bip32;

pub fn handle_script_expression(args: ScriptExpressionArgs) -> Result<(), Bip380Error> {
    println!(
        "[PLACEHOLDER] Handling script-expression with args: {:?}",
        args
    );

    if let Some(input) = args.expr {
        match input {
            InputSource::Stdin => {}
            InputSource::Cli(expression) => {
                println!("expr: {:?}", expression);
            }
        }
    }

    Ok(())
}
