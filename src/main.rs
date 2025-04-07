mod commands;
mod error;
mod utils;

use commands::handle;
use error::Bip380Error;
use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string().unwrap_or_else(|_| {
                eprintln!("Error: Invalid UTF-8 in argument");
                process::exit(1);
            })
        })
        .collect();

    match handle(&args) {
        Ok(_) => process::exit(0),
        Err(Bip380Error::Help) => {
            print_help();
            process::exit(0);
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            process::exit(1);
        }
    }
}

/// Prints the help message
pub fn print_help() {
    println!(
        "Usage: bip380 <sub-command> [options]\n\
        \n\
        Sub-commands:\n\
        derive-key         Derive extended keys from a seed, xpriv, or xpub\n\
        key-expression     Parse and validate key expressions\n\
        script-expression  Parse script expressions and optionally verify/compute checksums\n\
        \n\
        Use 'bip380 <sub-command> --help' for more information on a specific sub-command."
    );
}
