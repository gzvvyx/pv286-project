mod commands;
mod errors;
mod utils;

use commands::dispatch_command;
use std::env;
use std::process;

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

fn main() {
    let args: Vec<String> = env::args().collect();

    // Handle the --help flag (takes precedence over everything)
    if args.iter().any(|arg| arg == "--help") {
        print_help();
        process::exit(0);
    }

    // Use an iterator to parse arguments safely
    let mut args_iter = args.iter().skip(1); // Skip the program name

    // Get the sub-command
    let sub_command = match args_iter.next() {
        Some(cmd) => cmd.as_str(),
        None => {
            eprintln!("Error: No sub-command provided. Use --help for usage information.");
            process::exit(1);
        }
    };

    // Dispatch the sub-command with the remaining arguments
    if let Err(err) = dispatch_command(sub_command, args_iter.cloned().collect()) {
        eprintln!("Error: {}", err);
        process::exit(1);
    }
}
