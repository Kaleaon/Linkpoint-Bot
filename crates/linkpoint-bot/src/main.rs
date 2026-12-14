//! Linkpoint-Bot binary. Slice 1 ships the protocol primitives and this
//! stub entry point; the session layer arrives in the following slices
//! (see README roadmap). The bot never logs in without explicit
//! configuration naming a dedicated scripted-agent account.

use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!("linkpoint-bot {VERSION}");
    println!();
    println!("Clean-room Rust scripted-agent bot for Second Life / OpenSim.");
    println!();
    println!("USAGE:");
    println!("    linkpoint-bot [--help] [--version]");
    println!();
    println!("Configuration (later slices) is read from linkpoint-bot.toml;");
    println!("see linkpoint-bot.example.toml. Secrets come from the environment");
    println!("or OS keyring, never from the config file. The control API binds");
    println!("127.0.0.1:18810 by default and requires a token.");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("--help") | Some("-h") => {
            print_help();
            ExitCode::SUCCESS
        }
        Some("--version") | Some("-V") => {
            println!("linkpoint-bot {VERSION}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown argument: {other}");
            eprintln!("try --help");
            ExitCode::FAILURE
        }
    }
}
