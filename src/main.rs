//! Command line front end for the selector helpers.

use std::env;
use std::process::ExitCode;

use keccak_selector::{keccak256, parse, parse_hex, to_hex, SelectorError};

const USAGE: &str = "keccak-selector - compute 4-byte selectors from Solidity signatures

USAGE:
    keccak-selector <signature> [OPTIONS]

OPTIONS:
    -f, --full          print the full 32-byte digest
    -j, --json          print a JSON object instead of plain text
    -c, --check <HEX>   compare the result with a 4- or 32-byte value
    -h, --help          show this help
    -V, --version       print the version

EXAMPLES:
    keccak-selector 'transfer(address,uint256)'
    keccak-selector 'balanceOf(address)' --full
    keccak-selector 'approve(address,uint256)' --check 0x095ea7b3

EXIT CODES:
    0  selector computed and any --check value matched
    1  the --check value did not match
    2  usage or signature error
";

enum Failure {
    Usage(String),
    Signature(SelectorError),
    Mismatch { expected: String, actual: String },
}

struct Options {
    signature: String,
    full: bool,
    json: bool,
    check: Option<String>,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(message)) => {
            eprintln!("error: {message}");
            eprintln!();
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Signature(error)) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
        Err(Failure::Mismatch { expected, actual }) => {
            println!("mismatch: expected {expected}, got {actual}");
            ExitCode::from(1)
        }
    }
}

fn run(args: &[String]) -> Result<(), Failure> {
    let options = match parse_args(args)? {
        Some(options) => options,
        None => return Ok(()),
    };

    let parsed = parse(&options.signature).map_err(Failure::Signature)?;
    let canonical = parsed.canonical();
    let digest = keccak256(canonical.as_bytes());
    let width = if options.full { 32 } else { 4 };
    let value = to_hex(&digest[..width]);

    if let Some(expected) = options.check.as_deref() {
        let expected = parse_hex(expected).map_err(Failure::Signature)?;
        let actual: &[u8] = if expected.len() == 32 { &digest } else { &digest[..4] };
        if expected != actual {
            return Err(Failure::Mismatch {
                expected: to_hex(&expected),
                actual: to_hex(actual),
            });
        }
    }

    if options.json {
        println!(
            "{{\"signature\":\"{}\",\"canonical\":\"{}\",\"bytes\":{},\"value\":\"0x{}\"}}",
            options.signature, canonical, width, value
        );
    } else {
        println!("0x{value}");
    }
    Ok(())
}

fn parse_args(args: &[String]) -> Result<Option<Options>, Failure> {
    let mut signature = None;
    let mut full = false;
    let mut json = false;
    let mut check = None;
    let mut index = 0;

    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("keccak-selector {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "-f" | "--full" => full = true,
            "-j" | "--json" => json = true,
            "-c" | "--check" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| Failure::Usage("--check needs a hex value".to_string()))?;
                check = Some(value.clone());
            }
            other if other.starts_with('-') && other.len() > 1 => {
                return Err(Failure::Usage(format!("unknown flag {other}")));
            }
            other => {
                if signature.is_some() {
                    return Err(Failure::Usage("only one signature is accepted".to_string()));
                }
                signature = Some(other.to_string());
            }
        }
        index += 1;
    }

    match signature {
        Some(signature) => Ok(Some(Options { signature, full, json, check })),
        None => Err(Failure::Usage("missing signature argument".to_string())),
    }
}
