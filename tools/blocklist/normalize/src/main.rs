//! `unsaid-blocklist-normalize <input.txt> <output.hex>`: blocklist builder step 1 (S29, D-082).
//!
//! Reads a common-password list, OpaqueString-normalizes each line with `unsaid-core`, writes
//! the accepted entries as hex lines, and prints the counts as one JSON line on stdout.
//! Never prints an entry.

use std::process::ExitCode;

use unsaid_blocklist_normalize::{normalize_list, to_hex_lines};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let (Some(input), Some(output), None) = (args.get(1), args.get(2), args.get(3)) else {
        eprintln!("usage: unsaid-blocklist-normalize <input.txt> <output.hex>");
        return ExitCode::from(2);
    };
    let bytes = match std::fs::read(input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {input}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (entries, stats) = match normalize_list(&bytes) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{input}: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = std::fs::write(output, to_hex_lines(&entries)) {
        eprintln!("cannot write {output}: {e}");
        return ExitCode::FAILURE;
    }
    println!(
        "{{\"lines\":{},\"accepted\":{},\"empty\":{},\"too_long\":{},\"rejected\":{}}}",
        stats.lines, stats.accepted, stats.empty, stats.too_long, stats.rejected
    );
    ExitCode::SUCCESS
}
