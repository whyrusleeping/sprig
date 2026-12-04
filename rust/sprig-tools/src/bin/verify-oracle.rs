//! Verification oracle for the red-team scripts (analysis/redteam.md).
//!
//! Reads lines `param pk msg ctx sig` from stdin, where `param` is `toy`,
//! `G-256` or `GA-256` and the rest are lowercase hex (`-` for empty), and
//! prints one line per input: `1` if `sprig::verify` accepts, `0` if it
//! rejects, `PANIC` if it panics. A line that is not five fields of valid
//! hex prints `BADLINE`.

use std::io::{BufRead, Write};
use std::panic;

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s == "-" {
        return Some(Vec::new());
    }
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn main() {
    panic::set_hook(Box::new(|_| {}));
    let toy = sprig::Params::toy();
    let g256 = sprig::Params::g256();
    let ga256 = sprig::Params::ga256().expect("GA-256 parameters");
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for line in stdin.lock().lines() {
        let line = line.expect("stdin");
        let f: Vec<&str> = line.split(' ').collect();
        let params = match f[0] {
            "toy" => Some(&toy),
            "G-256" => Some(&g256),
            "GA-256" => Some(&ga256),
            _ => None,
        };
        let fields: Option<Vec<Vec<u8>>> = if f.len() == 5 {
            f[1..].iter().map(|s| unhex(s)).collect()
        } else {
            None
        };
        let (Some(params), Some(v)) = (params, fields) else {
            writeln!(out, "BADLINE").unwrap();
            out.flush().unwrap();
            continue;
        };
        let r = panic::catch_unwind(|| sprig::verify(params, &v[0], &v[1], &v[2], &v[3]));
        let s = match r {
            Ok(true) => "1",
            Ok(false) => "0",
            Err(_) => "PANIC",
        };
        writeln!(out, "{s}").unwrap();
        out.flush().unwrap();
    }
}
