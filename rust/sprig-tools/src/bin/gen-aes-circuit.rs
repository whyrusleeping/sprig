//! Writes the AES circuit file to stdout.
//!
//! The file in the repository is frozen; this exists to reproduce it.

use std::io::Write;

fn main() {
    let text = sprig_tools::aes_gen::generate();
    std::io::stdout()
        .write_all(text.as_bytes())
        .expect("write to stdout");
}
