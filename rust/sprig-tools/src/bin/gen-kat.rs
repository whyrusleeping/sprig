//! Writes the known-answer files: `gen-kat <dir>` creates `<dir>/toy.json`,
//! `<dir>/g256.json` and `<dir>/ga256.json`.

use std::path::PathBuf;

fn main() {
    let dir: PathBuf = std::env::args_os()
        .nth(1)
        .expect("usage: gen-kat <kat-dir>")
        .into();
    let ga256 = sprig::Params::ga256().expect("GA-256 parameters");
    for params in [sprig::Params::toy(), sprig::Params::g256(), ga256] {
        let path = dir.join(sprig_tools::kat::file_name(&params));
        std::fs::write(&path, sprig_tools::kat::generate(&params))
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        eprintln!("wrote {}", path.display());
    }
}
