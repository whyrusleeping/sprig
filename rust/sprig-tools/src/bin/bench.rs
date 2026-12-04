//! Wall-clock benchmark of `keygen`, `sign` and `verify`.
//!
//! `cargo run --release -p sprig-tools --bin bench [-- [toy|g256|ga256]... [--iters N]]`
//!
//! Prints the minimum and median time of each operation over N runs
//! (default 10), with distinct keys, messages and `rnd` per run.

use std::time::{Duration, Instant};

use sprig::Params;

fn stats(mut times: Vec<Duration>) -> (Duration, Duration) {
    times.sort();
    (times[0], times[times.len() / 2])
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn main() {
    let mut iters = 10usize;
    let mut sets = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--iters" => {
                iters = args
                    .next()
                    .and_then(|n| n.parse().ok())
                    .filter(|&n| n > 0)
                    .expect("--iters takes a positive number")
            }
            "toy" | "g256" | "ga256" => sets.push(a),
            _ => panic!("unknown argument {a:?}"),
        }
    }
    if sets.is_empty() {
        sets = vec!["toy".into(), "g256".into(), "ga256".into()];
    }

    println!(
        "{:<8} {:>12} {:>12} {:>12} {:>12} {:>12} {:>12} {:>10}",
        "set",
        "keygen min",
        "keygen med",
        "sign min",
        "sign med",
        "verify min",
        "verify med",
        "sig bytes"
    );
    for name in sets {
        let params = match name.as_str() {
            "toy" => Params::toy(),
            "g256" => Params::g256(),
            _ => Params::ga256().expect("frozen AES circuit"),
        };
        let (mut kg, mut sg, mut vf) = (Vec::new(), Vec::new(), Vec::new());
        let mut sig_bytes = 0;
        for i in 0..iters {
            let seed = [i as u8; 32];
            let msg = [i as u8 ^ 0x5a; 100];
            let rnd = [i as u8 ^ 0xa5; 32];

            let t = Instant::now();
            let (pk, sk) = sprig::keygen(&params, &seed);
            kg.push(t.elapsed());

            let t = Instant::now();
            let sig = sprig::sign(&params, &*sk, &msg, b"bench", &rnd).unwrap();
            sg.push(t.elapsed());

            let t = Instant::now();
            let ok = sprig::verify(&params, &pk, &msg, b"bench", &sig);
            vf.push(t.elapsed());
            assert!(ok, "signature failed to verify");
            sig_bytes += sig.len();
        }
        let (k, s, v) = (stats(kg), stats(sg), stats(vf));
        println!(
            "{:<8} {:>10.3}ms {:>10.3}ms {:>10.3}ms {:>10.3}ms {:>10.3}ms {:>10.3}ms {:>10}",
            params.name(),
            ms(k.0),
            ms(k.1),
            ms(s.0),
            ms(s.1),
            ms(v.0),
            ms(v.1),
            sig_bytes / iters
        );
    }
}
