//! The AES-256 sub-circuit file (spec section 6.2).

use sha2::{Digest, Sha256};

use crate::circuit::Gate;
use crate::params::{Params, AES_BITS};
use crate::xof::{h, Tag};
use crate::Error;

/// SHA-256 of `circuits/aes256x2.txt`, as recorded in spec section 6.2.
pub const AES_CIRCUIT_SHA256: &str =
    "0bff4c0cdd08b79a1bfaf7cd0ea1ab25bd62ac1071a583f88141f228e28f1d64";
/// AND gates in `circuits/aes256x2.txt`.
pub const AES_CIRCUIT_AND_GATES: usize = 16_000;

/// The frozen circuit file, embedded at build time. `Params::ga256` checks
/// its digest and AND count before use.
pub(crate) static AES_CIRCUIT_FILE: &[u8] = include_bytes!("../../../circuits/aes256x2.txt");

/// First local gate wire: 256 key wires, then 256 public-input wires.
const FIRST_GATE_WIRE: u32 = 2 * AES_BITS as u32;

/// The parsed AES circuit, in local wire numbering.
#[derive(Debug)]
pub(crate) struct AesCircuit {
    gates: Vec<Gate>,
    outputs: Vec<u32>,
    and_count: usize,
}

impl AesCircuit {
    /// Checks the file's SHA-256 and AND count, then parses it.
    pub fn load(file: &[u8]) -> Result<Self, Error> {
        let digest: String = Sha256::digest(file)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if digest != AES_CIRCUIT_SHA256 {
            return Err(Error::InvalidAesCircuit(format!(
                "SHA-256 is {digest}, expected {AES_CIRCUIT_SHA256}"
            )));
        }
        let circuit = Self::parse(file).map_err(Error::InvalidAesCircuit)?;
        if circuit.and_count != AES_CIRCUIT_AND_GATES {
            return Err(Error::InvalidAesCircuit(format!(
                "{} AND gates, expected {AES_CIRCUIT_AND_GATES}",
                circuit.and_count
            )));
        }
        Ok(circuit)
    }

    /// Parses the file format strictly, without the digest check.
    pub fn parse(file: &[u8]) -> Result<Self, String> {
        let text = std::str::from_utf8(file)
            .ok()
            .filter(|t| t.is_ascii())
            .ok_or("file is not ASCII")?;
        let body = text.strip_suffix('\n').ok_or("file does not end with LF")?;
        let lines: Vec<&str> = body.split('\n').collect();
        let [first, second, gate_lines @ .., last] = lines.as_slice() else {
            return Err("too few lines".into());
        };
        if *first != "key 256" || *second != "public 256" {
            return Err("file must start with `key 256` and `public 256`".into());
        }

        let mut gates = Vec::with_capacity(gate_lines.len());
        let mut and_count = 0;
        for (index, line) in gate_lines.iter().enumerate() {
            let next = FIRST_GATE_WIRE + index as u32;
            let err = || format!("bad gate line {}: {line:?}", index + 3);
            let fields: Vec<&str> = line.split(' ').collect();
            let operand = |s: &str| parse_number(s).filter(|&w| w < next).ok_or_else(err);
            let gate = match fields.as_slice() {
                ["X", a, b] => Gate::Xor(operand(a)?, operand(b)?),
                ["A", a, b] => {
                    and_count += 1;
                    Gate::And(operand(a)?, operand(b)?)
                }
                ["N", a] => Gate::Inv(operand(a)?),
                _ => return Err(err()),
            };
            gates.push(gate);
        }

        let wire_count = FIRST_GATE_WIRE + gates.len() as u32;
        let out_fields: Vec<&str> = last.split(' ').collect();
        let ["out", wires @ ..] = out_fields.as_slice() else {
            return Err("last line must be `out`".into());
        };
        if wires.len() != AES_BITS {
            return Err(format!("`out` names {} wires, expected 256", wires.len()));
        }
        let outputs = wires
            .iter()
            .map(|s| parse_number(s).filter(|&w| w < wire_count))
            .collect::<Option<Vec<u32>>>()
            .ok_or("bad wire number on `out` line")?;
        Ok(AesCircuit {
            gates,
            outputs,
            and_count,
        })
    }

    pub fn gates(&self) -> &[Gate] {
        &self.gates
    }

    pub fn outputs(&self) -> &[u32] {
        &self.outputs
    }

    pub fn and_count(&self) -> usize {
        self.and_count
    }

    /// `AES256(k, P0) || AES256(k, P1)` by evaluating the circuit in the
    /// clear. `k` and `p` are byte strings; the result is 32 bytes.
    pub fn eval(&self, k: &[u8; 32], p: &[u8; 32]) -> Vec<u8> {
        let mut wires = zeroize::Zeroizing::new(Vec::with_capacity(
            FIRST_GATE_WIRE as usize + self.gates.len(),
        ));
        wires.extend((0..AES_BITS).map(|i| crate::bits::bit(k, i)));
        wires.extend((0..AES_BITS).map(|i| crate::bits::bit(p, i)));
        for gate in &self.gates {
            let v = gate.eval_clear(&wires);
            wires.push(v);
        }
        let bits: Vec<u8> = self.outputs.iter().map(|&w| wires[w as usize]).collect();
        crate::bits::pack(&bits)
    }
}

/// Decimal with no sign and no leading zeros.
fn parse_number(s: &str) -> Option<u32> {
    let well_formed =
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    if well_formed {
        s.parse().ok()
    } else {
        None
    }
}

/// `P0 || P1 = H(AESPT, gseed, 32)`.
pub(crate) fn plaintexts(params: &Params, gseed: &[u8]) -> [u8; 32] {
    let mut p = [0u8; 32];
    p.copy_from_slice(&h(params.param_id(), Tag::AesPt, gseed, 32));
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::bytes;
    use aes::cipher::{BlockEncrypt, KeyInit};

    fn library_aes(k: &[u8; 32], pt: &[u8]) -> Vec<u8> {
        let cipher = aes::Aes256::new(k.into());
        let mut block = aes::Block::clone_from_slice(pt);
        cipher.encrypt_block(&mut block);
        block.to_vec()
    }

    fn circuit() -> AesCircuit {
        AesCircuit::load(AES_CIRCUIT_FILE).expect("frozen AES circuit must load")
    }

    #[test]
    fn frozen_file_has_recorded_digest_and_and_count() {
        let digest: String = Sha256::digest(AES_CIRCUIT_FILE)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(digest, AES_CIRCUIT_SHA256);
        assert_eq!(circuit().and_count(), 16_000);
    }

    #[test]
    fn matches_library_aes_on_random_keys_and_distinct_blocks() {
        let c = circuit();
        for i in 0..8u8 {
            let k: [u8; 32] = bytes(&[b'k', i], 32).try_into().unwrap();
            let p: [u8; 32] = bytes(&[b'p', i], 32).try_into().unwrap();
            assert_ne!(p[..16], p[16..]);
            let mut want = library_aes(&k, &p[..16]);
            want.extend(library_aes(&k, &p[16..]));
            assert_eq!(c.eval(&k, &p), want);
        }
    }

    #[test]
    fn matches_fips197_appendix_c3() {
        let k: [u8; 32] = std::array::from_fn(|i| i as u8);
        let pt: [u8; 16] = std::array::from_fn(|i| (i as u8) * 0x11);
        let ct = crate::test_util::unhex("8ea2b7ca516745bfeafc49904b496089");
        let c = circuit();

        let mut both = [0u8; 32];
        both[..16].copy_from_slice(&pt);
        both[16..].copy_from_slice(&pt);
        assert_eq!(c.eval(&k, &both), [ct.clone(), ct.clone()].concat());

        let mut first_only = [0u8; 32];
        first_only[..16].copy_from_slice(&pt);
        let mut want = ct;
        want.extend(library_aes(&k, &[0u8; 16]));
        assert_eq!(c.eval(&k, &first_only), want);
    }

    #[test]
    fn loader_rejects_altered_file() {
        // Drop one gate: the digest changes (and so would the AND count).
        let text = std::str::from_utf8(AES_CIRCUIT_FILE).unwrap();
        let altered = text.replacen("\nA ", "\nX ", 1);
        assert!(matches!(
            AesCircuit::load(altered.as_bytes()),
            Err(Error::InvalidAesCircuit(_))
        ));
        assert!(Params::ga256_with_circuit_file(altered.as_bytes()).is_err());
        let mut extra = AES_CIRCUIT_FILE.to_vec();
        extra.push(b'\n');
        assert!(AesCircuit::load(&extra).is_err());
    }

    #[test]
    fn parser_rejects_malformed_files() {
        let good = "key 256\npublic 256\nX 0 1\nA 512 2\nN 513\nout".to_string()
            + &" 514".repeat(256)
            + "\n";
        let parsed = AesCircuit::parse(good.as_bytes()).unwrap();
        assert_eq!(parsed.and_count(), 1);
        assert_eq!(parsed.gates().len(), 3);
        let bad = [
            good.trim_end().to_string(),        // no final LF
            good.replace("X 0 1", "X 0  1"),    // double space
            good.replace("X 0 1", "X 0 01"),    // leading zero
            good.replace("X 0 1", "X 0 512"),   // operand not below new wire
            good.replace("X 0 1", "X 0 1\n"),   // blank line
            good.replace("X 0 1", "X 0 1\r"),   // CR
            good.replace("X 0 1", "Y 0 1"),     // unknown gate
            good.replace("key 256", "key 255"), // header
            good.replace("out 514", "out 515"), // output out of range
            good.replace("out 514", "out"),     // 255 outputs
        ];
        for b in bad {
            assert!(AesCircuit::parse(b.as_bytes()).is_err(), "accepted {b:?}");
        }
    }
}
