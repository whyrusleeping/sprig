//! Reference generator for `circuits/aes256x2.txt` (spec section 6.2).
//!
//! The generated file is frozen and normative once its digest is recorded in
//! the spec. Implementations load the file; they do not run this generator.
//! It is kept so the construction can be checked and reproduced.

use std::fmt::Write as _;

/// A gate on local wire numbers, as in the circuit file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Xor(u32, u32),
    And(u32, u32),
    Inv(u32),
}

/// Builds a gate list. Wires `0 .. inputs` are inputs; each gate creates
/// the next wire.
pub struct Builder {
    inputs: u32,
    gates: Vec<Op>,
}

impl Builder {
    pub fn new(inputs: u32) -> Self {
        Builder {
            inputs,
            gates: Vec::new(),
        }
    }

    fn push(&mut self, op: Op) -> u32 {
        let wire = self.inputs + self.gates.len() as u32;
        self.gates.push(op);
        wire
    }

    pub fn xor(&mut self, a: u32, b: u32) -> u32 {
        self.push(Op::Xor(a, b))
    }

    pub fn and(&mut self, a: u32, b: u32) -> u32 {
        self.push(Op::And(a, b))
    }

    pub fn inv(&mut self, a: u32) -> u32 {
        self.push(Op::Inv(a))
    }

    /// XNOR is `XOR` then `INV`.
    pub fn xnor(&mut self, a: u32, b: u32) -> u32 {
        let t = self.xor(a, b);
        self.inv(t)
    }

    pub fn gates(&self) -> &[Op] {
        &self.gates
    }

    pub fn and_count(&self) -> usize {
        self.gates
            .iter()
            .filter(|g| matches!(g, Op::And(..)))
            .count()
    }

    /// Evaluates every wire in the clear. `inputs` holds one bit per byte.
    pub fn eval(&self, inputs: &[u8]) -> Vec<u8> {
        assert_eq!(inputs.len(), self.inputs as usize);
        let mut wires = inputs.to_vec();
        for op in &self.gates {
            let v = match *op {
                Op::Xor(a, b) => wires[a as usize] ^ wires[b as usize],
                Op::And(a, b) => wires[a as usize] & wires[b as usize],
                Op::Inv(a) => wires[a as usize] ^ 1,
            };
            wires.push(v);
        }
        wires
    }
}

/// A byte as eight wires; element `j` carries the coefficient of `x^j`.
pub type Byte = [u32; 8];

/// The Boyar–Peralta AES S-box: 32 AND and 83 XOR/XNOR gates
/// (eprint 2009/191, as transcribed in BearSSL's `aes_ct.c`).
///
/// The published netlist numbers bits most significant first: its input
/// `x0` and output `s0` are bit 7 in this crate's order.
pub fn sbox(b: &mut Builder, input: Byte) -> Byte {
    let x0 = input[7];
    let x1 = input[6];
    let x2 = input[5];
    let x3 = input[4];
    let x4 = input[3];
    let x5 = input[2];
    let x6 = input[1];
    let x7 = input[0];

    // Top linear transformation.
    let y14 = b.xor(x3, x5);
    let y13 = b.xor(x0, x6);
    let y9 = b.xor(x0, x3);
    let y8 = b.xor(x0, x5);
    let t0 = b.xor(x1, x2);
    let y1 = b.xor(t0, x7);
    let y4 = b.xor(y1, x3);
    let y12 = b.xor(y13, y14);
    let y2 = b.xor(y1, x0);
    let y5 = b.xor(y1, x6);
    let y3 = b.xor(y5, y8);
    let t1 = b.xor(x4, y12);
    let y15 = b.xor(t1, x5);
    let y20 = b.xor(t1, x1);
    let y6 = b.xor(y15, x7);
    let y10 = b.xor(y15, t0);
    let y11 = b.xor(y20, y9);
    let y7 = b.xor(x7, y11);
    let y17 = b.xor(y10, y11);
    let y19 = b.xor(y10, y8);
    let y16 = b.xor(t0, y11);
    let y21 = b.xor(y13, y16);
    let y18 = b.xor(x0, y16);

    // Non-linear section.
    let t2 = b.and(y12, y15);
    let t3 = b.and(y3, y6);
    let t4 = b.xor(t3, t2);
    let t5 = b.and(y4, x7);
    let t6 = b.xor(t5, t2);
    let t7 = b.and(y13, y16);
    let t8 = b.and(y5, y1);
    let t9 = b.xor(t8, t7);
    let t10 = b.and(y2, y7);
    let t11 = b.xor(t10, t7);
    let t12 = b.and(y9, y11);
    let t13 = b.and(y14, y17);
    let t14 = b.xor(t13, t12);
    let t15 = b.and(y8, y10);
    let t16 = b.xor(t15, t12);
    let t17 = b.xor(t4, t14);
    let t18 = b.xor(t6, t16);
    let t19 = b.xor(t9, t14);
    let t20 = b.xor(t11, t16);
    let t21 = b.xor(t17, y20);
    let t22 = b.xor(t18, y19);
    let t23 = b.xor(t19, y21);
    let t24 = b.xor(t20, y18);

    let t25 = b.xor(t21, t22);
    let t26 = b.and(t21, t23);
    let t27 = b.xor(t24, t26);
    let t28 = b.and(t25, t27);
    let t29 = b.xor(t28, t22);
    let t30 = b.xor(t23, t24);
    let t31 = b.xor(t22, t26);
    let t32 = b.and(t31, t30);
    let t33 = b.xor(t32, t24);
    let t34 = b.xor(t23, t33);
    let t35 = b.xor(t27, t33);
    let t36 = b.and(t24, t35);
    let t37 = b.xor(t36, t34);
    let t38 = b.xor(t27, t36);
    let t39 = b.and(t29, t38);
    let t40 = b.xor(t25, t39);

    let t41 = b.xor(t40, t37);
    let t42 = b.xor(t29, t33);
    let t43 = b.xor(t29, t40);
    let t44 = b.xor(t33, t37);
    let t45 = b.xor(t42, t41);
    let z0 = b.and(t44, y15);
    let z1 = b.and(t37, y6);
    let z2 = b.and(t33, x7);
    let z3 = b.and(t43, y16);
    let z4 = b.and(t40, y1);
    let z5 = b.and(t29, y7);
    let z6 = b.and(t42, y11);
    let z7 = b.and(t45, y17);
    let z8 = b.and(t41, y10);
    let z9 = b.and(t44, y12);
    let z10 = b.and(t37, y3);
    let z11 = b.and(t33, y4);
    let z12 = b.and(t43, y13);
    let z13 = b.and(t40, y5);
    let z14 = b.and(t29, y2);
    let z15 = b.and(t42, y9);
    let z16 = b.and(t45, y14);
    let z17 = b.and(t41, y8);

    // Bottom linear transformation.
    let t46 = b.xor(z15, z16);
    let t47 = b.xor(z10, z11);
    let t48 = b.xor(z5, z13);
    let t49 = b.xor(z9, z10);
    let t50 = b.xor(z2, z12);
    let t51 = b.xor(z2, z5);
    let t52 = b.xor(z7, z8);
    let t53 = b.xor(z0, z3);
    let t54 = b.xor(z6, z7);
    let t55 = b.xor(z16, z17);
    let t56 = b.xor(z12, t48);
    let t57 = b.xor(t50, t53);
    let t58 = b.xor(z4, t46);
    let t59 = b.xor(z3, t54);
    let t60 = b.xor(t46, t57);
    let t61 = b.xor(z14, t57);
    let t62 = b.xor(t52, t58);
    let t63 = b.xor(t49, t58);
    let t64 = b.xor(z4, t59);
    let t65 = b.xor(t61, t62);
    let t66 = b.xor(z1, t63);
    let s0 = b.xor(t59, t63);
    let s6 = b.xnor(t56, t62);
    let s7 = b.xnor(t48, t60);
    let t67 = b.xor(t64, t65);
    let s3 = b.xor(t53, t66);
    let s4 = b.xor(t51, t66);
    let s5 = b.xor(t47, t65);
    let s1 = b.xnor(t64, s3);
    let s2 = b.xnor(t55, t67);

    [s7, s6, s5, s4, s3, s2, s1, s0]
}

fn xor_byte(b: &mut Builder, p: Byte, q: Byte) -> Byte {
    std::array::from_fn(|j| b.xor(p[j], q[j]))
}

/// XOR with a public constant: an `INV` on each bit where the constant is 1.
fn xor_const(b: &mut Builder, p: Byte, c: u8) -> Byte {
    std::array::from_fn(|j| if (c >> j) & 1 == 1 { b.inv(p[j]) } else { p[j] })
}

/// Multiplication by `x` modulo `x^8 + x^4 + x^3 + x + 1`.
fn xtime(b: &mut Builder, a: Byte) -> Byte {
    let hi = a[7];
    [
        hi,
        b.xor(a[0], hi),
        a[1],
        b.xor(a[2], hi),
        b.xor(a[3], hi),
        a[4],
        a[5],
        a[6],
    ]
}

type Word = [Byte; 4];
/// An AES state or round key: byte `r + 4c` is row `r`, column `c`
/// (FIPS 197 input order).
type Block = [Byte; 16];

/// AES-256 key expansion (FIPS 197 section 5.2): 15 round keys, 52 S-boxes.
fn expand_key(b: &mut Builder, key: &[Byte; 32]) -> Vec<Block> {
    const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
    let mut w: Vec<Word> = (0..8)
        .map(|i| [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]])
        .collect();
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            temp.rotate_left(1);
            temp = temp.map(|byte| sbox(b, byte));
            temp[0] = xor_const(b, temp[0], RCON[i / 8 - 1]);
        } else if i % 8 == 4 {
            temp = temp.map(|byte| sbox(b, byte));
        }
        let prev = w[i - 8];
        w.push(std::array::from_fn(|r| xor_byte(b, prev[r], temp[r])));
    }
    (0..15)
        .map(|round| std::array::from_fn(|idx| w[4 * round + idx / 4][idx % 4]))
        .collect()
}

fn add_round_key(b: &mut Builder, state: Block, rk: &Block) -> Block {
    std::array::from_fn(|idx| xor_byte(b, state[idx], rk[idx]))
}

fn shift_rows(state: Block) -> Block {
    std::array::from_fn(|idx| {
        let (r, c) = (idx % 4, idx / 4);
        state[r + 4 * ((c + r) % 4)]
    })
}

/// `out_i = a_i ^ (a_0 ^ a_1 ^ a_2 ^ a_3) ^ xtime(a_i ^ a_{i+1})`, which
/// equals the FIPS 197 MixColumns matrix row by row.
fn mix_columns(b: &mut Builder, state: Block) -> Block {
    let mut out = state;
    for c in 0..4 {
        let a: [Byte; 4] = std::array::from_fn(|r| state[4 * c + r]);
        let a01 = xor_byte(b, a[0], a[1]);
        let a23 = xor_byte(b, a[2], a[3]);
        let all = xor_byte(b, a01, a23);
        for r in 0..4 {
            let pair = xor_byte(b, a[r], a[(r + 1) % 4]);
            let doubled = xtime(b, pair);
            let partial = xor_byte(b, a[r], all);
            out[4 * c + r] = xor_byte(b, partial, doubled);
        }
    }
    out
}

/// One AES-256 encryption (FIPS 197 section 5.1): 224 S-boxes.
fn encrypt(b: &mut Builder, round_keys: &[Block], pt: Block) -> Block {
    let mut state = add_round_key(b, pt, &round_keys[0]);
    for (round, rk) in round_keys.iter().enumerate().skip(1) {
        state = state.map(|byte| sbox(b, byte));
        state = shift_rows(state);
        if round != 14 {
            state = mix_columns(b, state);
        }
        state = add_round_key(b, state, rk);
    }
    state
}

fn input_byte(first_wire: u32, index: usize) -> Byte {
    std::array::from_fn(|j| first_wire + 8 * index as u32 + j as u32)
}

/// Builds `AES256(k, P0) || AES256(k, P1)` with one shared key schedule.
/// Local wires 0..255 are `k` and 256..511 are `P0 || P1`. Returns the
/// builder and the 256 output wires, bit `i` of `yA` first.
pub fn build() -> (Builder, Vec<u32>) {
    let mut b = Builder::new(512);
    let key: [Byte; 32] = std::array::from_fn(|i| input_byte(0, i));
    let round_keys = expand_key(&mut b, &key);
    let mut outputs = Vec::with_capacity(256);
    for block in 0..2 {
        let pt: Block = std::array::from_fn(|i| input_byte(256, 16 * block + i));
        let ct = encrypt(&mut b, &round_keys, pt);
        outputs.extend(ct.iter().flatten());
    }
    (b, outputs)
}

/// Renders the circuit in the file format of spec section 6.2.
pub fn render(b: &Builder, outputs: &[u32]) -> String {
    let mut s = String::from("key 256\npublic 256\n");
    for op in b.gates() {
        match *op {
            Op::Xor(a, c) => writeln!(s, "X {a} {c}"),
            Op::And(a, c) => writeln!(s, "A {a} {c}"),
            Op::Inv(a) => writeln!(s, "N {a}"),
        }
        .unwrap();
    }
    s.push_str("out");
    for w in outputs {
        write!(s, " {w}").unwrap();
    }
    s.push('\n');
    s
}

/// The full contents of `circuits/aes256x2.txt`.
pub fn generate() -> String {
    let (b, outputs) = build();
    render(&b, &outputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0;
        while b != 0 {
            if b & 1 == 1 {
                p ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        p
    }

    /// FIPS 197 section 5.1.1: inverse in GF(2^8), then the affine map.
    fn reference_sbox(a: u8) -> u8 {
        let mut inv = 1u8;
        for _ in 0..254 {
            inv = gf_mul(inv, a);
        }
        let inv = if a == 0 { 0 } else { inv };
        inv ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63
    }

    #[test]
    fn reference_sbox_spot_checks() {
        assert_eq!(reference_sbox(0x00), 0x63);
        assert_eq!(reference_sbox(0x53), 0xed);
        assert_eq!(reference_sbox(0xff), 0x16);
    }

    #[test]
    fn sbox_netlist_matches_fips197_for_all_inputs() {
        let mut b = Builder::new(8);
        let out = sbox(&mut b, std::array::from_fn(|j| j as u32));
        assert_eq!(b.and_count(), 32);
        assert_eq!(
            b.gates().len(),
            32 + 83 + 4,
            "32 AND, 83 XOR/XNOR, 4 INV for the XNORs"
        );
        for a in 0..=255u8 {
            let inputs: Vec<u8> = (0..8).map(|j| (a >> j) & 1).collect();
            let wires = b.eval(&inputs);
            let got = (0..8).fold(0u8, |acc, j| acc | wires[out[j] as usize] << j);
            assert_eq!(got, reference_sbox(a), "S-box mismatch at input {a:#04x}");
        }
    }

    #[test]
    fn circuit_has_16000_and_gates() {
        let (b, outputs) = build();
        assert_eq!(b.and_count(), (52 + 2 * 224) * 32);
        assert_eq!(outputs.len(), 256);
    }

    #[test]
    fn generator_reproduces_frozen_file() {
        let frozen = include_str!("../../../circuits/aes256x2.txt");
        assert!(
            generate() == frozen,
            "generator output differs from circuits/aes256x2.txt"
        );
    }
}
