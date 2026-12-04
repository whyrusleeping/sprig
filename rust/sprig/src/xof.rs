//! `H`, the domain-separated SHAKE256 of spec section 3.

use crate::arch::Level;
use crate::keccak::{Shake, RATE};

pub(crate) const DOMAIN: &[u8; 8] = b"SPRIG-v0";

/// Domain-separation tags (spec section 3).
#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub(crate) enum Tag {
    Keygen = 0x01,
    Graph = 0x02,
    AesPt = 0x03,
    Msg = 0x04,
    SignSeed = 0x05,
    Tape = 0x06,
    Commit = 0x07,
    Challenge = 0x08,
}

/// An `H(tag, data, ·)` call being absorbed. `data` may be fed in pieces.
pub(crate) struct H {
    inner: Shake,
}

impl H {
    pub fn new(param_id: u8, tag: Tag) -> Self {
        let mut inner = Shake::new(Level::detect());
        inner.absorb(DOMAIN);
        inner.absorb(&[param_id, tag as u8]);
        H { inner }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.absorb(data);
    }

    /// The first `len` bytes of output.
    pub fn finish(mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.inner.finish();
        self.inner.squeeze(&mut out);
        out
    }

    /// The output as a stream, squeezed incrementally from the first byte.
    pub fn stream(mut self) -> Stream {
        self.inner.finish();
        Stream {
            inner: self.inner,
            buf: [0; RATE],
            pos: RATE,
        }
    }
}

/// An output stream, squeezed one rate-sized block at a time as it is
/// read (so still incrementally), which makes short reads cheap.
pub(crate) struct Stream {
    inner: Shake,
    buf: [u8; RATE],
    /// Bytes of `buf` already read.
    pos: usize,
}

impl Stream {
    pub fn read(&mut self, out: &mut [u8]) {
        let mut out = out;
        while !out.is_empty() {
            if self.pos == RATE {
                self.inner.squeeze(&mut self.buf);
                self.pos = 0;
            }
            let n = out.len().min(RATE - self.pos);
            out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            out = &mut out[n..];
        }
    }

    /// The next `N` bytes, with a fast path when they are buffered.
    #[inline]
    pub fn next_array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        match self.buf.get(self.pos..self.pos + N) {
            Some(b) => {
                out.copy_from_slice(b);
                self.pos += N;
            }
            None => self.read(&mut out),
        }
        out
    }

    pub fn next_byte(&mut self) -> u8 {
        self.next_array::<1>()[0]
    }
}

/// `H(tag, data, len)` for a single-piece `data`.
pub(crate) fn h(param_id: u8, tag: Tag, data: &[u8], len: usize) -> Vec<u8> {
    let mut x = H::new(param_id, tag);
    x.update(data);
    x.finish(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    /// SHAKE256 from the `sha3` crate, as an independent implementation.
    fn shake256(data: &[u8], len: usize) -> Vec<u8> {
        let mut s = sha3::Shake256::default();
        s.update(data);
        let mut out = vec![0u8; len];
        s.finalize_xof().read(&mut out);
        out
    }

    #[test]
    fn h_prepends_domain_param_and_tag() {
        let mut input = b"SPRIG-v0".to_vec();
        input.extend_from_slice(&[0x01, 0x04]);
        input.extend_from_slice(b"data");
        assert_eq!(h(1, Tag::Msg, b"data", 64), shake256(&input, 64));
    }

    #[test]
    fn fixed_length_is_prefix_of_stream_and_pieces_concatenate() {
        let long = h(0, Tag::Graph, b"abcdef", 300);
        let mut x = H::new(0, Tag::Graph);
        x.update(b"abc");
        x.update(b"def");
        let mut s = x.stream();
        let mut got = vec![0u8; 300];
        for chunk in got.chunks_mut(7) {
            s.read(chunk);
        }
        assert_eq!(got, long);
        assert_eq!(h(0, Tag::Graph, b"abcdef", 10), long[..10]);
    }
}
