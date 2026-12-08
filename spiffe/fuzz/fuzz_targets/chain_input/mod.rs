//! Splits fuzz input into a certificate chain and, optionally, bundle authorities.
//!
//! Shared by `fuzz_verify_chain` and the `spiffe-rustls` verifier target, and by
//! `seed_corpus.py`, which writes inputs in this format.
//!
//! Byte 0 holds flags: bit 0 selects fuzzed bundle authorities, bits 1-2 are a
//! selector each target interprets (see [`ChainInput::selector`]). The remaining bytes are items, each
//! starting with a tag whose low two bits select its kind:
//!
//! - `0`: raw certificate. A 2-byte big-endian length, then that many bytes
//!   (fewer at the end of the input).
//! - `1`: fixture. One byte picks a fixture by index, modulo the fixture count.
//! - `2`: mutated fixture. One byte picks a fixture, one byte gives a patch
//!   length, then each patch byte is combined by XOR with a byte of a copy of
//!   the fixture, at spread-out positions.
//! - `3`: separator. Later items are bundle authorities instead of chain
//!   certificates. Only the first separator counts.
//!
//! Fixture items let mutations combine valid certificates with fuzzed ones;
//! raw items reach DER parsing directly.

/// At most this many chain certificates or authorities are kept. Above the
/// verifiers' 16-certificate chain limit, so that limit is exercised too.
const MAX_ITEMS: usize = 20;

#[derive(Debug, Default)]
pub(crate) struct ChainInput {
    flags: u8,
    chain: Vec<Vec<u8>>,
    authorities: Vec<Vec<u8>>,
}

impl ChainInput {
    pub(crate) fn parse(data: &[u8], fixtures: &[&[u8]]) -> Self {
        let mut input = Self::default();
        let Some((&flags, mut rest)) = data.split_first() else {
            return input;
        };
        input.flags = flags;
        let mut in_authorities = false;
        while let Some((&tag, tail)) = rest.split_first() {
            rest = tail;
            let item = match tag & 0b11 {
                0 => {
                    let [hi, lo, tail @ ..] = rest else {
                        break;
                    };
                    let len = (usize::from(*hi) << 8) | usize::from(*lo);
                    let (bytes, tail) = tail.split_at(len.min(tail.len()));
                    rest = tail;
                    bytes.to_vec()
                }
                1 => {
                    let Some((&index, tail)) = rest.split_first() else {
                        break;
                    };
                    rest = tail;
                    fixture(fixtures, index).to_vec()
                }
                2 => {
                    let [index, len, tail @ ..] = rest else {
                        break;
                    };
                    let (patch, tail) = tail.split_at(usize::from(*len).min(tail.len()));
                    rest = tail;
                    mutate(fixture(fixtures, *index), patch)
                }
                _ => {
                    in_authorities = true;
                    continue;
                }
            };
            let list = if in_authorities {
                &mut input.authorities
            } else {
                &mut input.chain
            };
            if list.len() < MAX_ITEMS {
                list.push(item);
            }
        }
        input
    }

    /// The peer chain, leaf first.
    pub(crate) fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// The fuzzed bundle authorities.
    pub(crate) fn authorities(&self) -> &[Vec<u8>] {
        &self.authorities
    }

    /// Whether the bundle under test holds the fuzzed authorities instead of
    /// the fixed ones.
    pub(crate) const fn fuzzed_authorities(&self) -> bool {
        self.flags & 1 != 0
    }

    /// A value in `0..4`. `fuzz_verify_chain` picks the key purpose with it,
    /// the rustls target the server name.
    pub(crate) const fn selector(&self) -> u8 {
        (self.flags >> 1) & 0b11
    }
}

fn fixture<'a>(fixtures: &[&'a [u8]], index: u8) -> &'a [u8] {
    fixtures
        .get(usize::from(index) % fixtures.len())
        .copied()
        .unwrap_or_default()
}

fn mutate(fixture: &[u8], patch: &[u8]) -> Vec<u8> {
    let mut bytes = fixture.to_vec();
    if bytes.is_empty() {
        return bytes;
    }
    let len = bytes.len();
    for (index, byte) in patch.iter().enumerate() {
        if let Some(target) = bytes.get_mut(index.wrapping_mul(257) % len) {
            *target ^= byte;
        }
    }
    bytes
}
