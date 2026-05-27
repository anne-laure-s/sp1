use std::array;

use crate::KoalaBear;
use serde::{Deserialize, Serialize};

pub const BLAKE3_DIGEST_SIZE: usize = 4;
use slop_algebra::{
    extension::BinomialExtensionField, AbstractField, PackedField, PrimeField32, PrimeField64,
};
use slop_challenger::{
    CanObserve, CanSample, CanSampleBits, FieldChallenger, GrindingChallenger, IopCtx,
};
use slop_maybe_rayon::prelude::*;
use slop_symmetric::{CryptographicHasher, PseudoCompressionFunction};

fn blake3_hash_scalars(
    scalars: impl IntoIterator<Item = KoalaBear>,
) -> [KoalaBear; BLAKE3_DIGEST_SIZE] {
    let mut hasher = blake3::Hasher::new();
    for elem in scalars {
        hasher.update(&elem.as_canonical_u32().to_le_bytes());
    }
    let output = hasher.finalize();
    let bytes = output.as_bytes();
    array::from_fn(|i| {
        let chunk: [u8; 4] = bytes[i * 4..(i + 1) * 4].try_into().unwrap();
        KoalaBear::from_wrapped_u32(u32::from_le_bytes(chunk))
    })
}

// ─── Blake3FieldHasher ──────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, Default)]
pub struct Blake3FieldHasher;

// Single generic impl covers both P = KoalaBear (WIDTH=1) and P = KoalaBear::Packing (WIDTH>1).
// This avoids conflicting impls when Packing = Scalar (no-SIMD fallback).
impl<P: PackedField<Scalar = KoalaBear>> CryptographicHasher<P, [P; BLAKE3_DIGEST_SIZE]>
    for Blake3FieldHasher
{
    fn hash_iter<I: IntoIterator<Item = P>>(&self, input: I) -> [P; BLAKE3_DIGEST_SIZE] {
        let items: Vec<P> = input.into_iter().collect();
        let width = P::WIDTH;
        let lane_results: Vec<[KoalaBear; BLAKE3_DIGEST_SIZE]> = (0..width)
            .map(|lane| blake3_hash_scalars(items.iter().map(|p| p.as_slice()[lane])))
            .collect();
        array::from_fn(|i| P::from_fn(|lane| lane_results[lane][i]))
    }
}

// ─── Blake3Compressor ───────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, Default)]
pub struct Blake3Compressor;

impl<P: PackedField<Scalar = KoalaBear>> PseudoCompressionFunction<[P; BLAKE3_DIGEST_SIZE], 2>
    for Blake3Compressor
{
    fn compress(&self, [left, right]: [[P; BLAKE3_DIGEST_SIZE]; 2]) -> [P; BLAKE3_DIGEST_SIZE] {
        let width = P::WIDTH;
        let lane_results: Vec<[KoalaBear; BLAKE3_DIGEST_SIZE]> = (0..width)
            .map(|lane| {
                let l: [KoalaBear; BLAKE3_DIGEST_SIZE] =
                    array::from_fn(|i| left[i].as_slice()[lane]);
                let r: [KoalaBear; BLAKE3_DIGEST_SIZE] =
                    array::from_fn(|i| right[i].as_slice()[lane]);
                blake3_hash_scalars(l.into_iter().chain(r))
            })
            .collect();
        array::from_fn(|i| P::from_fn(|lane| lane_results[lane][i]))
    }
}

// ─── Blake3Challenger ───────────────────────────────────────────────────────

// Inline hash-challenger state so the struct can derive Serialize/Deserialize.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Blake3Challenger {
    input_buffer: Vec<KoalaBear>,
    output_buffer: Vec<KoalaBear>,
}

impl Blake3Challenger {
    fn flush(&mut self) {
        let output = Blake3FieldHasher.hash_iter(self.input_buffer.drain(..));
        self.output_buffer = output.to_vec();
        // Chain the output back into the input (absorb).
        self.input_buffer.extend_from_slice(&output);
    }
}

impl CanObserve<KoalaBear> for Blake3Challenger {
    fn observe(&mut self, value: KoalaBear) {
        self.output_buffer.clear();
        self.input_buffer.push(value);
    }
}

impl<const N: usize> CanObserve<[KoalaBear; N]> for Blake3Challenger {
    fn observe(&mut self, values: [KoalaBear; N]) {
        for v in values {
            self.observe(v);
        }
    }
}

impl CanSample<KoalaBear> for Blake3Challenger {
    fn sample(&mut self) -> KoalaBear {
        if self.output_buffer.is_empty() {
            self.flush();
        }
        self.output_buffer.pop().expect("output buffer should be non-empty")
    }
}

impl CanSampleBits<usize> for Blake3Challenger {
    fn sample_bits(&mut self, bits: usize) -> usize {
        let f: KoalaBear = self.sample();
        (f.as_canonical_u32() as usize) & ((1 << bits) - 1)
    }
}

impl FieldChallenger<KoalaBear> for Blake3Challenger {}

impl GrindingChallenger for Blake3Challenger {
    type Witness = KoalaBear;

    fn grind(&mut self, bits: usize) -> KoalaBear {
        let witness = (0..KoalaBear::ORDER_U64)
            .into_par_iter()
            .map(KoalaBear::from_canonical_u64)
            .find_any(|w| self.clone().check_witness(bits, *w))
            .expect("failed to find witness");
        assert!(self.check_witness(bits, witness));
        witness
    }
}

// ─── KoalaBearBlake3Config ──────────────────────────────────────────────────

#[derive(Clone, Serialize, Deserialize, Eq, PartialEq, Debug, Default)]
pub struct KoalaBearBlake3Config;

impl IopCtx for KoalaBearBlake3Config {
    type F = KoalaBear;
    type EF = BinomialExtensionField<KoalaBear, 4>;
    type Digest = [KoalaBear; BLAKE3_DIGEST_SIZE];
    type Challenger = Blake3Challenger;
    type Hasher = Blake3FieldHasher;
    type Compressor = Blake3Compressor;

    fn default_hasher_and_compressor() -> (Self::Hasher, Self::Compressor) {
        (Blake3FieldHasher, Blake3Compressor)
    }

    fn default_challenger() -> Self::Challenger {
        Blake3Challenger { input_buffer: vec![], output_buffer: vec![] }
    }
}
