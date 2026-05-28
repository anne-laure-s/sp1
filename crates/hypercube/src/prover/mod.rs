//! Prover components.

mod cpu;
mod memory_permit;
mod permits;
mod shard;
mod simple;
mod trace;
mod zerocheck;

pub use cpu::*;
pub use memory_permit::*;
pub use permits::*;
pub use shard::*;
pub use simple::*;
use slop_dft::p3::Radix2DitParallel;
use slop_merkle_tree::BnProver;
use slop_stacked::StackedPcsProver;
use slop_whir::Prover as WhirProver;
use sp1_primitives::{SP1ExtensionField, SP1Field, SP1GlobalContext, SP1OuterGlobalContext};
pub use trace::*;
pub use zerocheck::*;

pub use slop_merkle_tree::Blake3KoalaBear16Prover as SP1MerkleTreeProver;

/// The CPU prover components for a jagged PCS prover in SP1.
pub type SP1InnerPcsProver = WhirProver<SP1GlobalContext, SP1MerkleTreeProver, Radix2DitParallel>;

/// The Jagged CPU prover components for the wrap step of recursion in SP1.
pub type SP1OuterPcsProver =
    StackedPcsProver<BnProver<SP1Field, SP1ExtensionField>, SP1OuterGlobalContext>;
