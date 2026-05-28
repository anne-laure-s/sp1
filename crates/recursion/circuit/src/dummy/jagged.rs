use slop_algebra::AbstractField;
use slop_alloc::{CpuBackend, GLOBAL_CPU_BACKEND};
use slop_commit::Rounds;
use slop_jagged::{JaggedPcsProof, JaggedSumcheckEvalProof};
use slop_merkle_tree::{MerkleTreeOpeningAndProof, MerkleTreeTcsProof};
use slop_tensor::Tensor;
use slop_whir::WhirProof;
use sp1_hypercube::{log2_ceil_usize, SP1PcsProofInner, NUM_SP1_COMMITMENTS};
use sp1_primitives::{SP1Field, SP1GlobalContext};
use sp1_recursion_executor::DIGEST_SIZE;

use crate::machine::InnerChallenge;

use super::sumcheck::dummy_sumcheck_proof;

pub fn dummy_hash() -> [SP1Field; DIGEST_SIZE] {
    [SP1Field::zero(); DIGEST_SIZE]
}

pub fn dummy_query_proof(
    log_max_height: usize,
    log_blowup: usize,
    num_queries: usize,
) -> Vec<MerkleTreeOpeningAndProof<SP1GlobalContext>> {
    (0..log_max_height)
        .map(|i| {
            let openings = Tensor::<SP1Field, _>::zeros_in([num_queries, 4 * 2], CpuBackend);
            let proof = Tensor::<[SP1Field; DIGEST_SIZE], _>::zeros_in(
                [num_queries, log_max_height - i + log_blowup - 1],
                CpuBackend,
            );

            MerkleTreeOpeningAndProof {
                values: openings,
                proof: MerkleTreeTcsProof {
                    paths: proof,
                    merkle_root: dummy_hash(),
                    log_tensor_height: log_max_height - i + log_blowup - 1,
                    width: 4 * 2,
                },
            }
        })
        .collect::<Vec<_>>()
}

/// Make a dummy PCS proof for a given proof shape. Used to generate vkey information for fixed
/// proof shapes.
///
/// The parameter `batch_shapes` contains (width, height) data for each matrix in each batch.
/// Note: most parameters are kept for call-site compatibility but are ignored now that we use WHIR.
#[allow(unused_variables)]
pub fn dummy_pcs_proof(
    fri_queries: usize,
    max_log_row_count: usize,
    log_stacking_height_multiples: &[usize],
    log_stacking_height: usize,
    log_blowup: usize,
    column_counts_and_added_cols: Rounds<(Vec<usize>, usize)>,
) -> JaggedPcsProof<SP1GlobalContext, SP1PcsProofInner> {
    let (column_counts, added_cols): (Rounds<Vec<usize>>, Vec<usize>) =
        column_counts_and_added_cols.into_iter().unzip();

    let total_trace = log2_ceil_usize(
        log_stacking_height_multiples.iter().sum::<usize>() * (1 << log_stacking_height),
    );
    let total_num_variables = total_trace;

    let partial_sumcheck_proof = dummy_sumcheck_proof(total_trace, 2);
    let eval_sumcheck_proof = dummy_sumcheck_proof(2 * (total_num_variables + 1), 2);
    let jagged_eval_proof = JaggedSumcheckEvalProof { partial_sumcheck_proof: eval_sumcheck_proof };

    let dummy_merkle_opening = MerkleTreeOpeningAndProof::<SP1GlobalContext> {
        values: Tensor::<SP1Field, CpuBackend>::zeros_in([0, 0], GLOBAL_CPU_BACKEND),
        proof: MerkleTreeTcsProof {
            merkle_root: dummy_hash(),
            log_tensor_height: 0,
            width: 0,
            paths: Tensor::<[SP1Field; DIGEST_SIZE], CpuBackend>::zeros_in(
                [0, 0],
                GLOBAL_CPU_BACKEND,
            ),
        },
    };

    let whir_proof = WhirProof::<SP1GlobalContext> {
        initial_sumcheck_polynomials: vec![],
        initial_merkle_proof: Rounds::default(),
        commitments: vec![],
        merkle_proofs: vec![],
        query_proofs_of_work: vec![],
        sumcheck_polynomials: vec![],
        final_polynomial: vec![],
        final_merkle_opening_and_proof: dummy_merkle_opening,
        final_sumcheck_polynomials: vec![],
        final_pow: SP1Field::zero(),
    };

    let new_column_counts: Rounds<Vec<usize>> = column_counts
        .into_iter()
        .zip(added_cols.iter())
        .map(|(x, &added)| {
            // Commit paths always reserve at least one padding column.
            let added = added.max(1);
            x.into_iter().chain([added - 1, 1]).collect()
        })
        .collect();

    let row_counts_and_column_counts: Rounds<Vec<(usize, usize)>> = new_column_counts
        .clone()
        .into_iter()
        .map(|cc| cc.iter().map(|&c| (0, c)).collect())
        .collect();

    JaggedPcsProof {
        pcs_proof: whir_proof,
        jagged_eval_proof,
        sumcheck_proof: partial_sumcheck_proof,
        merkle_tree_commitments: vec![dummy_hash(); NUM_SP1_COMMITMENTS].into_iter().collect(),
        row_counts_and_column_counts,
        expected_eval: InnerChallenge::zero(),
        max_log_row_count,
        log_m: total_trace,
    }
}

#[cfg(test)]
mod tests {
    use slop_commit::Rounds;
    use sp1_primitives::SP1Field;

    use crate::dummy::jagged::dummy_pcs_proof;

    #[test]
    fn test_dummy_jagged_proof_compiles() {
        // Smoke test: verify that dummy_pcs_proof constructs without panicking.
        let column_counts_and_added_cols: Rounds<(Vec<usize>, usize)> =
            vec![(vec![128, 45, 32], 1_usize), (vec![512], 1_usize)].into_iter().collect();
        let _proof = dummy_pcs_proof(94, 9, &[1, 1], 10, 1, column_counts_and_added_cols);
    }
}
