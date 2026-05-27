use sp1_sdk::prelude::*;
use sp1_sdk::ProverClient;

const ELF: Elf = include_elf!("keccak-program");

#[tokio::main]
async fn main() {
    // Generate proof.
    sp1_sdk::utils::setup_logger();

    let n = std::env::args().nth(1).unwrap_or_else(|| "200".to_string()).parse::<u32>().unwrap();
    let mut stdin = SP1Stdin::new();
    stdin.write(&n);
    let client = ProverClient::from_env().await;
    // Execute the program using the `ProverClient.execute` method, without generating a proof.
    // let (_, report) = client.execute(ELF, stdin.clone()).await.unwrap();
    // println!("executed program with {} cycles", report.total_instruction_count());

    let pk = client.setup(ELF).await.expect("setup failed");
    let proof = client.prove(&pk, stdin).core().await.expect("proving failed");

    let proof_bytes = bincode::serialize(&proof).unwrap().len();
    println!("proof size: {} bytes ({:.1} KiB)", proof_bytes, proof_bytes as f64 / 1024.0);

    // Verify proof.
    client.verify(&proof, pk.verifying_key(), None).expect("verification failed");

    // Test a round trip of proof serialization and deserialization.
    proof.save("proof-with-pis.bin").expect("saving proof failed");
    let deserialized_proof =
        SP1ProofWithPublicValues::load("proof-with-pis.bin").expect("loading proof failed");

    // Verify the deserialized proof.
    client.verify(&deserialized_proof, pk.verifying_key(), None).expect("verification failed");

    println!("successfully generated and verified proof for the program!")
}