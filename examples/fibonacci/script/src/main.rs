use sp1_sdk::prelude::*;
use sp1_sdk::ProverClient;

/// The ELF we want to execute inside the zkVM.
const ELF: Elf = include_elf!("fibonacci-program");

#[tokio::main]
async fn main() {
    // Setup logging.
    sp1_sdk::utils::setup_logger();

    // Create an input stream and write '700000' to it.
    let n = std::env::args().nth(1).unwrap_or_else(|| "200000".to_string()).parse::<u32>().unwrap();

    // The input stream that the program will read from using `sp1_zkvm::io::read`. Note that the
    // types of the elements in the input stream must match the types being read in the program.
    let mut stdin = SP1Stdin::new();
    stdin.write(&n);

    // Create a `ProverClient` method.
    let client = ProverClient::from_env().await;

    // Execute the program using the `ProverClient.execute` method, without generating a proof.
    // let (_, report) = client.execute(ELF, stdin.clone()).await.unwrap();
    // println!("executed program with {} cycles", report.total_instruction_count());

    // println!("Report {:?}", report);

    // Generate the proof for the given program and input.
    let pk = client.setup(ELF).await.unwrap();
    let mut proof = client.prove(&pk, stdin.clone()).core().await.unwrap();

    println!("generated proof");
                                                                                                                     
    let proof_bytes = bincode::serialize(&proof).unwrap().len();                                              
    println!("proof size: {} bytes ({:.1} KiB)", proof_bytes, proof_bytes as f64 / 1024.0);                          
                                                                                              

    // Read and verify the output.
    //
    // Note that this output is read from values committed to in the program using
    // `sp1_zkvm::io::commit`.
    let _ = proof.public_values.read::<u32>();
    let a = proof.public_values.read::<u32>();
    let b = proof.public_values.read::<u32>();

    println!("a: {}", a);
    println!("b: {}", b);

    // Verify proof and public values
    client.verify(&proof, pk.verifying_key(), None).expect("verification failed");

    // // Test a round trip of proof serialization and deserialization.
    // proof.save("proof-with-pis.bin").expect("saving proof failed");
    // let deserialized_proof =
    //     SP1ProofWithPublicValues::load("proof-with-pis.bin").expect("loading proof failed");

    // // Verify the deserialized proof.
    // client.verify(&deserialized_proof, pk.verifying_key()).expect("verification failed");
 
    println!("successfully generated and verified proof for the program!")
}

// generated proof
// a: 4208
// b: 6278