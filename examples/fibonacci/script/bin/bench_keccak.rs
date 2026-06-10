use sp1_sdk::{utils, Elf, HashableKey, ProveRequest, Prover, ProverClient, ProvingKey, SP1Stdin};

const KECCAK_ELF_PATH: &str = "/sp1/examples/target/elf-compilation/riscv64im-succinct-zkvm-elf/release/keccak-program";

#[tokio::main]
async fn main() {
    utils::setup_logger();

    let args: Vec<String> = std::env::args().collect();
    let n: u32 = args.get(1).map(|s| s.parse().expect("n must be u32")).unwrap_or(200);
    let mode = args.get(2).map(|s| s.as_str().to_owned()).unwrap_or_else(|| "core".to_string());

    let elf_bytes = std::fs::read(KECCAK_ELF_PATH).expect("failed to read keccak ELF");
    let elf = Elf::from(elf_bytes);

    let mut stdin = SP1Stdin::new();
    stdin.write(&n);

    let client = ProverClient::from_env().await;
    let pk = client.setup(elf).await.unwrap();

    println!("program=keccak mode={} n={}", mode, n);

    let t0 = std::time::Instant::now();

    match mode.as_str() {
        "core" => {
            let proof = client.prove(&pk, stdin).core().await.unwrap();
            let elapsed = t0.elapsed();
            let bytes = bincode::serialize(&proof).unwrap();
            println!("proof_bytes={} ({:.1} KiB) elapsed={:.1}s", bytes.len(), bytes.len() as f64 / 1024.0, elapsed.as_secs_f64());
            client.verify(&proof, pk.verifying_key(), None).expect("verification failed");
        }
        "compressed" => {
            let proof = client.prove(&pk, stdin).compressed().await.unwrap();
            let elapsed = t0.elapsed();
            let bytes = bincode::serialize(&proof).unwrap();
            println!("proof_bytes={} ({:.1} KiB) elapsed={:.1}s", bytes.len(), bytes.len() as f64 / 1024.0, elapsed.as_secs_f64());
            client.verify(&proof, pk.verifying_key(), None).expect("verification failed");
        }
        _ => panic!("unknown mode: {} (supported: core, compressed)", mode),
    }

    println!("done");
}
