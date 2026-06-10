use sp1_sdk::{include_elf, utils, Elf, HashableKey, ProveRequest, Prover, ProverClient, ProvingKey, SP1Stdin};

const ELF: Elf = include_elf!("fibonacci-program");

#[tokio::main]
async fn main() {
    utils::setup_logger();

    let args: Vec<String> = std::env::args().collect();
    let n: u32 = args.get(1).map(|s| s.parse().expect("n must be u32")).unwrap_or(100000);
    let mode = args.get(2).map(|s| s.as_str().to_owned()).unwrap_or_else(|| "core".to_string());

    let mut stdin = SP1Stdin::new();
    stdin.write(&n);

    let client = ProverClient::from_env().await;
    let pk = client.setup(ELF).await.unwrap();

    println!("mode={} n={}", mode, n);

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
        "plonk" => {
            let proof = client.prove(&pk, stdin).plonk().await.unwrap();
            let elapsed = t0.elapsed();
            let raw = proof.bytes();
            let full = bincode::serialize(&proof).unwrap();
            println!("proof_bytes_raw={} ({:.1} B) proof_bytes_full={} ({:.1} KiB) elapsed={:.1}s",
                raw.len(), raw.len() as f64,
                full.len(), full.len() as f64 / 1024.0,
                elapsed.as_secs_f64());
            client.verify(&proof, pk.verifying_key(), None).expect("verification failed");
        }
        "groth16" => {
            let proof = client.prove(&pk, stdin).groth16().await.unwrap();
            let elapsed = t0.elapsed();
            let raw = proof.bytes();
            let full = bincode::serialize(&proof).unwrap();
            println!("vk={}", pk.verifying_key().bytes32());
            println!("proof_bytes_raw={} ({:.1} B) proof_bytes_full={} ({:.1} KiB) elapsed={:.1}s",
                raw.len(), raw.len() as f64,
                full.len(), full.len() as f64 / 1024.0,
                elapsed.as_secs_f64());
            client.verify(&proof, pk.verifying_key(), None).expect("verification failed");
        }
        _ => panic!("unknown mode: {}", mode),
    }

    println!("done");
}
