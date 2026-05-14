use sp1_sdk::{include_elf, Elf, Prover, ProverClient, ProveRequest, ProvingKey, SP1Stdin};
use std::time::Instant;

const ELF: Elf = include_elf!("eth-block-program");

#[tokio::main]
async fn main() {
    sp1_sdk::utils::setup_logger();

    let args: Vec<String> = std::env::args().collect();
    let input_path = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("../../rsp/script/input/1/21740137.bin");
    let output_path = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("../../../../bench/results/sp1.json");

    let exec_only = std::env::var("BENCH_EXEC_ONLY").as_deref() == Ok("1");

    let block_data = std::fs::read(input_path)
        .unwrap_or_else(|_| panic!("Cannot read block input from {input_path}"));

    let client = ProverClient::from_env().await;

    let mut stdin = SP1Stdin::new();
    stdin.write_vec(block_data.clone());

    if exec_only {
        let t = Instant::now();
        let (_, report) = client.execute(ELF, stdin).await.unwrap();
        let execution_ms = t.elapsed().as_millis() as u64;
        let cycle_count = report.total_instruction_count();
        let syscall_count = report.total_syscall_count();

        // Top-10 opcodes by count
        let mut opcodes: Vec<(String, u64)> = report
            .opcode_counts
            .iter()
            .filter_map(|(op, c)| if *c > 0 { Some((format!("{op:?}"), *c)) } else { None })
            .collect();
        opcodes.sort_by(|a, b| b.1.cmp(&a.1));
        opcodes.truncate(10);

        // Top-5 syscalls by count
        let mut syscalls: Vec<(String, u64)> = report
            .syscall_counts
            .iter()
            .filter_map(|(sc, c)| if *c > 0 { Some((format!("{sc:?}"), *c)) } else { None })
            .collect();
        syscalls.sort_by(|a, b| b.1.cmp(&a.1));
        syscalls.truncate(5);

        println!("SP1 execution: {cycle_count} cycles in {execution_ms}ms");

        let result = serde_json::json!({
            "zkvm": "sp1",
            "version": "6.1.0",
            "input": input_path,
            "bench_mode": "exec-only",
            "execution_ms": execution_ms,
            "cycle_count": cycle_count,
            "syscall_count": syscall_count,
            "top_opcodes": opcodes,
            "top_syscalls": syscalls,
            "cycle_tracker": report.cycle_tracker,
        });

        let output = serde_json::to_string_pretty(&result).unwrap();
        println!("{output}");
        if let Some(parent) = std::path::Path::new(output_path).parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(output_path, &output).unwrap();
        return;
    }

    // Key generation
    let t = Instant::now();
    let pk = client.setup(ELF).await.unwrap();
    let setup_ms = t.elapsed().as_millis() as u64;

    // Execution only (trace generation, no proof)
    let t = Instant::now();
    let (_, report) = client.execute(ELF, stdin.clone()).await.unwrap();
    let execution_ms = t.elapsed().as_millis() as u64;
    let cycle_count = report.total_instruction_count();
    println!("SP1 execution: {cycle_count} cycles in {execution_ms}ms");

    // Core proof
    let t = Instant::now();
    let proof = client.prove(&pk, stdin).core().await.unwrap();
    let proving_ms = t.elapsed().as_millis() as u64;

    // Verification
    let t = Instant::now();
    client
        .verify(&proof, pk.verifying_key(), None)
        .expect("verification failed");
    let verification_ms = t.elapsed().as_millis() as u64;

    let proof_size_bytes = bincode::serialize(&proof).unwrap().len();

    let result = serde_json::json!({
        "zkvm": "sp1",
        "version": "6.1.0",
        "input": input_path,
        "proof_mode": "core",
        "setup_ms": setup_ms,
        "execution_ms": execution_ms,
        "proving_ms": proving_ms,
        "verification_ms": verification_ms,
        "proof_size_bytes": proof_size_bytes,
        "cycle_count": cycle_count,
        "cycle_tracker": report.cycle_tracker,
    });

    let output = serde_json::to_string_pretty(&result).unwrap();
    println!("{output}");
    if let Some(parent) = std::path::Path::new(output_path).parent() {
        std::fs::create_dir_all(parent).ok();
    }
    std::fs::write(output_path, &output).unwrap();
}
