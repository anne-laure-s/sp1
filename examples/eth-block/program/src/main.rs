#![no_main]
sp1_zkvm::entrypoint!(main);

use rsp_client_executor::{io::ClientExecutorInput, ClientExecutor, EthereumVariant};

pub fn main() {
    let input = sp1_zkvm::io::read_vec();
    let input = bincode::deserialize::<ClientExecutorInput>(&input).unwrap();
    let header = ClientExecutor
        .execute::<EthereumVariant>(input)
        .expect("failed to execute block");
    sp1_zkvm::io::commit(&header.hash_slow());
}
