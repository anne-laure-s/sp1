#![no_main]
sp1_zkvm::entrypoint!(main);

use sp1_zkvm::syscalls::syscall_keccak_permute;

pub fn main() {
    let n = sp1_zkvm::io::read::<u32>();
    for _ in 0..n {
        let mut state = [1u64; 25];
        syscall_keccak_permute(&mut state);
        println!("{:?}", state);
    }
}
