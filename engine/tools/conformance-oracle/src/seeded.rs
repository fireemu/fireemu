//! Reproduce the reference signer's deterministic key generation without serializing private components.
use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};
use rsa::{traits::PublicKeyParts, RsaPrivateKey};
use std::io::{self, BufRead};

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    for line in io::stdin().lock().lines() {
        let seed = line?.parse::<u64>()?;
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let mut probe = rng.clone();
        let mut blocks = [0u8; 256];
        probe.fill_bytes(&mut blocks[..128]);
        probe.set_word_pos(u32::MAX as u128 * 16);
        probe.fill_bytes(&mut blocks[128..]);
        let key = RsaPrivateKey::new(&mut rng, 2048)?;
        for byte in blocks.iter().chain(key.n().to_bytes_be().iter()) {
            print!("{byte:02x}");
        }
        println!();
    }
    Ok(())
}
