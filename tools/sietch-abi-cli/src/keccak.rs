use tiny_keccak::{Hasher, Keccak};

pub fn keccak256_hex(input: &str) -> String {
    let mut hasher = Keccak::v256();
    let mut output = [0u8; 32];
    hasher.update(input.as_bytes());
    hasher.finalize(&mut output);
    hex_encode(&output)
}

pub fn selector_hex(signature: &str) -> String {
    let full = keccak256_hex(signature);
    full[..8].to_owned()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write;
        write!(acc, "{b:02x}").unwrap();
        acc
    })
}
