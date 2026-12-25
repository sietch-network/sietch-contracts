import { keccak_256, shake256 as shake } from "@noble/hashes/sha3.js";

// Ethereum's Keccak-256 (padding 0x01), not SHA3-256.
export function keccak256(data: Uint8Array): Uint8Array {
  return keccak_256(data);
}

export function shake256(data: Uint8Array, outputLength: number): Uint8Array {
  return shake(data, { dkLen: outputLength });
}
