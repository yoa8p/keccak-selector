//! Keccak-256 hashing used to derive Solidity selectors.
//!
//! The crate implements the original Keccak padding that Ethereum uses, so
//! digests match the values produced by node tooling without any dependency.

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const ROTATION: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

const RATE: usize = 136;

/// Apply the Keccak-f[1600] permutation to a lane array in place.
pub fn keccak_f1600(state: &mut [u64; 25]) {
    for round in 0..24 {
        let mut columns = [0u64; 5];
        for x in 0..5 {
            columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let delta = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= delta;
            }
        }

        let mut lanes = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let source = x + 5 * y;
                let target = y + 5 * ((2 * x + 3 * y) % 5);
                lanes[target] = state[source].rotate_left(ROTATION[source]);
            }
        }

        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] =
                    lanes[x + 5 * y] ^ (!lanes[(x + 1) % 5 + 5 * y] & lanes[(x + 2) % 5 + 5 * y]);
            }
        }

        state[0] ^= ROUND_CONSTANTS[round];
    }
}

fn absorb(state: &mut [u64; 25], block: &[u8; RATE]) {
    for lane in 0..RATE / 8 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&block[lane * 8..lane * 8 + 8]);
        state[lane] ^= u64::from_le_bytes(bytes);
    }
    keccak_f1600(state);
}

/// Hash arbitrary bytes with Keccak-256 (Ethereum padding, not SHA3-256).
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut offset = 0;
    while offset + RATE <= input.len() {
        let mut block = [0u8; RATE];
        block.copy_from_slice(&input[offset..offset + RATE]);
        absorb(&mut state, &block);
        offset += RATE;
    }

    let mut tail = [0u8; RATE];
    let rest = input.len() - offset;
    tail[..rest].copy_from_slice(&input[offset..]);
    tail[rest] ^= 0x01;
    tail[RATE - 1] ^= 0x80;
    absorb(&mut state, &tail);

    let mut digest = [0u8; 32];
    for lane in 0..4 {
        digest[lane * 8..lane * 8 + 8].copy_from_slice(&state[lane].to_le_bytes());
    }
    digest
}

/// Lowercase hex encoding without a `0x` prefix.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
