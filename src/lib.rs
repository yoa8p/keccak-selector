//! Keccak-256 hashing and Solidity selector derivation.
//!
//! The crate ships the original Keccak padding used by Ethereum, so selectors
//! match the values produced by node tooling without pulling any dependency.

use std::fmt;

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

/// Problems reported while parsing a signature or a hex literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorError {
    EmptySignature,
    MissingParenthesis,
    UnbalancedParenthesis { position: usize },
    UnexpectedCharacter { position: usize, found: char },
    InvalidType { position: usize },
    InvalidHex { position: usize },
}

impl fmt::Display for SelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SelectorError::EmptySignature => write!(f, "signature is empty"),
            SelectorError::MissingParenthesis => write!(f, "signature has no opening parenthesis"),
            SelectorError::UnbalancedParenthesis { position } => {
                write!(f, "unbalanced parenthesis at byte {position}")
            }
            SelectorError::UnexpectedCharacter { position, found } => {
                write!(f, "unexpected character {found:?} at byte {position}")
            }
            SelectorError::InvalidType { position } => {
                write!(f, "argument type at byte {position} is not valid")
            }
            SelectorError::InvalidHex { position } => {
                write!(f, "invalid hex digit at byte {position}")
            }
        }
    }
}

impl std::error::Error for SelectorError {}

/// A signature split into its name and its argument types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub name: String,
    pub args: Vec<String>,
}

impl Signature {
    /// Rebuild the canonical form used for hashing.
    pub fn canonical(&self) -> String {
        format!("{}({})", self.name, self.args.join(","))
    }
}

/// Parse `name(type,type,...)` without expanding type aliases.
pub fn parse(signature: &str) -> Result<Signature, SelectorError> {
    if signature.is_empty() {
        return Err(SelectorError::EmptySignature);
    }
    let open = signature.find('(').ok_or(SelectorError::MissingParenthesis)?;
    if !signature.ends_with(')') {
        return Err(SelectorError::UnbalancedParenthesis { position: open });
    }
    let name = &signature[..open];
    if name.is_empty() {
        return Err(SelectorError::EmptySignature);
    }
    for (position, ch) in name.char_indices() {
        if !(ch.is_ascii_alphanumeric() || ch == '_') {
            return Err(SelectorError::UnexpectedCharacter { position, found: ch });
        }
    }
    let inner = &signature[open + 1..signature.len() - 1];
    if let Some(offset) = inner.find(|c| c == '(' || c == ')') {
        return Err(SelectorError::UnbalancedParenthesis { position: open + 1 + offset });
    }

    let mut args = Vec::new();
    if !inner.is_empty() {
        let mut start = 0;
        for (offset, ch) in inner.char_indices() {
            if ch == ',' {
                args.push(check_type(&inner[start..offset], open + 1 + start)?);
                start = offset + 1;
            } else if !(ch.is_ascii_alphanumeric() || ch == '[' || ch == ']') {
                return Err(SelectorError::UnexpectedCharacter {
                    position: open + 1 + offset,
                    found: ch,
                });
            }
        }
        args.push(check_type(&inner[start..], open + 1 + start)?);
    }

    Ok(Signature { name: name.to_string(), args })
}

fn check_type(raw: &str, position: usize) -> Result<String, SelectorError> {
    match raw.as_bytes().first() {
        Some(byte) if byte.is_ascii_alphabetic() => Ok(raw.to_string()),
        _ => Err(SelectorError::InvalidType { position }),
    }
}

/// Compute the four-byte selector for a signature.
pub fn selector(signature: &str) -> Result<[u8; 4], SelectorError> {
    let parsed = parse(signature)?;
    let digest = keccak256(parsed.canonical().as_bytes());
    let mut out = [0u8; 4];
    out.copy_from_slice(&digest[..4]);
    Ok(out)
}

/// Lowercase hex encoding without a `0x` prefix.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Decode a hex string, accepting an optional lowercase `0x` prefix.
pub fn parse_hex(text: &str) -> Result<Vec<u8>, SelectorError> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    let raw = digits.as_bytes();
    if raw.len() % 2 != 0 {
        return Err(SelectorError::InvalidHex { position: raw.len() });
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let mut index = 0;
    while index < raw.len() {
        let high = hex_digit(raw[index]).ok_or(SelectorError::InvalidHex { position: index })?;
        let low = hex_digit(raw[index + 1]).ok_or(SelectorError::InvalidHex { position: index + 1 })?;
        out.push(high << 4 | low);
        index += 2;
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
