# keccak-selector

A small Rust tool that turns a Solidity function signature into the four-byte
selector used in calldata. Keccak-256 is implemented inside the crate, so the
binary runs offline with no dependencies.

## Quick start

```sh
cargo run --quiet -- 'transfer(address,uint256)'
# 0xa9059cbb
```

## Flags

| Flag | Value | What it does |
| --- | --- | --- |
| `-f`, `--full` | none | print all 32 digest bytes instead of the first four |
| `-j`, `--json` | none | print a single JSON object |
| `-c`, `--check` | hex | compare the result with a 4- or 32-byte value |
| `-h`, `--help` | none | print usage |
| `-V`, `--version` | none | print the crate version |

Exit codes: `0` when the selector was computed and any `--check` value matched,
`1` when the check value did not match, `2` for usage or parse errors.

## Examples

```text
$ keccak-selector 'balanceOf(address)'
0x70a08231

$ keccak-selector 'approve(address,uint256)' --json
{"signature":"approve(address,uint256)","canonical":"approve(address,uint256)","bytes":4,"value":"0x095ea7b3"}

$ keccak-selector 'transfer(address,uint256)' --check 0xdeadbeef
mismatch: expected deadbeef, got a9059cbb
$ echo $?
1
```

## Signature rules

- The function name may contain ASCII letters, digits and underscores.
- Argument types are hashed exactly as written, so `uint` and `uint256` give
  different selectors. Write the canonical type you use in the contract.
- Whitespace, tuples and nested parentheses are rejected with an error that
  points at the offending byte.

## Layout

- `src/lib.rs` holds the permutation, the parser and the selector helper.
- `src/main.rs` is the argument parser and the output formatting.
- `tests/selectors.rs` pins known selectors and the error variants.

## Tests

```sh
cargo test
```

Source: https://github.com/yoa8p/keccak-selector
