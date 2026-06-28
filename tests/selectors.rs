use keccak_selector::{keccak256, parse, parse_hex, selector, to_hex, SelectorError};

#[test]
fn empty_input_digest_is_pinned() {
    let digest = keccak256(b"");
    assert_eq!(
        to_hex(&digest),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
}

#[test]
fn known_selectors_match_mainnet() {
    assert_eq!(to_hex(&selector("transfer(address,uint256)").unwrap()), "a9059cbb");
    assert_eq!(to_hex(&selector("balanceOf(address)").unwrap()), "70a08231");
    assert_eq!(to_hex(&selector("approve(address,uint256)").unwrap()), "095ea7b3");
    assert_eq!(to_hex(&selector("totalSupply()").unwrap()), "18160ddd");
}

#[test]
fn canonical_form_keeps_argument_order() {
    let parsed = parse("transfer(address,uint256)").unwrap();
    assert_eq!(parsed.name, "transfer");
    assert_eq!(parsed.args, vec!["address".to_string(), "uint256".to_string()]);
    assert_eq!(parsed.canonical(), "transfer(address,uint256)");
}

#[test]
fn missing_parenthesis_is_reported() {
    assert_eq!(parse("transfer").unwrap_err(), SelectorError::MissingParenthesis);
}

#[test]
fn empty_signature_is_reported() {
    assert_eq!(parse("").unwrap_err(), SelectorError::EmptySignature);
}

#[test]
fn trailing_comma_is_rejected() {
    assert!(matches!(
        parse("transfer(address,)"),
        Err(SelectorError::InvalidType { .. })
    ));
}

#[test]
fn hex_decoding_accepts_prefix_and_case() {
    assert_eq!(parse_hex("0xA9059CBB").unwrap(), vec![0xa9, 0x05, 0x9c, 0xbb]);
    assert_eq!(parse_hex("a9059cbb").unwrap(), vec![0xa9, 0x05, 0x9c, 0xbb]);
}

#[test]
fn odd_hex_length_is_rejected() {
    assert!(matches!(parse_hex("0xabc"), Err(SelectorError::InvalidHex { .. })));
}
