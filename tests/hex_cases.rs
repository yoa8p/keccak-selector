use keccak_selector::{parse_hex, to_hex, SelectorError};

#[test]
fn prefix_is_optional() {
    assert_eq!(parse_hex("deadbeef").unwrap(), parse_hex("0xdeadbeef").unwrap());
}

#[test]
fn roundtrip_is_stable() {
    let bytes = parse_hex("0x095ea7b3").unwrap();
    assert_eq!(to_hex(&bytes), "095ea7b3");
}

#[test]
fn empty_hex_decodes_to_nothing() {
    assert!(parse_hex("0x").unwrap().is_empty());
}

#[test]
fn non_hex_character_reports_position() {
    assert_eq!(
        parse_hex("0x0g").unwrap_err(),
        SelectorError::InvalidHex { position: 1 }
    );
}
