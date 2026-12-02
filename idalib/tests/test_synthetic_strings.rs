mod common;

use idalib::IDB;
use idalib::strings::SyntheticString;

const PROVIDER: u8 = 0x80;

// StringList reads the text of a string from the bytes of the database, and a synthetic string
// has none, so only its address is compared.
fn has_string_at(idb: &IDB, ea: u64) -> bool {
    let strings = idb.strings();
    strings.rebuild();
    strings.iter().any(|(address, _)| address == ea)
}

fn test_synthetic_strings(idb: &mut IDB) {
    idb.register_synthetic_string_provider(PROVIDER, "test")
        .unwrap();
    let string = SyntheticString {
        text: "built on the stack".to_owned(),
        ..Default::default()
    };
    idb.set_synthetic_strings(PROVIDER, 0x10001030, &[string])
        .unwrap();
    assert!(has_string_at(idb, 0x10001030));

    idb.forget_synthetic_strings(PROVIDER, 0x10001000..0x10002000);
    assert!(!has_string_at(idb, 0x10001030));
}

fn test_strings_that_do_not_fit(idb: &mut IDB) {
    let string = SyntheticString {
        text: "x".repeat(0x10000),
        ..Default::default()
    };
    assert!(
        idb.set_synthetic_strings(PROVIDER, 0x10001030, &[string])
            .is_err()
    );
}

fn main() -> anyhow::Result<()> {
    let mut idb = common::open(common::SAMPLE_DLL)?;
    test_synthetic_strings(&mut idb);
    test_strings_that_do_not_fit(&mut idb);
    Ok(())
}
