mod common;

use idalib::IDB;
use idalib::strings::SyntheticString;

const PROVIDER: u8 = 0x80;

fn get_strings_at(idb: &IDB, ea: u64) -> Vec<String> {
    let strings = idb.strings();
    strings.rebuild();
    strings
        .iter()
        .filter(|&(address, _)| address == ea)
        .map(|(_, text)| text)
        .collect()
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
    assert_eq!(get_strings_at(idb, 0x10001030), ["built on the stack"]);

    idb.forget_synthetic_strings(PROVIDER, 0x10001000..0x10002000);
    assert!(get_strings_at(idb, 0x10001030).is_empty());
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
