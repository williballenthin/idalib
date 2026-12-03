mod common;

use idalib::IDB;

// tests/sample.dll:
// .text:10001000 sub_10001000    proc near       ; not exported, so IDA gives it a dummy name
// .text:10001030 Install         proc near       ; exported
fn test_name_at(idb: &IDB) {
    assert_eq!(idb.name_at(0x10001030).as_deref(), Some("Install"));
    assert_eq!(idb.name_at(0x10001000).as_deref(), Some("sub_10001000"));
    assert_eq!(idb.name_at(0x10001002), None);
}

// The export name `Install` comes from the loader; IDA made the dummy name `sub_10001000`.
fn test_has_user_name(idb: &IDB) {
    assert!(idb.flags_at(0x10001030).has_user_name());
    assert!(!idb.flags_at(0x10001000).has_user_name());
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_name_at(&idb);
    test_has_user_name(&idb);
    Ok(())
}
