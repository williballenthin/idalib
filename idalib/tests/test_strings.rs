mod common;

use idalib::{IDB, StringType};

fn test_strings(idb: &IDB) {
    let strings: Vec<_> = idb.strings().iter().map(|(_, s)| s).collect();
    assert_eq!(
        strings,
        [
            "SampleMutex\0",
            "sample.dll\0",
            "Install\0",
            "ServiceMain\0",
            "KERNEL32.Sleep\0",
            "CloseHandle\0",
            "CreateMutexA\0",
            "Sleep\0",
            "KERNEL32.dll\0",
            "WS2_32.dll\0",
        ]
    );
}

fn test_string_literal_at(idb: &IDB) {
    let (ea, _) = idb
        .strings()
        .iter()
        .find(|(_, s)| s == "SampleMutex\0")
        .unwrap();
    assert_eq!(
        idb.string_literal_at(ea, StringType::C).as_deref(),
        Some("SampleMutex")
    );
    // not in a segment
    assert_eq!(idb.string_literal_at(0x1000, StringType::C), None);
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_strings(&idb);
    test_string_literal_at(&idb);
    Ok(())
}
