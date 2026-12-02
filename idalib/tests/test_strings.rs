mod common;

use idalib::IDB;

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

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_strings(&idb);
    Ok(())
}
