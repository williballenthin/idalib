mod common;

use idalib::IDB;

// tests/sample.dll imports three functions from KERNEL32 by name and two from WS2_32 by
// ordinal only (closesocket @3, socket @23).
fn test_imports(idb: &IDB) {
    let imports: Vec<_> = idb.imports().unwrap().collect();
    let actual: Vec<_> = imports
        .iter()
        .map(|i| (i.module(), i.name(), i.ordinal(), i.address()))
        .collect();
    let expected = [
        (Some("KERNEL32"), Some("CloseHandle"), 0, 0x100020FC),
        (Some("KERNEL32"), Some("CreateMutexA"), 0, 0x10002100),
        (Some("KERNEL32"), Some("Sleep"), 0, 0x10002104),
        (Some("WS2_32"), None, 3, 0x1000210C),
        (Some("WS2_32"), None, 23, 0x10002110),
    ];
    assert_eq!(actual, expected);
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_imports(&idb);
    Ok(())
}
