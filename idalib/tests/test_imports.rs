mod common;

use idalib::IDB;

fn test_import_enumeration(idb: &IDB) {
    let expected = [
        (Some("KERNEL32"), Some("Sleep"), 0, 0x10002000),
        (Some("KERNEL32"), Some("CreateProcessA"), 0, 0x10002004),
        (Some("KERNEL32"), Some("CreateMutexA"), 0, 0x10002008),
        (Some("KERNEL32"), Some("OpenMutexA"), 0, 0x1000200c),
        (Some("KERNEL32"), Some("CloseHandle"), 0, 0x10002010),
        (Some("WS2_32"), None, 3, 0x1000204c),
        (Some("WS2_32"), None, 4, 0x1000203c),
        (Some("WS2_32"), None, 9, 0x10002054),
        (Some("WS2_32"), None, 11, 0x10002038),
        (Some("WS2_32"), None, 16, 0x10002048),
        (Some("WS2_32"), None, 19, 0x10002040),
        (Some("WS2_32"), None, 22, 0x10002044),
        (Some("WS2_32"), None, 23, 0x10002030),
        (Some("WS2_32"), None, 115, 0x10002034),
        (Some("WS2_32"), None, 116, 0x10002050),
        (Some("MSVCRT"), Some("_adjust_fdiv"), 0, 0x10002018),
        (Some("MSVCRT"), Some("malloc"), 0, 0x1000201c),
        (Some("MSVCRT"), Some("_initterm"), 0, 0x10002020),
        (Some("MSVCRT"), Some("free"), 0, 0x10002024),
        (Some("MSVCRT"), Some("strncmp"), 0, 0x10002028),
    ];

    let imports: Vec<_> = idb.imports().unwrap().collect();
    let actual: Vec<_> = imports
        .iter()
        .map(|i| (i.module(), i.name(), i.ordinal(), i.address()))
        .collect();
    assert_eq!(actual, expected);
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::PMA_LAB_01_01)?;
    test_import_enumeration(&idb);
    Ok(())
}
