mod common;

use idalib::IDB;

// .data:10026038 ; CHAR Name[]
// .data:10026038 Name            db 'SADFHUHF',0         ; DATA XREF: DllMain(x,x,x)+38↑o
// .data:10026038                                         ; DllMain(x,x,x)+57↑o

fn test_get_strings(idb: &IDB) {
    let strings: Vec<_> = idb.strings().iter().map(|(_, s)| s).collect();
    assert_eq!(
        strings,
        vec![
            "CloseHandle\0",
            "Sleep\0",
            "CreateProcessA\0",
            "CreateMutexA\0",
            "OpenMutexA\0",
            "KERNEL32.dll\0",
            "WS2_32.dll\0",
            "strncmp\0",
            "MSVCRT.dll\0",
            "_initterm\0",
            "malloc\0",
            "_adjust_fdiv\0",
            "sleep\0",
            "hello\0",
            "127.26.152.13\0",
            "SADFHUHF\0"
        ]
    );
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::PMA_LAB_01_01)?;
    test_get_strings(&idb);
    Ok(())
}
