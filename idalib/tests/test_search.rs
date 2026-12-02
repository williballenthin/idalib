use tempdir::TempDir;

use idalib::idb::IDB;
#[path = "../src/tests.rs"]
mod tests;

// .text:10001000                         sub_10001000 proc near
// .text:10001000                         arg_0= dword ptr  4
// .text:10001000
// .text:10001000 8B C1                   mov     eax, ecx
// .text:10001002 8B 4C 24 04             mov     ecx, [esp+arg_0]
// .text:10001006 8A 11                   mov     dl, [ecx]
// .text:10001008 88 10                   mov     [eax], dl
// .text:1000100A C2 04 00                retn    4
//
// 10001000  8B C1 8B 4C 24 04 8A 11  88 10 C2 04 00 90 90 90  ...L$...........
// 10001010  B8 F8 11 00 00 E8 06 02  00 00 8B 84 24 00 12 00  ............$...
// 10001020  00 53 55 56 83 F8 01 57  0F 85 BA 01 00 00 A0 54  .SUV...W.......T

fn test_find_text() {
    const FILENAME: &str = "Practical Malware Analysis Lab 01-01.dll_";
    let dir = TempDir::new("idalib-rs-tests").unwrap();
    let dst = dir.path().join(FILENAME);
    let src = tests::get_test_file_path(FILENAME);
    std::fs::copy(&src, &dst).unwrap();

    let idb = IDB::open(dst).unwrap();

    assert_eq!(idb.find_text(0x10001000, "mov"), Some(0x10001000));
    assert_eq!(idb.find_text(0x10001000, "eax"), Some(0x10001000));
    assert_eq!(idb.find_text(0x10001000, "foo"), None);
}

fn test_find_imm() {
    const FILENAME: &str = "Practical Malware Analysis Lab 01-01.dll_";
    let dir = TempDir::new("idalib-rs-tests").unwrap();
    let dst = dir.path().join(FILENAME);
    let src = tests::get_test_file_path(FILENAME);
    std::fs::copy(&src, &dst).unwrap();

    let idb = IDB::open(dst).unwrap();

    assert_eq!(idb.find_imm(0x10001000, 0x4), Some(0x10001002));
    assert_eq!(idb.find_imm(0x10001000, 0x99999), None);
}

fn main() {
    test_find_text();
    test_find_imm();
}
