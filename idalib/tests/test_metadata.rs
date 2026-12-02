use tempdir::TempDir;

use idalib::idb::IDB;
#[path = "../src/tests.rs"]
mod tests;

fn test_imagebase() {
    const FILENAME: &str = "Practical Malware Analysis Lab 01-01.dll_";
    let dir = TempDir::new("idalib-rs-tests").unwrap();
    let dst = dir.path().join(FILENAME);
    let src = tests::get_test_file_path(FILENAME);
    std::fs::copy(&src, &dst).unwrap();

    let idb = IDB::open(dst).unwrap();

    let imagebase = idb.image_base();
    assert_eq!(
        imagebase, 0x10000000,
        "Expected imagebase 0x10000000, got 0x{:x}",
        imagebase
    );
}

fn test_ostype() {
    const FILENAME: &str = "Practical Malware Analysis Lab 01-01.dll_";
    let dir = TempDir::new("idalib-rs-tests").unwrap();
    let dst = dir.path().join(FILENAME);
    let src = tests::get_test_file_path(FILENAME);
    std::fs::copy(&src, &dst).unwrap();

    let idb = IDB::open(dst).unwrap();

    let ostype = idb.meta().ostype();
    assert!(ostype.is_some(), "OSType should be recognized for test binary");
}

fn main() {
    test_imagebase();
    test_ostype();
}
