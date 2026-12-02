use tempdir::TempDir;

use idalib::idb::IDBOpenOptions;
#[path = "../src/tests.rs"]
mod tests;

fn test_arg_disable_auto_analysis() {
    const FILENAME: &str = "Practical Malware Analysis Lab 01-01.dll_";
    let dir = TempDir::new("idalib-rs-tests").unwrap();
    let dst = dir.path().join(FILENAME);
    let src = tests::get_test_file_path(FILENAME);
    std::fs::copy(&src, &dst).unwrap();

    let idb = IDBOpenOptions::new()
        .arg("-a")
        .auto_analyse(false)
        .open(&dst)
        .unwrap();

    // the loader creates the entry point function (0x100012fa) without analysis
    assert!(idb.function_at(0x100012fa).is_some());
    assert!(
        idb.function_at(0x10001000).is_none(),
        "with -a (disable auto-analysis), sub_10001000 should not be recognized"
    );
}

fn test_default_options_match_open() {
    const FILENAME: &str = "Practical Malware Analysis Lab 01-01.dll_";
    let dir = TempDir::new("idalib-rs-tests").unwrap();
    let dst = dir.path().join(FILENAME);
    let src = tests::get_test_file_path(FILENAME);
    std::fs::copy(&src, &dst).unwrap();

    let idb = IDBOpenOptions::new().open(&dst).unwrap();

    assert!(
        idb.function_at(0x10001000).is_some(),
        "default options should recognize sub_10001000"
    );
}

fn main() {
    test_arg_disable_auto_analysis();
    test_default_options_match_open();
}
