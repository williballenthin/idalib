use tempdir::TempDir;

use idalib::idb::IDB;
use idalib::insn::X86SegmentRegister;

#[path = "../src/tests.rs"]
mod tests;

// bind as `let (_dir, idb)`: later bindings drop first, so the database
// closes before its directory is removed
fn open(filename: &str) -> (TempDir, IDB) {
    let dir = TempDir::new("idalib-rs-tests").unwrap();
    let dst = dir.path().join(filename);
    std::fs::copy(tests::get_test_file_path(filename), &dst).unwrap();
    let idb = IDB::open(dst).unwrap();
    (dir, idb)
}

// .text:00401117 64 A1 30 00 00 00    mov     eax, large fs:30h
// .text:0040111D 8A 58 02             mov     bl, [eax+2]
// .text:00401139 3E 8B 40 10          mov     eax, ds:[eax+10h]
fn test_x86_segment_prefix() {
    let (_dir, idb) = open("Practical Malware Analysis Lab 16-01.exe_");

    let insn = idb.insn_at(0x401117).unwrap();
    assert_eq!(idb.x86_segment_prefix(&insn), Some(X86SegmentRegister::Fs));

    let insn = idb.insn_at(0x40111D).unwrap();
    assert_eq!(idb.x86_segment_prefix(&insn), None);

    let insn = idb.insn_at(0x401139).unwrap();
    assert_eq!(idb.x86_segment_prefix(&insn), Some(X86SegmentRegister::Ds));
}

// .text:10001000 8B C1                mov     eax, ecx
// .text:10001002 8B 4C 24 04          mov     ecx, [esp+arg_0]
fn test_x86_no_segment_prefix() {
    let (_dir, idb) = open("Practical Malware Analysis Lab 01-01.dll_");

    for ea in [0x10001000, 0x10001002] {
        let insn = idb.insn_at(ea).unwrap();
        assert_eq!(idb.x86_segment_prefix(&insn), None, "at {ea:#x}");
    }
}

fn main() {
    test_x86_segment_prefix();
    test_x86_no_segment_prefix();
}
