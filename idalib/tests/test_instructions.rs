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

// 10001000  8B C1 8B 4C 24 04 8A 11  88 10 C2 04 00 90 90 90  ...L$...........

fn test_instruction_mnemonics() {
    const FILENAME: &str = "Practical Malware Analysis Lab 01-01.dll_";
    let dir = TempDir::new("idalib-rs-tests").unwrap();
    let dst = dir.path().join(FILENAME);
    let src = tests::get_test_file_path(FILENAME);
    std::fs::copy(&src, &dst).unwrap();

    let idb = IDB::open(dst).unwrap();

    const EXPECTED_MNEMONICS: &[(u64, &str); 5] = &[
        (0x10001000, "mov"),
        (0x10001002, "mov"),
        (0x10001006, "mov"),
        (0x10001008, "mov"),
        (0x1000100A, "retn"),
    ];

    for &(addr, expected_mnemonic) in EXPECTED_MNEMONICS {
        assert!(idb.flags_at(addr).is_code());

        let insn = idb.insn_at(addr).unwrap();
        assert_eq!(insn.mnemonic().as_deref(), Some(expected_mnemonic));
    }
}

fn test_print_operand() {
    const FILENAME: &str = "Practical Malware Analysis Lab 01-01.dll_";
    let dir = TempDir::new("idalib-rs-tests").unwrap();
    let dst = dir.path().join(FILENAME);
    let src = tests::get_test_file_path(FILENAME);
    std::fs::copy(&src, &dst).unwrap();

    let idb = IDB::open(dst).unwrap();

    const EXPECTED_OPERANDS: &[(u64, &[&str]); 5] = &[
        (0x10001000, &["eax", "ecx"]),
        (0x10001002, &["ecx", "[esp+arg_0]"]),
        (0x10001006, &["dl", "[ecx]"]),
        (0x10001008, &["[eax]", "dl"]),
        (0x1000100A, &["4"]),
    ];

    for &(addr, expected_operands) in EXPECTED_OPERANDS {
        assert!(idb.flags_at(addr).is_code());

        let insn = idb.insn_at(addr).unwrap();

        for (i, &expected_operand) in expected_operands.iter().enumerate() {
            let operand = insn.operand(i).expect("operand should exist");
            let operand_str = operand.to_string();
            let operand_clean = idalib::tag_remove(&operand_str);
            assert_eq!(expected_operand, operand_clean);
        }
    }
}

fn test_tag_remove() {
    let input_with_tags = "\x01\x03mov\x02\x03     eax, ecx";
    let expected_clean = "mov     eax, ecx";

    let cleaned = idalib::tag_remove(input_with_tags);
    assert_eq!(expected_clean, cleaned);

    let input_no_tags = "mov eax, ecx";
    let cleaned_no_tags = idalib::tag_remove(input_no_tags);
    assert_eq!(input_no_tags, cleaned_no_tags);

    let empty_input = "";
    let cleaned_empty = idalib::tag_remove(empty_input);
    assert_eq!(empty_input, cleaned_empty);
}

fn main() {
    test_instruction_mnemonics();
    test_print_operand();
    test_tag_remove();
}
