mod common;

use idalib::IDB;

// tests/sample.dll, built from tests/sample_dll.c:
//
// .text:10001000 89 C8                   mov     eax, ecx
// .text:10001002 8B 4C 24 04             mov     ecx, [esp+arg_0]
// .text:10001006 8A 11                   mov     dl, [ecx]
// .text:10001008 88 10                   mov     [eax], dl
// .text:1000100A C2 04 00                retn    4

fn test_instruction_mnemonics(idb: &IDB) {
    let expected = [
        (0x10001000, "mov"),
        (0x10001002, "mov"),
        (0x10001006, "mov"),
        (0x10001008, "mov"),
        (0x1000100A, "retn"),
    ];

    for (ea, mnemonic) in expected {
        assert!(idb.flags_at(ea).is_code());
        let insn = idb.insn_at(ea).unwrap();
        assert_eq!(insn.mnemonic().as_deref(), Some(mnemonic), "at {ea:#x}");
    }
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_instruction_mnemonics(&idb);
    Ok(())
}
