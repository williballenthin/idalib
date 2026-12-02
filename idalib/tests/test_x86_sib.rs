mod common;

use idalib::IDB;

// tests/sample.dll:
// .text:10001000 89 C8                   mov     eax, ecx
// .text:10001002 8B 4C 24 04             mov     ecx, [esp+arg_0]
// .text:10001006 8A 11                   mov     dl, [ecx]
// .text:10001016 8A 58 02                mov     bl, [eax+2]

fn test_x86_has_sib(idb: &IDB) {
    let expected = [
        (0x10001000, 0, false),
        (0x10001002, 1, true),
        (0x10001006, 1, false),
        (0x10001016, 1, false),
    ];
    for (ea, n, has_sib) in expected {
        let insn = idb.insn_at(ea).unwrap();
        let operand = insn.operand(n).unwrap();
        assert_eq!(idb.x86_has_sib(&operand), has_sib, "at {ea:#x}");
    }
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_x86_has_sib(&idb);
    Ok(())
}
