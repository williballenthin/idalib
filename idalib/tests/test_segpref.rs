mod common;

use idalib::IDB;

// tests/sample.dll:
// .text:10001000 89 C8                   mov     eax, ecx
// .text:10001010 64 A1 30 00 00 00       mov     eax, large fs:30h
// .text:10001016 8A 58 02                mov     bl, [eax+2]
// .text:10001019 3E 8B 40 10             mov     eax, ds:[eax+10h]
use idalib::insn::X86SegmentRegister;

fn test_x86_segment_prefix(idb: &IDB) {
    let expected = [
        (0x10001000, None),
        (0x10001010, Some(X86SegmentRegister::Fs)),
        (0x10001016, None),
        (0x10001019, Some(X86SegmentRegister::Ds)),
    ];
    for (ea, prefix) in expected {
        let insn = idb.insn_at(ea).unwrap();
        assert_eq!(idb.x86_segment_prefix(&insn), prefix, "at {ea:#x}");
    }
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_x86_segment_prefix(&idb);
    Ok(())
}
