mod common;

use idalib::IDB;
use idalib::insn::X86SegmentRegister;

// .text:00401117 64 A1 30 00 00 00    mov     eax, large fs:30h
// .text:0040111D 8A 58 02             mov     bl, [eax+2]
// .text:00401139 3E 8B 40 10          mov     eax, ds:[eax+10h]
fn test_x86_segment_prefix(idb: &IDB) {
    let insn = idb.insn_at(0x401117).unwrap();
    assert_eq!(idb.x86_segment_prefix(&insn), Some(X86SegmentRegister::Fs));

    let insn = idb.insn_at(0x40111D).unwrap();
    assert_eq!(idb.x86_segment_prefix(&insn), None);

    let insn = idb.insn_at(0x401139).unwrap();
    assert_eq!(idb.x86_segment_prefix(&insn), Some(X86SegmentRegister::Ds));
}

// .text:10001000 8B C1                mov     eax, ecx
// .text:10001002 8B 4C 24 04          mov     ecx, [esp+arg_0]
fn test_x86_no_segment_prefix(idb: &IDB) {
    for ea in [0x10001000, 0x10001002] {
        let insn = idb.insn_at(ea).unwrap();
        assert_eq!(idb.x86_segment_prefix(&insn), None, "at {ea:#x}");
    }
}

fn main() -> anyhow::Result<()> {
    {
        let idb = common::open(common::PMA_LAB_16_01)?;
        test_x86_segment_prefix(&idb);
    }
    {
        let idb = common::open(common::PMA_LAB_01_01)?;
        test_x86_no_segment_prefix(&idb);
    }
    Ok(())
}
