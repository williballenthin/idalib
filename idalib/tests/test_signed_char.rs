mod common;

use idalib::IDB;

// These accessors return `i8`, while the SDK declares the fields as plain `char`, which is
// signed on x86-64 and unsigned on AArch64.
//
// .text:10001002 8B 4C 24 04             mov     ecx, [esp+arg_0]
//
// Operand 1 is a displacement operand whose bytes begin at offset 3 of the instruction.

fn test_operand_byte_offsets(idb: &IDB) {
    let insn = idb.insn_at(0x10001002).unwrap();
    let op = insn.operand(1).unwrap();

    assert_eq!(op.offb(), 3, "operand bytes start at offset 3");
    assert_eq!(op.offo(), 0, "outer operand has no separate offset");

    let reg_op = insn.operand(0).unwrap();
    assert_eq!(reg_op.offb(), 0, "register operand has no bytes of its own");
}

fn test_metadata_signed_fields(idb: &IDB) {
    let metadata = idb.meta();

    assert_eq!(
        metadata.nametype(),
        6,
        "name representation for this database"
    );
    assert_eq!(
        metadata.strlit_zeroes(),
        0,
        "no trailing zeroes in string literals"
    );
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::PMA_LAB_01_01)?;
    test_operand_byte_offsets(&idb);
    test_metadata_signed_fields(&idb);
    Ok(())
}
