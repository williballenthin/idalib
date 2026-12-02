mod common;

use idalib::IDB;

// tests/sample.dll, built from tests/sample_dll.c:
//
// .text:10001038 6A 00                   push    0
// .text:1000103A FF 15 00 21 00 10       call    ds:CreateMutexA
// .text:10001040 89 C6                   mov     esi, eax
//
// IDA records the change of the stack pointer at the end of each instruction that changes it.
// CreateMutexA is stdcall, so the call removes its three arguments.

fn test_sp_delta_at(idb: &IDB) {
    let function = idb.function_at(0x10001030).unwrap();
    assert_eq!(function.sp_delta_at(0x1000103A), -4);
    assert_eq!(function.sp_delta_at(0x10001040), 12);
    assert_eq!(function.sp_delta_at(0x10001047), 0);
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_sp_delta_at(&idb);
    Ok(())
}
