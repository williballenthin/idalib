mod common;

use idalib::IDB;

// tests/sample.dll, built from tests/sample_dll.c:
//
// .text:10001000 89 C8                   mov     eax, ecx
// .text:10001002 8B 4C 24 04             mov     ecx, [esp+arg_0]
// .text:10001006 8A 11                   mov     dl, [ecx]
// .text:10001008 88 10                   mov     [eax], dl
// .text:1000100A C2 04 00                retn    4

fn test_heads(idb: &IDB) {
    let heads: Vec<_> = idb.heads(0x10001000..0x1000100D).collect();
    assert_eq!(
        heads,
        [0x10001000, 0x10001002, 0x10001006, 0x10001008, 0x1000100A]
    );
}

fn test_heads_start_inside_item(idb: &IDB) {
    // 0x10001001 is the second byte of `mov eax, ecx`
    let heads: Vec<_> = idb.heads(0x10001001..0x10001008).collect();
    assert_eq!(heads, [0x10001002, 0x10001006]);
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_heads(&idb);
    test_heads_start_inside_item(&idb);
    Ok(())
}
