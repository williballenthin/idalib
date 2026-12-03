mod common;

use idalib::IDB;

fn test_netnode(idb: &mut IDB) {
    assert!(idb.find_netnode("$ idalib test").is_none());
    let id = idb.create_netnode("$ idalib test").unwrap().id();
    assert_eq!(idb.find_netnode("$ idalib test").map(|n| n.id()), Some(id));
    assert_eq!(idb.create_netnode("$ idalib test").unwrap().id(), id);
    assert!(idb.find_netnode("").is_none());
    assert_eq!(idb.find_netnode("$ idalib test").unwrap().value(), None);
}

// The ELF loader keeps the ELF header as the value of "$ elfnode", and each program header as
// a supval with the tag 'p', in the 64-bit layout. `readelf -h -l tests/sample.elf`:
//   Machine: Advanced Micro Devices X86-64 (62)
//   Number of program headers: 13
//   INTERP 0x0000000000000318 0x0000000000000318 (the second program header)
fn test_netnode_value_and_supval(idb: &IDB) {
    let node = idb.find_netnode("$ elfnode").unwrap();

    let header = node.value().unwrap();
    assert_eq!(&header[..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes([header[18], header[19]]), 62);
    assert_eq!(u16::from_le_bytes([header[56], header[57]]), 13);

    let interp = node.supval(1, b'p').unwrap();
    assert_eq!(u32::from_le_bytes(interp[..4].try_into().unwrap()), 3);
    assert_eq!(
        u64::from_le_bytes(interp[16..24].try_into().unwrap()),
        0x318
    );
    assert_eq!(node.supval(13, b'p'), None);
}

fn main() -> anyhow::Result<()> {
    let mut idb = common::open(common::SAMPLE_DLL)?;
    test_netnode(&mut idb);
    drop(idb);

    let idb = common::open(common::SAMPLE_ELF)?;
    test_netnode_value_and_supval(&idb);
    Ok(())
}
