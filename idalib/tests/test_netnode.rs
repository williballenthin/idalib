mod common;

use idalib::IDB;

fn test_netnode(idb: &mut IDB) {
    assert!(idb.find_netnode("$ idalib test").is_none());
    let id = idb.create_netnode("$ idalib test").unwrap().id();
    assert_eq!(idb.find_netnode("$ idalib test").map(|n| n.id()), Some(id));
    assert_eq!(idb.create_netnode("$ idalib test").unwrap().id(), id);
    assert!(idb.find_netnode("").is_none());
}

fn main() -> anyhow::Result<()> {
    let mut idb = common::open(common::SAMPLE_DLL)?;
    test_netnode(&mut idb);
    Ok(())
}
