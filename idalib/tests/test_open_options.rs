mod common;

use idalib::{IDB, IDBOpenOptions};

fn segment_names(idb: &IDB) -> Vec<String> {
    idb.segments().filter_map(|(_, s)| s.name()).collect()
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_RSRC_DLL)?;
    assert_eq!(segment_names(&idb), [".rdata"]);
    drop(idb);

    // -R loads the resources of a PE file
    let idb = common::open_with(common::SAMPLE_RSRC_DLL, IDBOpenOptions::new().arg("-R"))?;
    assert_eq!(segment_names(&idb), [".rdata", ".rsrc"]);
    Ok(())
}
