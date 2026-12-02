// each test binary uses some of these items
#![allow(dead_code)]

use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};

use anyhow::Context;
use idalib::{IDB, IDBOpenOptions};
use tempfile::TempDir;

pub const SAMPLE_DLL: &str = "sample.dll";
pub const SAMPLE_ELF: &str = "sample.elf";
pub const SAMPLE_RSRC_DLL: &str = "sample_rsrc.dll";

/// A database opened on a copy of a sample, because IDA writes its database files next to the
/// input.
pub struct Opened {
    // fields drop in order, so the database closes before its directory is removed
    idb: IDB,
    _dir: TempDir,
}

impl Deref for Opened {
    type Target = IDB;

    fn deref(&self) -> &IDB {
        &self.idb
    }
}

impl DerefMut for Opened {
    fn deref_mut(&mut self) -> &mut IDB {
        &mut self.idb
    }
}

pub fn open(sample: &str) -> anyhow::Result<Opened> {
    open_with(sample, &IDBOpenOptions::new())
}

pub fn open_with(sample: &str, options: &IDBOpenOptions) -> anyhow::Result<Opened> {
    let dir = TempDir::new()?;
    let dst = dir.path().join(sample);
    std::fs::copy(sample_path(sample), &dst)
        .with_context(|| format!("cannot copy sample: {sample}"))?;
    let idb = options.open(&dst)?;
    Ok(Opened { idb, _dir: dir })
}

fn sample_path(sample: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests")
        .join(sample)
}
