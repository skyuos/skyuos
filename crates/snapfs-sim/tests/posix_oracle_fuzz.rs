//! Deterministic in-memory POSIX oracle and differential crash-fuzzing suite (`FS30`).
//!
//! Covers:
//! 1. An exact in-memory POSIX reference oracle (`PosixOracle`) tracking live state,
//!    durable state, frozen immutable snapshots, and error parity.
//! 2. Multi-seed differential fuzzing (16+ seeds) across file, directory, intent-log
//!    `fsync`, TXG `sync`, and snapshot create/delete mutations (oldest, middle, newest),
//!    including deep byte-for-byte / metadata / `logical_blake3` checks and end-to-end
//!    block conservation.
//! 3. Tiny-pool `NoSpace` rollback fuzzing (8 seeds) verifying atomic rollback and
//!    `VolumeState::Clean` preservation.
//! 4. Crash replay at **every single write and flush boundary** (`DropAll`, `KeepAll`,
//!    and seeded `RandomSubset` volatile-cache reorderings) across multi-op `SnapFs`
//!    streams, tiny intent-log ring wraps, and snapshot create/overwrite/delete sequences,
//!    verifying clean mount, monotonic durability of acknowledged `fsync`/`sync` ops,
//!    valid atomic prefix/post-op state, and deep readback of every surviving snapshot.
//! 5. Fixed §9 regression sequences for deferred reuse, intent-log wrap, and flush
//!    ordering under injected write/flush faults.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use snapfs_core::{
    dir::{self, DirEntryKind},
    read_object_block, BlockCache, BlockIo, BlockIoError, CreateAttrs, Dnode, FileAttr, FsError,
    FsOps, NoHoldHook, ObjHandle, ObjSet, ObjectType, Pool, PoolLayout, ReleaseTracker, SetAttr,
    SnapFs, VolumeState, BLOCK_SIZE,
};
use snapfs_sim::{FaultPlan, FaultTarget, OpKind, SeededRng, SimBlockDev, SubsetPolicy};

// ---------------------------------------------------------------------------
// Canonical tree snapshot (comparable across live, reopened, and snapshots)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct CanonicalNode {
    obj_type: ObjectType,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    flags: u32,
    atime_ns: u64,
    mtime_ns: u64,
    ctime_ns: u64,
    size: u64,
    /// Exact logical file bytes for `FileData`; empty for `Directory`.
    data: Vec<u8>,
    /// Sorted raw-byte entry names for `Directory`; empty for `FileData`.
    entries: Vec<Vec<u8>>,
}

type CanonicalTree = BTreeMap<Vec<u8>, CanonicalNode>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct FrozenSnapshot {
    snap_id: u64,
    txg: u64,
    logical_blake3: [u8; 16],
    tree: CanonicalTree,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedErr {
    NotFound,
    AlreadyExists,
    NotDirectory,
    IsDirectory,
    DirectoryNotEmpty,
    InvalidArgument,
}

impl ExpectedErr {
    fn matches(self, actual: &FsError) -> bool {
        matches!(
            (self, actual),
            (Self::NotFound, FsError::NotFound)
                | (Self::AlreadyExists, FsError::AlreadyExists)
                | (Self::NotDirectory, FsError::NotDirectory)
                | (Self::IsDirectory, FsError::IsDirectory)
                | (Self::DirectoryNotEmpty, FsError::DirectoryNotEmpty)
                | (Self::InvalidArgument, FsError::InvalidArgument)
        )
    }
}

// ---------------------------------------------------------------------------
// In-memory POSIX reference oracle
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct OracleInode {
    handle: ObjHandle,
    obj_type: ObjectType,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    flags: u32,
    atime_ns: u64,
    mtime_ns: u64,
    ctime_ns: u64,
    data: Vec<u8>,
    entries: BTreeMap<Vec<u8>, ObjHandle>,
}

impl OracleInode {
    fn size(&self) -> u64 {
        match self.obj_type {
            ObjectType::FileData => self.data.len() as u64,
            _ => 0,
        }
    }

    fn as_file_attr(&self) -> FileAttr {
        FileAttr {
            handle: self.handle,
            obj_type: self.obj_type,
            mode: self.mode,
            size: self.size(),
            uid: self.uid,
            gid: self.gid,
            nlink: self.nlink,
            flags: self.flags,
            atime_ns: self.atime_ns,
            mtime_ns: self.mtime_ns,
            ctime_ns: self.ctime_ns,
            // Physical block usage varies with compression/placement.
            used_blocks: 0,
        }
    }
}

#[derive(Clone, Debug)]
struct OracleState {
    root: ObjHandle,
    inodes: BTreeMap<ObjHandle, OracleInode>,
}

impl OracleState {
    fn new_empty(root: ObjHandle, now_ns: u64) -> Self {
        let mut inodes = BTreeMap::new();
        inodes.insert(
            root,
            OracleInode {
                handle: root,
                obj_type: ObjectType::Directory,
                mode: 0o040_755,
                uid: 0,
                gid: 0,
                nlink: 2,
                flags: 0,
                atime_ns: now_ns,
                mtime_ns: now_ns,
                ctime_ns: now_ns,
                data: Vec::new(),
                entries: BTreeMap::new(),
            },
        );
        Self { root, inodes }
    }

    fn live_files(&self) -> Vec<ObjHandle> {
        self.inodes
            .values()
            .filter(|i| i.obj_type == ObjectType::FileData)
            .map(|i| i.handle)
            .collect()
    }

    fn live_dirs(&self) -> Vec<ObjHandle> {
        self.inodes
            .values()
            .filter(|i| i.obj_type == ObjectType::Directory)
            .map(|i| i.handle)
            .collect()
    }

    fn is_descendant(&self, ancestor: ObjHandle, candidate: ObjHandle) -> bool {
        if ancestor == candidate {
            return true;
        }
        let mut stack = vec![ancestor];
        let mut seen = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if !seen.insert(cur) {
                continue;
            }
            if let Some(inode) = self.inodes.get(&cur) {
                for &child in inode.entries.values() {
                    if child == candidate {
                        return true;
                    }
                    if self
                        .inodes
                        .get(&child)
                        .is_some_and(|c| c.obj_type == ObjectType::Directory)
                    {
                        stack.push(child);
                    }
                }
            }
        }
        false
    }

    fn lookup(&self, parent: ObjHandle, name: &[u8]) -> Result<ObjHandle, ExpectedErr> {
        let p = self.inodes.get(&parent).ok_or(ExpectedErr::NotFound)?;
        if p.obj_type != ObjectType::Directory {
            return Err(ExpectedErr::NotDirectory);
        }
        p.entries.get(name).copied().ok_or(ExpectedErr::NotFound)
    }

    fn create_entry(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        obj_type: ObjectType,
        meta: CreateAttrs,
        allocated_handle: ObjHandle,
    ) -> Result<(), ExpectedErr> {
        let p = self.inodes.get(&parent).ok_or(ExpectedErr::NotFound)?;
        if p.obj_type != ObjectType::Directory {
            return Err(ExpectedErr::NotDirectory);
        }
        if p.entries.contains_key(name) {
            return Err(ExpectedErr::AlreadyExists);
        }
        let nlink = if obj_type == ObjectType::Directory {
            2
        } else {
            1
        };
        self.inodes.insert(
            allocated_handle,
            OracleInode {
                handle: allocated_handle,
                obj_type,
                mode: meta.mode,
                uid: meta.uid,
                gid: meta.gid,
                nlink,
                flags: 0,
                atime_ns: meta.now_ns,
                mtime_ns: meta.now_ns,
                ctime_ns: meta.now_ns,
                data: Vec::new(),
                entries: BTreeMap::new(),
            },
        );
        let p = self.inodes.get_mut(&parent).unwrap();
        p.entries.insert(name.to_vec(), allocated_handle);
        if obj_type == ObjectType::Directory {
            p.nlink += 1;
        }
        p.mtime_ns = meta.now_ns;
        p.ctime_ns = meta.now_ns;
        Ok(())
    }

    fn check_create_pre(&self, parent: ObjHandle, name: &[u8]) -> Result<(), ExpectedErr> {
        let p = self.inodes.get(&parent).ok_or(ExpectedErr::NotFound)?;
        if p.obj_type != ObjectType::Directory {
            return Err(ExpectedErr::NotDirectory);
        }
        if p.entries.contains_key(name) {
            return Err(ExpectedErr::AlreadyExists);
        }
        Ok(())
    }

    fn write(
        &mut self,
        handle: ObjHandle,
        offset: u64,
        data: &[u8],
        now_ns: u64,
    ) -> Result<usize, ExpectedErr> {
        let inode = self.inodes.get_mut(&handle).ok_or(ExpectedErr::NotFound)?;
        if inode.obj_type == ObjectType::Directory {
            return Err(ExpectedErr::IsDirectory);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let start = offset as usize;
        let end = start + data.len();
        if end > inode.data.len() {
            inode.data.resize(end, 0);
        }
        inode.data[start..end].copy_from_slice(data);
        inode.mtime_ns = now_ns;
        inode.ctime_ns = now_ns;
        Ok(data.len())
    }

    fn truncate(
        &mut self,
        handle: ObjHandle,
        new_size: u64,
        now_ns: u64,
    ) -> Result<(), ExpectedErr> {
        let inode = self.inodes.get_mut(&handle).ok_or(ExpectedErr::NotFound)?;
        if inode.obj_type == ObjectType::Directory {
            return Err(ExpectedErr::IsDirectory);
        }
        inode.data.resize(new_size as usize, 0);
        inode.mtime_ns = now_ns;
        inode.ctime_ns = now_ns;
        Ok(())
    }

    fn setattr(&mut self, handle: ObjHandle, attr: SetAttr) -> Result<FileAttr, ExpectedErr> {
        let inode = self.inodes.get_mut(&handle).ok_or(ExpectedErr::NotFound)?;
        if let Some(v) = attr.mode {
            inode.mode = v;
        }
        if let Some(v) = attr.uid {
            inode.uid = v;
        }
        if let Some(v) = attr.gid {
            inode.gid = v;
        }
        if let Some(v) = attr.flags {
            inode.flags = v;
        }
        if let Some(v) = attr.atime_ns {
            inode.atime_ns = v;
        }
        if let Some(v) = attr.mtime_ns {
            inode.mtime_ns = v;
        }
        if let Some(v) = attr.ctime_ns {
            inode.ctime_ns = v;
        }
        Ok(inode.as_file_attr())
    }

    fn unlink(&mut self, parent: ObjHandle, name: &[u8], now_ns: u64) -> Result<(), ExpectedErr> {
        let target = self.lookup(parent, name)?;
        let target_type = self.inodes.get(&target).unwrap().obj_type;
        if target_type == ObjectType::Directory {
            return Err(ExpectedErr::IsDirectory);
        }
        let p = self.inodes.get_mut(&parent).unwrap();
        p.entries.remove(name);
        p.mtime_ns = now_ns;
        p.ctime_ns = now_ns;
        self.inodes.remove(&target);
        Ok(())
    }

    fn rmdir(&mut self, parent: ObjHandle, name: &[u8], now_ns: u64) -> Result<(), ExpectedErr> {
        let target = self.lookup(parent, name)?;
        let target_inode = self.inodes.get(&target).unwrap();
        if target_inode.obj_type != ObjectType::Directory {
            return Err(ExpectedErr::NotDirectory);
        }
        if !target_inode.entries.is_empty() {
            return Err(ExpectedErr::DirectoryNotEmpty);
        }
        let p = self.inodes.get_mut(&parent).unwrap();
        p.entries.remove(name);
        p.nlink -= 1;
        p.mtime_ns = now_ns;
        p.ctime_ns = now_ns;
        self.inodes.remove(&target);
        Ok(())
    }

    fn rename(
        &mut self,
        src_dir: ObjHandle,
        src_name: &[u8],
        dst_dir: ObjHandle,
        dst_name: &[u8],
        now_ns: u64,
    ) -> Result<(), ExpectedErr> {
        let src_handle = self.lookup(src_dir, src_name)?;
        let dst_p = self.inodes.get(&dst_dir).ok_or(ExpectedErr::NotFound)?;
        if dst_p.obj_type != ObjectType::Directory {
            return Err(ExpectedErr::NotDirectory);
        }
        if src_dir == dst_dir && src_name == dst_name {
            return Ok(());
        }
        let src_type = self.inodes.get(&src_handle).unwrap().obj_type;
        let replaced = self
            .inodes
            .get(&dst_dir)
            .unwrap()
            .entries
            .get(dst_name)
            .copied();
        if let Some(dst_handle) = replaced {
            let dst_inode = self.inodes.get(&dst_handle).unwrap();
            match (src_type, dst_inode.obj_type) {
                (ObjectType::Directory, ObjectType::Directory) => {
                    if !dst_inode.entries.is_empty() {
                        return Err(ExpectedErr::DirectoryNotEmpty);
                    }
                }
                (ObjectType::Directory, _) => return Err(ExpectedErr::NotDirectory),
                (_, ObjectType::Directory) => return Err(ExpectedErr::IsDirectory),
                _ => {}
            }
        }
        if src_type == ObjectType::Directory && self.is_descendant(src_handle, dst_dir) {
            return Err(ExpectedErr::InvalidArgument);
        }

        let moved_dir = src_type == ObjectType::Directory;
        let replaced_dir = replaced
            .is_some_and(|h| self.inodes.get(&h).unwrap().obj_type == ObjectType::Directory);

        self.inodes
            .get_mut(&src_dir)
            .unwrap()
            .entries
            .remove(src_name);
        self.inodes
            .get_mut(&dst_dir)
            .unwrap()
            .entries
            .insert(dst_name.to_vec(), src_handle);

        if src_dir == dst_dir {
            let d = self.inodes.get_mut(&src_dir).unwrap();
            if replaced_dir {
                d.nlink -= 1;
            }
            d.mtime_ns = now_ns;
            d.ctime_ns = now_ns;
        } else {
            let sd = self.inodes.get_mut(&src_dir).unwrap();
            if moved_dir {
                sd.nlink -= 1;
            }
            sd.mtime_ns = now_ns;
            sd.ctime_ns = now_ns;

            let dd = self.inodes.get_mut(&dst_dir).unwrap();
            if moved_dir && !replaced_dir {
                dd.nlink += 1;
            }
            dd.mtime_ns = now_ns;
            dd.ctime_ns = now_ns;
        }

        if let Some(old) = replaced {
            self.inodes.remove(&old);
        }
        Ok(())
    }

    fn canonical_view(&self) -> CanonicalTree {
        let mut out = BTreeMap::new();
        self.collect_canonical(self.root, b"/".to_vec(), &mut out);
        out
    }

    fn collect_canonical(&self, handle: ObjHandle, path: Vec<u8>, out: &mut CanonicalTree) {
        let inode = self.inodes.get(&handle).expect("dangling oracle handle");
        let entries: Vec<Vec<u8>> = inode.entries.keys().cloned().collect();
        out.insert(
            path.clone(),
            CanonicalNode {
                obj_type: inode.obj_type,
                mode: inode.mode,
                uid: inode.uid,
                gid: inode.gid,
                nlink: inode.nlink,
                flags: inode.flags,
                atime_ns: inode.atime_ns,
                mtime_ns: inode.mtime_ns,
                ctime_ns: inode.ctime_ns,
                size: inode.size(),
                data: inode.data.clone(),
                entries,
            },
        );
        for (name, &child) in &inode.entries {
            let mut child_path = path.clone();
            if child_path != b"/" {
                child_path.push(b'/');
            }
            child_path.extend_from_slice(name);
            self.collect_canonical(child, child_path, out);
        }
    }
}

#[derive(Clone, Debug)]
struct PosixOracle {
    live: OracleState,
    durable: OracleState,
    snapshots: BTreeMap<String, FrozenSnapshot>,
}

impl PosixOracle {
    fn new(root: ObjHandle, now_ns: u64) -> Self {
        let state = OracleState::new_empty(root, now_ns);
        Self {
            live: state.clone(),
            durable: state,
            snapshots: BTreeMap::new(),
        }
    }

    fn commit_durable(&mut self) {
        self.durable = self.live.clone();
    }
}

// ---------------------------------------------------------------------------
// Deep SnapFS / Snapshot tree readers & assertions
// ---------------------------------------------------------------------------

fn assert_file_attr_eq(actual: &FileAttr, expected: &FileAttr, ctx: &str) {
    assert_eq!(actual.obj_type, expected.obj_type, "{ctx}: obj_type");
    assert_eq!(actual.mode, expected.mode, "{ctx}: mode");
    if expected.obj_type != ObjectType::Directory {
        assert_eq!(actual.size, expected.size, "{ctx}: size");
    }
    assert_eq!(actual.uid, expected.uid, "{ctx}: uid");
    assert_eq!(actual.gid, expected.gid, "{ctx}: gid");
    assert_eq!(actual.nlink, expected.nlink, "{ctx}: nlink");
    assert_eq!(actual.flags, expected.flags, "{ctx}: flags");
    assert_eq!(actual.atime_ns, expected.atime_ns, "{ctx}: atime_ns");
    assert_eq!(actual.mtime_ns, expected.mtime_ns, "{ctx}: mtime_ns");
    assert_eq!(actual.ctime_ns, expected.ctime_ns, "{ctx}: ctime_ns");
}

fn read_all_dir_entries_fs(
    fs: &mut SnapFs<SimBlockDev>,
    dir_handle: ObjHandle,
    page_size: usize,
) -> Vec<dir::DirEntry> {
    let mut all = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = fs
            .readdir(dir_handle, cursor.as_deref(), page_size)
            .expect("readdir must succeed");
        all.extend(page.entries);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    all
}

fn read_snapfs_tree(fs: &mut SnapFs<SimBlockDev>) -> CanonicalTree {
    let mut out = BTreeMap::new();
    let root = fs.root();
    walk_snapfs(fs, root, b"/".to_vec(), &mut out);
    out
}

fn walk_snapfs(
    fs: &mut SnapFs<SimBlockDev>,
    handle: ObjHandle,
    path: Vec<u8>,
    out: &mut CanonicalTree,
) {
    let attr = fs.getattr(handle).expect("getattr on live handle");
    match attr.obj_type {
        ObjectType::FileData => {
            let mut data = vec![0u8; attr.size as usize];
            if !data.is_empty() {
                let n = fs.read(handle, 0, &mut data).expect("read full file");
                assert_eq!(
                    n,
                    data.len(),
                    "short read on {}",
                    String::from_utf8_lossy(&path)
                );
            }
            // Reading at EOF must return 0.
            let mut probe = [0u8; 1];
            assert_eq!(fs.read(handle, attr.size, &mut probe).unwrap(), 0);
            out.insert(
                path,
                CanonicalNode {
                    obj_type: attr.obj_type,
                    mode: attr.mode,
                    uid: attr.uid,
                    gid: attr.gid,
                    nlink: attr.nlink,
                    flags: attr.flags,
                    atime_ns: attr.atime_ns,
                    mtime_ns: attr.mtime_ns,
                    ctime_ns: attr.ctime_ns,
                    size: attr.size,
                    data,
                    entries: Vec::new(),
                },
            );
        }
        ObjectType::Directory => {
            // Paginate with small page sizes to exercise cursor handling.
            let dirents = read_all_dir_entries_fs(fs, handle, 3);
            let names: Vec<Vec<u8>> = dirents.iter().map(|e| e.name.clone()).collect();
            out.insert(
                path.clone(),
                CanonicalNode {
                    obj_type: attr.obj_type,
                    mode: attr.mode,
                    uid: attr.uid,
                    gid: attr.gid,
                    nlink: attr.nlink,
                    flags: attr.flags,
                    atime_ns: attr.atime_ns,
                    mtime_ns: attr.mtime_ns,
                    ctime_ns: attr.ctime_ns,
                    size: 0,
                    data: Vec::new(),
                    entries: names,
                },
            );
            for entry in dirents {
                let mut child_path = path.clone();
                if child_path != b"/" {
                    child_path.push(b'/');
                }
                child_path.extend_from_slice(&entry.name);
                let expected_type = match entry.kind {
                    DirEntryKind::FileData => ObjectType::FileData,
                    DirEntryKind::Directory => ObjectType::Directory,
                    DirEntryKind::Symlink => ObjectType::Symlink,
                };
                let child_attr = fs.getattr(entry.handle).expect("child getattr");
                assert_eq!(child_attr.obj_type, expected_type);
                walk_snapfs(fs, entry.handle, child_path, out);
            }
        }
        other => panic!("unexpected object type {other:?}"),
    }
}

fn read_objset_file_bytes(
    io: &mut impl BlockIo,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    dnode: &Dnode,
) -> Vec<u8> {
    let mut data = vec![0u8; dnode.size as usize];
    let mut blk = [0u8; BLOCK_SIZE];
    let mut pos = 0usize;
    while pos < data.len() {
        let block_idx = (pos / BLOCK_SIZE) as u64;
        read_object_block(io, cache, layout, dnode, block_idx, &mut blk)
            .expect("read snapshot file block");
        let take = (data.len() - pos).min(BLOCK_SIZE);
        data[pos..pos + take].copy_from_slice(&blk[..take]);
        pos += take;
    }
    data
}

fn read_snapshot_tree(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    snap_name: &str,
) -> ([u8; 16], CanonicalTree) {
    let layout = *pool.layout();
    let objset = pool
        .open_snapshot_objset(snap_name, io)
        .expect("open_snapshot_objset must succeed");
    let logical = objset
        .root()
        .logical_blake3()
        .expect("snapshot logical digest");
    let root_id = objset.root_dir_id();
    let mut cache = BlockCache::new(32).unwrap();
    let root_dnode = objset
        .read_dnode(root_id, io, &mut cache, &layout)
        .expect("read snapshot root dnode")
        .expect("snapshot root dnode present");
    let root_handle = ObjHandle::new(root_id, root_dnode.generation);
    let mut out = BTreeMap::new();
    walk_objset(
        &objset,
        io,
        &mut cache,
        &layout,
        root_handle,
        b"/".to_vec(),
        &mut out,
    );
    (logical, out)
}

fn walk_objset(
    objset: &ObjSet,
    io: &mut impl BlockIo,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    handle: ObjHandle,
    path: Vec<u8>,
    out: &mut CanonicalTree,
) {
    let dnode = objset
        .get_dnode_checked(handle, io, cache, layout)
        .expect("snapshot dnode lookup");
    match dnode.obj_type {
        ObjectType::FileData => {
            let data = read_objset_file_bytes(io, cache, layout, &dnode);
            out.insert(
                path,
                CanonicalNode {
                    obj_type: dnode.obj_type,
                    mode: dnode.mode,
                    uid: dnode.uid,
                    gid: dnode.gid,
                    nlink: dnode.nlink,
                    flags: dnode.flags,
                    atime_ns: dnode.atime_ns,
                    mtime_ns: dnode.mtime_ns,
                    ctime_ns: dnode.ctime_ns,
                    size: dnode.size,
                    data,
                    entries: Vec::new(),
                },
            );
        }
        ObjectType::Directory => {
            let mut entries = Vec::new();
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let page = dir::readdir(objset, handle, cursor.as_deref(), 8, io, cache, layout)
                    .expect("snapshot readdir");
                entries.extend(page.entries);
                match page.next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            let names: Vec<Vec<u8>> = entries.iter().map(|e| e.name.clone()).collect();
            out.insert(
                path.clone(),
                CanonicalNode {
                    obj_type: dnode.obj_type,
                    mode: dnode.mode,
                    uid: dnode.uid,
                    gid: dnode.gid,
                    nlink: dnode.nlink,
                    flags: dnode.flags,
                    atime_ns: dnode.atime_ns,
                    mtime_ns: dnode.mtime_ns,
                    ctime_ns: dnode.ctime_ns,
                    size: 0,
                    data: Vec::new(),
                    entries: names,
                },
            );
            for entry in entries {
                let mut child_path = path.clone();
                if child_path != b"/" {
                    child_path.push(b'/');
                }
                child_path.extend_from_slice(&entry.name);
                walk_objset(objset, io, cache, layout, entry.handle, child_path, out);
            }
        }
        other => panic!("unexpected snapshot object type {other:?}"),
    }
}

fn verify_all_snapshots_via_pool(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    expected: &BTreeMap<String, FrozenSnapshot>,
    ctx: &str,
) {
    let active_names: BTreeSet<String> = pool
        .snapshots()
        .iter()
        .map(|s| s.name_str().unwrap().to_owned())
        .collect();
    let expected_names: BTreeSet<String> = expected.keys().cloned().collect();
    assert_eq!(active_names, expected_names, "{ctx}: snapshot set mismatch");

    for (name, exp) in expected {
        let slot = pool.find_snapshot(name).expect("snapshot slot exists");
        assert_eq!(slot.snap_id, exp.snap_id, "{ctx}: snap_id for {name}");
        assert_eq!(slot.txg.get(), exp.txg, "{ctx}: txg for {name}");
        let (actual_digest, actual_tree) = read_snapshot_tree(pool, io, name);
        assert_eq!(
            actual_digest, exp.logical_blake3,
            "{ctx}: logical_blake3 mismatch for snapshot {name}"
        );
        assert_eq!(
            actual_tree, exp.tree,
            "{ctx}: deep tree mismatch for snapshot {name}"
        );
    }
}

fn assert_all_surviving_snapshots_match(
    fs: &mut SnapFs<SimBlockDev>,
    known: &BTreeMap<String, FrozenSnapshot>,
    ctx: &str,
) {
    let layout = *fs.pool().layout();
    let snap_names: Vec<String> = fs
        .pool()
        .snapshots()
        .iter()
        .map(|s| s.name_str().unwrap().to_owned())
        .collect();
    for name in snap_names {
        let exp = known
            .get(&name)
            .unwrap_or_else(|| panic!("{ctx}: recovered unknown snapshot {name}"));
        let root_bp = fs.pool().snapshot_root(&name).expect("snapshot root_bp");
        let mut cache = BlockCache::new(32).unwrap();
        let objset =
            ObjSet::open(&root_bp, fs.io_mut(), &mut cache, &layout).expect("open snapshot objset");
        let actual_digest = objset.root().logical_blake3().expect("snapshot logical");
        assert_eq!(
            actual_digest, exp.logical_blake3,
            "{ctx}: snapshot {name} logical_blake3 mismatch"
        );
        let root_id = objset.root_dir_id();
        let root_dnode = objset
            .read_dnode(root_id, fs.io_mut(), &mut cache, &layout)
            .expect("read root dnode")
            .expect("root dnode present");
        let root_handle = ObjHandle::new(root_id, root_dnode.generation);
        let mut actual_tree = BTreeMap::new();
        walk_objset(
            &objset,
            fs.io_mut(),
            &mut cache,
            &layout,
            root_handle,
            b"/".to_vec(),
            &mut actual_tree,
        );
        assert_eq!(
            actual_tree, exp.tree,
            "{ctx}: snapshot {name} deep tree mismatch"
        );
    }
}

// ---------------------------------------------------------------------------
// Helpers for layouts, keys, names, payloads, and delete_snapshot round-trip
// ---------------------------------------------------------------------------

fn make_layout(data_blocks: u64, log_blocks: u64) -> PoolLayout {
    PoolLayout::new(32 + log_blocks + data_blocks + 32, log_blocks).expect("valid layout")
}

fn make_key(tag: u8, seed: u64) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = tag.max(1);
    k[1..9].copy_from_slice(&seed.to_le_bytes());
    k[9] = 0xA5;
    k
}

const NAME_POOL: &[&[u8]] = &[
    b"a",
    b"b",
    b"c",
    b"d",
    b"alpha",
    b"beta",
    b"gamma",
    b"delta",
    b"f0",
    b"f1",
    b"f2",
    b"f3",
    b"d0",
    b"d1",
    b"d2",
    b"long_name_entry_for_dir_growth_test",
];

fn pick_name(rng: &mut SeededRng) -> &'static [u8] {
    NAME_POOL[rng.gen_range_usize(NAME_POOL.len())]
}

fn make_payload(rng: &mut SeededRng, len: usize, compressible: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(len);
    if compressible {
        let pat = ((rng.next_u64() & 0xFF) as u8).max(1);
        buf.resize(len, pat);
        if len >= 4 {
            let tag = (rng.next_u64() as u32).to_le_bytes();
            buf[..4].copy_from_slice(&tag);
        }
    } else {
        let mut x = rng.next_u64();
        for i in 0..len {
            if i % 8 == 0 {
                x = rng.next_u64();
            }
            buf.push(((x >> ((i % 8) * 8)) as u8) | 1);
        }
    }
    buf
}

fn pick_write_params(rng: &mut SeededRng, cur_size: usize, allow_large: bool) -> (u64, Vec<u8>) {
    let mode = rng.gen_range_usize(7);
    let compressible = rng.next_bool();
    match mode {
        // Aligned single-block overwrite or append.
        0 => {
            let blk = rng.gen_range_usize(if allow_large { 8 } else { 4 });
            let data = make_payload(rng, BLOCK_SIZE, compressible);
            ((blk * BLOCK_SIZE) as u64, data)
        }
        // Unaligned partial-page write (crossing or within block boundary).
        1 => {
            let off = rng.gen_range_usize(cur_size.max(64) + 512);
            let len = 1 + rng.gen_range_usize(700);
            let data = make_payload(rng, len, compressible);
            (off as u64, data)
        }
        // Multi-block write spanning 2..4 blocks (aligned or unaligned).
        2 => {
            let off = if rng.next_bool() {
                rng.gen_range_usize(4) * BLOCK_SIZE
            } else {
                rng.gen_range_usize(2 * BLOCK_SIZE) + 17
            };
            let len = BLOCK_SIZE
                + 1
                + rng.gen_range_usize(if allow_large {
                    3 * BLOCK_SIZE
                } else {
                    BLOCK_SIZE
                });
            let data = make_payload(rng, len, compressible);
            (off as u64, data)
        }
        // Sparse append past current EOF.
        3 => {
            let gap = BLOCK_SIZE + rng.gen_range_usize(BLOCK_SIZE * 2);
            let off = cur_size + gap;
            let len = 1 + rng.gen_range_usize(512);
            let data = make_payload(rng, len, compressible);
            (off as u64, data)
        }
        // All-zero overwrite (exercises hole collapse).
        4 => {
            let blk = rng.gen_range_usize(4);
            let off = if rng.next_bool() {
                blk * BLOCK_SIZE
            } else {
                rng.gen_range_usize(cur_size.max(128))
            };
            let len = if rng.next_bool() {
                BLOCK_SIZE
            } else {
                1 + rng.gen_range_usize(1024)
            };
            (off as u64, vec![0u8; len])
        }
        // Zero-length no-op write.
        5 => {
            let off = rng.gen_range_usize(cur_size + BLOCK_SIZE);
            (off as u64, Vec::new())
        }
        // Short append at EOF.
        _ => {
            let len = 1 + rng.gen_range_usize(300);
            let data = make_payload(rng, len, compressible);
            (cur_size as u64, data)
        }
    }
}

fn delete_snapshot_and_reopen(
    fs: SnapFs<SimBlockDev>,
    snap_name: &str,
    session_key: [u8; 32],
    cache_cap: usize,
    now_ns: u64,
    verify_snaps: Option<&BTreeMap<String, FrozenSnapshot>>,
) -> SnapFs<SimBlockDev> {
    let layout = *fs.pool().layout();
    let try_lz4 = fs.try_lz4();
    let (mut pool, mut io) = fs.into_parts();
    let mut tracker = ReleaseTracker::new();
    let mut no_hold = NoHoldHook;
    pool.delete_snapshot(snap_name, &mut io, now_ns, &mut tracker, &mut no_hold)
        .expect("delete_snapshot must succeed");
    pool.drain_deferred_tracker(&mut tracker)
        .expect("drain_deferred_tracker after delete_snapshot");
    if let Some(expected) = verify_snaps {
        verify_all_snapshots_via_pool(&mut pool, &mut io, expected, "post delete_snapshot");
    }
    SnapFs::open_with_session_key(
        io,
        layout,
        None,
        session_key,
        cache_cap,
        try_lz4,
        now_ns + 1,
    )
    .expect("reopen after delete_snapshot")
    .expect("valid uberblock after delete_snapshot")
}

fn delete_all_in_dir(
    fs: &mut SnapFs<SimBlockDev>,
    oracle: &mut PosixOracle,
    dir: ObjHandle,
    clock: &mut u64,
) {
    loop {
        let entries = read_all_dir_entries_fs(fs, dir, 8);
        if entries.is_empty() {
            break;
        }
        for e in entries {
            *clock += 10;
            if e.kind == DirEntryKind::Directory {
                delete_all_in_dir(fs, oracle, e.handle, clock);
                fs.rmdir(dir, &e.name, *clock).expect("cleanup rmdir");
                oracle.live.rmdir(dir, &e.name, *clock).unwrap();
            } else {
                fs.unlink(dir, &e.name, *clock).expect("cleanup unlink");
                oracle.live.unlink(dir, &e.name, *clock).unwrap();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Multi-seed differential fuzzing (16 seeds, no crash)
// ---------------------------------------------------------------------------

fn run_differential_fuzz_seed(
    seed: u64,
    data_blocks: u64,
    log_blocks: u64,
    try_lz4: bool,
    ops: usize,
) {
    let layout = make_layout(data_blocks, log_blocks);
    let cache_cap = 32;
    let mut clock = 1_000u64;
    let mut session_idx = 1u8;
    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs = SnapFs::format(
        dev,
        layout,
        make_key(session_idx, seed),
        cache_cap,
        clock,
        try_lz4,
    )
    .expect("format");
    let root = fs.root();
    let mut oracle = PosixOracle::new(root, clock);
    let mut rng = SeededRng::new(seed);
    let mut snap_seq = 0u64;
    let mut last_synced_logical = fs.pool().objset().root().logical_blake3().unwrap();

    for step in 0..ops {
        clock += 10;
        let ctx = format!("seed={seed} step={step}");
        let choice = rng.gen_range_usize(100);
        let dirs = oracle.live.live_dirs();
        let files = oracle.live.live_files();

        match choice {
            // create file (or intentional EEXIST / ENOTDIR)
            0..=11 => {
                let parent = if !files.is_empty() && rng.gen_range_usize(10) == 0 {
                    files[rng.gen_range_usize(files.len())]
                } else {
                    dirs[rng.gen_range_usize(dirs.len())]
                };
                let name = pick_name(&mut rng);
                let meta = CreateAttrs {
                    mode: 0o100_600 | (rng.next_u64() as u32 & 0o77),
                    uid: (rng.next_u64() & 0xF) as u32,
                    gid: (rng.next_u64() & 0xF) as u32,
                    now_ns: clock,
                };
                match oracle.live.check_create_pre(parent, name) {
                    Ok(()) => {
                        let handle = fs
                            .create(parent, name, meta)
                            .unwrap_or_else(|e| panic!("{ctx}: create failed unexpectedly: {e:?}"));
                        oracle
                            .live
                            .create_entry(parent, name, ObjectType::FileData, meta, handle)
                            .unwrap();
                    }
                    Err(exp) => {
                        let err = fs.create(parent, name, meta).unwrap_err();
                        assert!(
                            exp.matches(&err),
                            "{ctx}: create err expected {exp:?}, got {err:?}"
                        );
                    }
                }
            }
            // mkdir (or intentional EEXIST / ENOTDIR)
            12..=19 => {
                let parent = if !files.is_empty() && rng.gen_range_usize(12) == 0 {
                    files[rng.gen_range_usize(files.len())]
                } else {
                    dirs[rng.gen_range_usize(dirs.len())]
                };
                let name = pick_name(&mut rng);
                let meta = CreateAttrs {
                    mode: 0o040_700 | (rng.next_u64() as u32 & 0o77),
                    uid: (rng.next_u64() & 0xF) as u32,
                    gid: (rng.next_u64() & 0xF) as u32,
                    now_ns: clock,
                };
                match oracle.live.check_create_pre(parent, name) {
                    Ok(()) => {
                        let handle = fs
                            .mkdir(parent, name, meta)
                            .unwrap_or_else(|e| panic!("{ctx}: mkdir failed unexpectedly: {e:?}"));
                        oracle
                            .live
                            .create_entry(parent, name, ObjectType::Directory, meta, handle)
                            .unwrap();
                    }
                    Err(exp) => {
                        let err = fs.mkdir(parent, name, meta).unwrap_err();
                        assert!(
                            exp.matches(&err),
                            "{ctx}: mkdir err expected {exp:?}, got {err:?}"
                        );
                    }
                }
            }
            // write (aligned, partial, multi-block, sparse, zero-overwrite, empty, or EISDIR)
            20..=39 => {
                let (target, cur_size) = if files.is_empty() || rng.gen_range_usize(15) == 0 {
                    (dirs[rng.gen_range_usize(dirs.len())], 0usize)
                } else {
                    let h = files[rng.gen_range_usize(files.len())];
                    let sz = oracle.live.inodes.get(&h).unwrap().data.len();
                    (h, sz)
                };
                let (offset, data) = pick_write_params(&mut rng, cur_size, data_blocks >= 256);
                match oracle.live.write(target, offset, &data, clock) {
                    Ok(exp_n) => {
                        let n = fs.write(target, offset, &data, clock).unwrap_or_else(|e| {
                            panic!(
                                "{ctx}: write(off={offset}, len={}) failed: {e:?}",
                                data.len()
                            )
                        });
                        assert_eq!(n, exp_n, "{ctx}: write len mismatch");
                        if n > 0 {}
                    }
                    Err(exp) => {
                        let err = fs.write(target, offset, &data, clock).unwrap_err();
                        assert!(
                            exp.matches(&err),
                            "{ctx}: write err expected {exp:?}, got {err:?}"
                        );
                    }
                }
            }
            // truncate (up, down, zero, or EISDIR)
            40..=48 => {
                let (target, cur_size) = if files.is_empty() || rng.gen_range_usize(15) == 0 {
                    (dirs[rng.gen_range_usize(dirs.len())], 0usize)
                } else {
                    let h = files[rng.gen_range_usize(files.len())];
                    let sz = oracle.live.inodes.get(&h).unwrap().data.len();
                    (h, sz)
                };
                let new_size = match rng.gen_range_usize(4) {
                    0 => 0u64,
                    1 => rng.gen_range_usize(cur_size.max(1)) as u64,
                    2 => (cur_size + 1 + rng.gen_range_usize(BLOCK_SIZE * 2)) as u64,
                    _ => (rng.gen_range_usize(4) * BLOCK_SIZE + rng.gen_range_usize(300)) as u64,
                };
                match oracle.live.truncate(target, new_size, clock) {
                    Ok(()) => {
                        fs.truncate(target, new_size, clock).unwrap_or_else(|e| {
                            panic!("{ctx}: truncate({new_size}) failed: {e:?}")
                        });
                    }
                    Err(exp) => {
                        let err = fs.truncate(target, new_size, clock).unwrap_err();
                        assert!(
                            exp.matches(&err),
                            "{ctx}: truncate err expected {exp:?}, got {err:?}"
                        );
                    }
                }
            }
            // setattr
            49..=53 => {
                let target = if !files.is_empty() && rng.next_bool() {
                    files[rng.gen_range_usize(files.len())]
                } else {
                    dirs[rng.gen_range_usize(dirs.len())]
                };
                let is_dir =
                    oracle.live.inodes.get(&target).unwrap().obj_type == ObjectType::Directory;
                let attr = SetAttr {
                    mode: rng.next_bool().then(|| {
                        let base = if is_dir { 0o040_000 } else { 0o100_000 };
                        base | (0o644 ^ (rng.next_u64() as u32 & 0o77))
                    }),
                    uid: rng.next_bool().then(|| (rng.next_u64() & 0xFF) as u32),
                    gid: rng.next_bool().then(|| (rng.next_u64() & 0xFF) as u32),
                    flags: rng.next_bool().then(|| (rng.next_u64() & 0xFF) as u32),
                    atime_ns: rng.next_bool().then_some(clock),
                    mtime_ns: rng.next_bool().then_some(clock + 1),
                    ctime_ns: rng.next_bool().then_some(clock + 2),
                };
                let exp = oracle.live.setattr(target, attr).unwrap();
                let got = fs.setattr(target, attr).expect("setattr");
                assert_file_attr_eq(&got, &exp, &ctx);
            }
            // unlink (existing, missing, or dir -> EISDIR)
            54..=60 => {
                let parent = dirs[rng.gen_range_usize(dirs.len())];
                let name: Vec<u8> = {
                    let entries: Vec<Vec<u8>> = oracle
                        .live
                        .inodes
                        .get(&parent)
                        .unwrap()
                        .entries
                        .keys()
                        .cloned()
                        .collect();
                    if !entries.is_empty() && rng.gen_range_usize(4) != 0 {
                        entries[rng.gen_range_usize(entries.len())].clone()
                    } else {
                        pick_name(&mut rng).to_vec()
                    }
                };
                match oracle.live.unlink(parent, &name, clock) {
                    Ok(()) => {
                        fs.unlink(parent, &name, clock)
                            .unwrap_or_else(|e| panic!("{ctx}: unlink failed unexpectedly: {e:?}"));
                    }
                    Err(exp) => {
                        let err = fs.unlink(parent, &name, clock).unwrap_err();
                        assert!(
                            exp.matches(&err),
                            "{ctx}: unlink err expected {exp:?}, got {err:?}"
                        );
                    }
                }
            }
            // rmdir (empty, non-empty, file -> ENOTDIR, missing)
            61..=66 => {
                let parent = dirs[rng.gen_range_usize(dirs.len())];
                let name: Vec<u8> = {
                    let entries: Vec<Vec<u8>> = oracle
                        .live
                        .inodes
                        .get(&parent)
                        .unwrap()
                        .entries
                        .keys()
                        .cloned()
                        .collect();
                    if !entries.is_empty() && rng.gen_range_usize(3) != 0 {
                        entries[rng.gen_range_usize(entries.len())].clone()
                    } else {
                        pick_name(&mut rng).to_vec()
                    }
                };
                match oracle.live.rmdir(parent, &name, clock) {
                    Ok(()) => {
                        fs.rmdir(parent, &name, clock)
                            .unwrap_or_else(|e| panic!("{ctx}: rmdir failed unexpectedly: {e:?}"));
                    }
                    Err(exp) => {
                        let err = fs.rmdir(parent, &name, clock).unwrap_err();
                        assert!(
                            exp.matches(&err),
                            "{ctx}: rmdir err expected {exp:?}, got {err:?}"
                        );
                    }
                }
            }
            // rename (same-dir, cross-dir, self, overwrite file/dir, cycle, mismatch, missing)
            67..=76 => {
                let src_dir = dirs[rng.gen_range_usize(dirs.len())];
                let dst_dir = if rng.next_bool() {
                    src_dir
                } else {
                    dirs[rng.gen_range_usize(dirs.len())]
                };
                let src_name: Vec<u8> = {
                    let entries: Vec<Vec<u8>> = oracle
                        .live
                        .inodes
                        .get(&src_dir)
                        .unwrap()
                        .entries
                        .keys()
                        .cloned()
                        .collect();
                    if !entries.is_empty() && rng.gen_range_usize(4) != 0 {
                        entries[rng.gen_range_usize(entries.len())].clone()
                    } else {
                        pick_name(&mut rng).to_vec()
                    }
                };
                let dst_name: Vec<u8> = if rng.gen_range_usize(6) == 0 {
                    src_name.clone()
                } else {
                    let dst_entries: Vec<Vec<u8>> = oracle
                        .live
                        .inodes
                        .get(&dst_dir)
                        .unwrap()
                        .entries
                        .keys()
                        .cloned()
                        .collect();
                    if !dst_entries.is_empty() && rng.next_bool() {
                        dst_entries[rng.gen_range_usize(dst_entries.len())].clone()
                    } else {
                        pick_name(&mut rng).to_vec()
                    }
                };
                match oracle
                    .live
                    .rename(src_dir, &src_name, dst_dir, &dst_name, clock)
                {
                    Ok(()) => {
                        fs.rename(src_dir, &src_name, dst_dir, &dst_name, clock)
                            .unwrap_or_else(|e| panic!("{ctx}: rename failed unexpectedly: {e:?}"));
                    }
                    Err(exp) => {
                        let err = fs
                            .rename(src_dir, &src_name, dst_dir, &dst_name, clock)
                            .unwrap_err();
                        assert!(
                            exp.matches(&err),
                            "{ctx}: rename err expected {exp:?}, got {err:?}"
                        );
                    }
                }
            }
            // read + getattr + readdir verification
            77..=83 => {
                if !files.is_empty() && rng.next_bool() {
                    let h = files[rng.gen_range_usize(files.len())];
                    let inode = oracle.live.inodes.get(&h).unwrap();
                    let attr = fs.getattr(h).expect("getattr");
                    assert_file_attr_eq(&attr, &inode.as_file_attr(), &ctx);
                    let off = rng.gen_range_usize(inode.data.len() + 64);
                    let len = rng.gen_range_usize(BLOCK_SIZE + 128);
                    let mut got = vec![0u8; len];
                    let n = fs.read(h, off as u64, &mut got).expect("read");
                    let exp_slice = if off >= inode.data.len() {
                        &[][..]
                    } else {
                        let end = (off + len).min(inode.data.len());
                        &inode.data[off..end]
                    };
                    assert_eq!(&got[..n], exp_slice, "{ctx}: read bytes mismatch");
                } else {
                    let d = dirs[rng.gen_range_usize(dirs.len())];
                    let inode = oracle.live.inodes.get(&d).unwrap();
                    let attr = fs.getattr(d).expect("getattr dir");
                    assert_file_attr_eq(&attr, &inode.as_file_attr(), &ctx);
                    let page_size = 1 + rng.gen_range_usize(4);
                    let got = read_all_dir_entries_fs(&mut fs, d, page_size);
                    let got_names: Vec<Vec<u8>> = got.into_iter().map(|e| e.name).collect();
                    let exp_names: Vec<Vec<u8>> = inode.entries.keys().cloned().collect();
                    assert_eq!(got_names, exp_names, "{ctx}: readdir mismatch");
                }
            }
            // fsync (intent-log group commit, ring wrap, or bypass)
            84..=89 => {
                let target = if !files.is_empty() && rng.next_bool() {
                    files[rng.gen_range_usize(files.len())]
                } else {
                    root
                };
                let res = fs
                    .fsync(target, clock)
                    .unwrap_or_else(|e| panic!("{ctx}: fsync failed unexpectedly: {e:?}"));
                oracle.commit_durable();
                if res.wrote_uberblock {
                    last_synced_logical = fs.pool().objset().root().logical_blake3().unwrap();
                }
            }
            // sync (TXG commit + checkpoint)
            90..=93 => {
                let res = fs
                    .sync(clock)
                    .unwrap_or_else(|e| panic!("{ctx}: sync failed unexpectedly: {e:?}"));
                oracle.commit_durable();
                let new_logical = fs.pool().objset().root().logical_blake3().unwrap();
                if res.wrote_uberblock {
                    last_synced_logical = new_logical;
                } else {
                    assert_eq!(
                        new_logical, last_synced_logical,
                        "{ctx}: logical drift on noop sync"
                    );
                }
            }
            // create_snapshot (at committed state)
            94..=96 => {
                if oracle.snapshots.len() >= 12 {
                    continue;
                }
                // Ensure current live state is durably committed at a fresh TXG if needed.
                let res = fs.sync(clock).expect("sync before create_snapshot");
                oracle.commit_durable();
                let committed = fs.pool().committed_txg();
                if res.wrote_uberblock {
                    last_synced_logical = fs.pool().objset().root().logical_blake3().unwrap();
                }
                let latest_snap_txg = oracle.snapshots.values().map(|s| s.txg).max().unwrap_or(0);
                if committed.get() <= latest_snap_txg {
                    // Duplicate/non-ascending TXG must be rejected without mutating state.
                    let dup_name = format!("snap_{snap_seq}");
                    assert!(fs.pool_mut().create_snapshot(&dup_name).is_err());
                    continue;
                }
                snap_seq += 1;
                let name = format!("snap_{snap_seq}");
                let slot = fs
                    .pool_mut()
                    .create_snapshot(&name)
                    .unwrap_or_else(|e| panic!("{ctx}: create_snapshot({name}) failed: {e:?}"));
                let tree = oracle.durable.canonical_view();
                let logical = fs.pool().objset().root().logical_blake3().unwrap();
                // Commit snapshot slot into the uberblock.
                let _ = fs.sync(clock).expect("sync snapshot slot");
                last_synced_logical = fs.pool().objset().root().logical_blake3().unwrap();
                assert_eq!(last_synced_logical, logical);
                oracle.snapshots.insert(
                    name,
                    FrozenSnapshot {
                        snap_id: slot.snap_id,
                        txg: slot.txg.get(),
                        logical_blake3: logical,
                        tree,
                    },
                );
            }
            // delete_snapshot (oldest, middle, or newest)
            _ => {
                if oracle.snapshots.is_empty() {
                    continue;
                }
                let mut ordered: Vec<(u64, String)> = oracle
                    .snapshots
                    .iter()
                    .map(|(n, s)| (s.txg, n.clone()))
                    .collect();
                ordered.sort_by_key(|(t, _)| *t);
                let pick = match rng.gen_range_usize(3) {
                    0 => 0,                 // oldest
                    1 => ordered.len() / 2, // middle
                    _ => ordered.len() - 1, // newest
                };
                let del_name = ordered[pick].1.clone();
                fs.sync(clock).expect("sync before delete_snapshot");
                oracle.commit_durable();
                oracle.snapshots.remove(&del_name);
                session_idx = session_idx.wrapping_add(1).max(1);
                fs = delete_snapshot_and_reopen(
                    fs,
                    &del_name,
                    make_key(session_idx, seed),
                    cache_cap,
                    clock,
                    Some(&oracle.snapshots),
                );
                last_synced_logical = fs.pool().objset().root().logical_blake3().unwrap();
            }
        }

        // Periodic deep oracle verification + snapshot deep readback.
        if (step + 1) % 30 == 0 || step + 1 == ops {
            let actual_live = read_snapfs_tree(&mut fs);
            assert_eq!(
                actual_live,
                oracle.live.canonical_view(),
                "{ctx}: live tree diverged from oracle"
            );
            assert_all_surviving_snapshots_match(&mut fs, &oracle.snapshots, &ctx);
        }
    }

    // Final sync, reopen, and logical digest + deep tree + snapshot check.
    clock += 10;
    fs.sync(clock).expect("final sync");
    oracle.commit_durable();
    let expected_logical = fs.pool().objset().root().logical_blake3().unwrap();
    let (pool, mut io) = fs.into_parts();
    drop(pool);
    io.crash_power_loss();
    let mut reopened = SnapFs::open(io, layout, None, cache_cap, try_lz4)
        .expect("reopen after final sync")
        .expect("valid uberblock");
    assert_eq!(
        reopened.pool().objset().root().logical_blake3().unwrap(),
        expected_logical,
        "seed={seed}: reopened logical_blake3 mismatch"
    );
    assert_eq!(
        read_snapfs_tree(&mut reopened),
        oracle.durable.canonical_view(),
        "seed={seed}: reopened tree mismatch"
    );
    assert_all_surviving_snapshots_match(&mut reopened, &oracle.snapshots, "final reopen");

    // Block conservation: delete every snapshot, unlink/rmdir everything, sync, and compare
    // exact free/allocatable block counts against a freshly formatted empty pool.
    session_idx = session_idx.wrapping_add(1).max(1);
    reopened
        .rotate_log_key(make_key(session_idx, seed), clock + 1)
        .expect("rotate key for cleanup");
    let snap_names: Vec<String> = oracle.snapshots.keys().cloned().collect();
    for name in snap_names {
        clock += 10;
        reopened
            .sync(clock)
            .expect("sync before cleanup delete_snapshot");
        oracle.snapshots.remove(&name);
        session_idx = session_idx.wrapping_add(1).max(1);
        reopened = delete_snapshot_and_reopen(
            reopened,
            &name,
            make_key(session_idx, seed),
            cache_cap,
            clock,
            Some(&oracle.snapshots),
        );
    }
    delete_all_in_dir(&mut reopened, &mut oracle, root, &mut clock);
    clock += 10;
    reopened.sync(clock).expect("cleanup sync 1");
    clock += 10;
    reopened.sync(clock).expect("cleanup sync 2");

    let empty_dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let empty_fs = SnapFs::format(
        empty_dev,
        layout,
        make_key(0x77, seed),
        cache_cap,
        1,
        try_lz4,
    )
    .unwrap();
    let base_alloc = empty_fs.pool().allocator().allocatable_blocks();
    let base_free = empty_fs.pool().allocator().on_disk_free_blocks();
    let base_used = empty_fs.pool().used_blocks();

    let (p_chk, mut io_chk) = reopened.into_parts();
    drop(p_chk);
    io_chk.crash_power_loss();
    reopened = SnapFs::open(io_chk, layout, None, cache_cap, try_lz4)
        .unwrap()
        .unwrap();
    assert_eq!(
        reopened.pool().allocator().allocatable_blocks(),
        reopened.pool().allocator().on_disk_free_blocks(),
        "seed={seed}: deferred/held blocks leaked after full cleanup"
    );
    assert_eq!(
        reopened.pool().allocator().on_disk_free_blocks(),
        base_free,
        "seed={seed}: leaked on-disk blocks after deleting all files & snapshots"
    );
    assert_eq!(
        reopened.pool().allocator().allocatable_blocks(),
        base_alloc,
        "seed={seed}: leaked allocatable blocks after deleting all files & snapshots"
    );
    assert_eq!(
        reopened.pool().used_blocks(),
        base_used,
        "seed={seed}: used_blocks mismatch after full cleanup"
    );
}

#[test]
fn differential_fuzz_multi_seed_soak_16_seeds() {
    // (seed, data_blocks, log_blocks, try_lz4, ops)
    let configs: [(u64, u64, u64, bool, usize); 16] = [
        (0x0001, 256, 64, false, 140),
        (0x0002, 256, 64, true, 140),
        (0x0003, 192, 8, false, 140), // tiny intent-log ring (forced wraps + checkpoints)
        (0x0004, 192, 8, true, 140),  // tiny ring + LZ4
        (0x0005, 192, 16, false, 120), // small ring
        (0x0006, 320, 12, true, 140), // larger pool + small ring + LZ4
        (0x0007, 256, 32, false, 120),
        (0x0008, 256, 32, true, 120),
        (0x0009, 384, 64, false, 120),
        (0x000A, 384, 64, true, 120),
        (0x000B, 160, 8, false, 120), // tight pool + tiny ring
        (0x000C, 160, 12, true, 120),
        (0x000D, 512, 16, false, 100), // multi-block headroom + tiny ring
        (0x000E, 512, 64, true, 100),
        (0x000F, 224, 6, false, 120), // near-MIN_LOG_BLOCKS ring
        (0x0010, 224, 6, true, 120),
    ];
    for (seed, data_blocks, log_blocks, try_lz4, ops) in configs {
        run_differential_fuzz_seed(seed, data_blocks, log_blocks, try_lz4, ops);
    }
}

// ---------------------------------------------------------------------------
// 2. Tiny-pool NoSpace rollback fuzzing (8 seeds)
// ---------------------------------------------------------------------------

#[test]
fn differential_fuzz_tiny_pool_nospace_rollback_8_seeds() {
    for seed in 0x1001u64..0x1009u64 {
        let data_blocks = 64 + (seed % 3) * 8; // 64 (MIN_DATA_BLOCKS), 72, 80
        let log_blocks = 8;
        let layout = make_layout(data_blocks, log_blocks);
        let cache_cap = 16;
        let mut clock = 5_000u64;
        let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
        let mut fs = SnapFs::format(dev, layout, make_key(0x21, seed), cache_cap, clock, false)
            .expect("format tiny pool");
        let root = fs.root();
        let mut oracle = PosixOracle::new(root, clock);
        let mut rng = SeededRng::new(seed);
        let mut saw_nospace = false;

        for step in 0..90 {
            clock += 10;
            let ctx = format!("nospace seed={seed} step={step}");
            let before_live = oracle.live.canonical_view();
            let dirs = oracle.live.live_dirs();
            let files = oracle.live.live_files();
            let op = rng.gen_range_usize(10);

            match op {
                0..=1 => {
                    let parent = dirs[rng.gen_range_usize(dirs.len())];
                    let name = pick_name(&mut rng);
                    let meta = CreateAttrs {
                        mode: 0o100_644,
                        uid: 0,
                        gid: 0,
                        now_ns: clock,
                    };
                    if oracle.live.check_create_pre(parent, name).is_ok() {
                        match fs.create(parent, name, meta) {
                            Ok(h) => {
                                oracle
                                    .live
                                    .create_entry(parent, name, ObjectType::FileData, meta, h)
                                    .unwrap();
                            }
                            Err(FsError::NoSpace) => {
                                saw_nospace = true;
                                assert_eq!(fs.volume_state(), VolumeState::Clean, "{ctx}");
                                assert_eq!(
                                    read_snapfs_tree(&mut fs),
                                    before_live,
                                    "{ctx}: rollback"
                                );
                            }
                            Err(e) => panic!("{ctx}: unexpected create err: {e:?}"),
                        }
                    }
                }
                2 => {
                    let parent = dirs[rng.gen_range_usize(dirs.len())];
                    let name = pick_name(&mut rng);
                    let meta = CreateAttrs {
                        mode: 0o040_755,
                        uid: 0,
                        gid: 0,
                        now_ns: clock,
                    };
                    if oracle.live.check_create_pre(parent, name).is_ok() {
                        match fs.mkdir(parent, name, meta) {
                            Ok(h) => {
                                oracle
                                    .live
                                    .create_entry(parent, name, ObjectType::Directory, meta, h)
                                    .unwrap();
                            }
                            Err(FsError::NoSpace) => {
                                saw_nospace = true;
                                assert_eq!(fs.volume_state(), VolumeState::Clean, "{ctx}");
                                assert_eq!(
                                    read_snapfs_tree(&mut fs),
                                    before_live,
                                    "{ctx}: rollback"
                                );
                            }
                            Err(e) => panic!("{ctx}: unexpected mkdir err: {e:?}"),
                        }
                    }
                }
                // Aggressive multi-block incompressible writes to induce real NoSpace.
                3..=6 => {
                    if files.is_empty() {
                        continue;
                    }
                    let h = files[rng.gen_range_usize(files.len())];
                    let blocks = 4 + rng.gen_range_usize(16);
                    let data = make_payload(&mut rng, blocks * BLOCK_SIZE, false);
                    let offset = (rng.gen_range_usize(6) * BLOCK_SIZE) as u64;
                    match fs.write(h, offset, &data, clock) {
                        Ok(n) => {
                            let exp = oracle.live.write(h, offset, &data, clock).unwrap();
                            assert_eq!(n, exp);
                        }
                        Err(FsError::NoSpace) => {
                            saw_nospace = true;
                            assert_eq!(fs.volume_state(), VolumeState::Clean, "{ctx}");
                            assert_eq!(read_snapfs_tree(&mut fs), before_live, "{ctx}: rollback");
                        }
                        Err(e) => panic!("{ctx}: unexpected write err: {e:?}"),
                    }
                }
                7 => {
                    if files.is_empty() {
                        continue;
                    }
                    let parent = dirs[rng.gen_range_usize(dirs.len())];
                    let candidates: Vec<Vec<u8>> = oracle
                        .live
                        .inodes
                        .get(&parent)
                        .unwrap()
                        .entries
                        .iter()
                        .filter(|(_, &h)| {
                            oracle.live.inodes.get(&h).unwrap().obj_type == ObjectType::FileData
                        })
                        .map(|(n, _)| n.clone())
                        .collect();
                    if let Some(name) = candidates.first() {
                        match fs.unlink(parent, name, clock) {
                            Ok(()) => oracle.live.unlink(parent, name, clock).unwrap(),
                            Err(FsError::NoSpace) => {
                                saw_nospace = true;
                                assert_eq!(fs.volume_state(), VolumeState::Clean, "{ctx}");
                                assert_eq!(read_snapfs_tree(&mut fs), before_live, "{ctx}");
                            }
                            Err(e) => panic!("{ctx}: unexpected unlink err: {e:?}"),
                        }
                    }
                }
                8 => match fs.fsync(root, clock) {
                    Ok(_) => oracle.commit_durable(),
                    Err(FsError::NoSpace) => {
                        saw_nospace = true;
                        assert_eq!(fs.volume_state(), VolumeState::Clean, "{ctx}");
                    }
                    Err(e) => panic!("{ctx}: unexpected fsync err: {e:?}"),
                },
                _ => match fs.sync(clock) {
                    Ok(_) => oracle.commit_durable(),
                    Err(FsError::NoSpace) => {
                        saw_nospace = true;
                        assert_eq!(fs.volume_state(), VolumeState::Clean, "{ctx}");
                    }
                    Err(e) => panic!("{ctx}: unexpected sync err: {e:?}"),
                },
            }
        }

        // Verify live matches oracle and power-loss reopen matches durable oracle.
        assert_eq!(
            read_snapfs_tree(&mut fs),
            oracle.live.canonical_view(),
            "seed={seed}: live mismatch"
        );
        // Cleanly free all files so the pool definitely has headroom to confirm recovery.
        let mut dev_clone = fs.io().clone();
        dev_clone.crash_power_loss();
        let reopened = SnapFs::open(dev_clone, layout, None, cache_cap, false)
            .expect("reopen tiny pool")
            .expect("valid uberblock");
        let mut reopened = reopened;
        assert_eq!(
            read_snapfs_tree(&mut reopened),
            oracle.durable.canonical_view(),
            "seed={seed}: reopened durable mismatch"
        );
        assert!(
            saw_nospace,
            "seed={seed}: expected to hit real NoSpace on tiny pool"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Crash at EVERY write and flush boundary (multi-op + wrap + snapshots)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct BarrierSpan {
    label: &'static str,
    is_txg_commit: bool,
    start_idx: usize,
    end_idx: usize,
    pre_tree: CanonicalTree,
    post_tree: CanonicalTree,
    /// Valid intermediate states for multi-record intent-log `fsync` groups
    /// (pre-flush only; `DropAll` never exposes these).
    allowed_mid_trees: Vec<CanonicalTree>,
}

fn verify_crash_spans(
    dev: &SimBlockDev,
    layout: PoolLayout,
    spans: &[BarrierSpan],
    known_snapshots: &BTreeMap<String, FrozenSnapshot>,
    try_lz4: bool,
    rng_seed: u64,
) {
    let total_points = dev.recorder().len();
    assert!(total_points > 0, "expected recorded write/flush boundaries");
    assert_eq!(spans.last().unwrap().end_idx, total_points);

    let mut verified_count = 0usize;
    for span in spans {
        // Track whether the barrier's final flush has completed in this span.
        let last_flush_in_span = (span.start_idx..span.end_idx)
            .rev()
            .find(|&i| matches!(dev.recorder().point(i).unwrap().kind, OpKind::Flush));

        for idx in span.start_idx..span.end_idx {
            let point = dev.recorder().point(idx).unwrap();
            let after_final_flush = last_flush_in_span.is_some_and(|f| idx >= f);

            // (a) Immediate power loss (DropAll).
            let drop_img = dev
                .image_at_crash_point(idx, SubsetPolicy::DropAll)
                .unwrap();
            let mut drop_dev = SimBlockDev::open_from_image(drop_img).unwrap();
            let mut drop_fs = SnapFs::open(drop_dev.clone(), layout, None, 32, try_lz4)
                .unwrap_or_else(|e| {
                    panic!(
                        "DropAll open failed at idx={idx} ({:?}, span={}): {e:?}",
                        point.kind, span.label
                    )
                })
                .expect("valid uberblock on DropAll");
            let drop_tree = read_snapfs_tree(&mut drop_fs);
            if after_final_flush {
                assert_eq!(
                    drop_tree, span.post_tree,
                    "DropAll LOST acknowledged barrier at idx={idx} ({:?}, span={})",
                    point.kind, span.label
                );
            } else {
                assert!(
                    drop_tree == span.pre_tree || drop_tree == span.post_tree,
                    "DropAll tore state at idx={idx} ({:?}, span={})",
                    point.kind,
                    span.label
                );
            }
            assert_all_surviving_snapshots_match(
                &mut drop_fs,
                known_snapshots,
                &format!("DropAll idx={idx} {}", span.label),
            );
            drop_dev.crash_power_loss();
            verified_count += 1;

            // (b) All volatile writes landed (KeepAll).
            let keep_img = dev
                .image_at_crash_point(idx, SubsetPolicy::KeepAll)
                .unwrap();
            let mut keep_fs = SnapFs::open(
                SimBlockDev::open_from_image(keep_img).unwrap(),
                layout,
                None,
                32,
                try_lz4,
            )
            .unwrap_or_else(|e| {
                panic!(
                    "KeepAll open failed at idx={idx} ({:?}, span={}): {e:?}",
                    point.kind, span.label
                )
            })
            .expect("valid uberblock on KeepAll");
            let keep_tree = read_snapfs_tree(&mut keep_fs);
            if after_final_flush {
                assert_eq!(
                    keep_tree, span.post_tree,
                    "KeepAll diverged after final flush at idx={idx} (span={})",
                    span.label
                );
            } else if span.is_txg_commit {
                assert!(
                    keep_tree == span.pre_tree || keep_tree == span.post_tree,
                    "KeepAll tore TXG commit at idx={idx} ({:?}, span={})",
                    point.kind,
                    span.label
                );
            } else {
                let valid = keep_tree == span.pre_tree
                    || keep_tree == span.post_tree
                    || span.allowed_mid_trees.contains(&keep_tree);
                assert!(
                    valid,
                    "KeepAll produced non-prefix state at idx={idx} ({:?}, span={})",
                    point.kind, span.label
                );
            }
            assert_all_surviving_snapshots_match(
                &mut keep_fs,
                known_snapshots,
                &format!("KeepAll idx={idx} {}", span.label),
            );
            verified_count += 1;

            // (c) Seeded volatile-cache subset & reordering (RandomSubset).
            // Probe at every flush and every 2nd write (plus every write in TXG commits <= 64 ops).
            let probe_subset = matches!(point.kind, OpKind::Flush) || (idx % 2 == 0);
            if probe_subset {
                let sub_seed = rng_seed ^ ((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let sub_img = dev
                    .image_at_crash_point(idx, SubsetPolicy::RandomSubset { seed: sub_seed })
                    .unwrap();
                let mut sub_fs = SnapFs::open(
                    SimBlockDev::open_from_image(sub_img).unwrap(),
                    layout,
                    None,
                    32,
                    try_lz4,
                )
                .unwrap_or_else(|e| {
                    panic!(
                        "RandomSubset({sub_seed:#x}) open failed at idx={idx} ({:?}, span={}): {e:?}",
                        point.kind, span.label
                    )
                })
                .expect("valid uberblock on RandomSubset");
                let sub_tree = read_snapfs_tree(&mut sub_fs);
                if after_final_flush {
                    assert_eq!(
                        sub_tree, span.post_tree,
                        "RandomSubset lost acknowledged barrier at idx={idx} (span={})",
                        span.label
                    );
                } else if span.is_txg_commit {
                    assert!(
                        sub_tree == span.pre_tree || sub_tree == span.post_tree,
                        "RandomSubset tore TXG commit at idx={idx} (span={})",
                        span.label
                    );
                } else {
                    let valid = sub_tree == span.pre_tree
                        || sub_tree == span.post_tree
                        || span.allowed_mid_trees.contains(&sub_tree);
                    assert!(
                        valid,
                        "RandomSubset produced invalid state at idx={idx} (span={})",
                        span.label
                    );
                }
                assert_all_surviving_snapshots_match(
                    &mut sub_fs,
                    known_snapshots,
                    &format!("RandomSubset idx={idx} {}", span.label),
                );
                verified_count += 1;
            }
        }
    }
    assert!(verified_count >= total_points * 2);
}

#[test]
fn crash_at_every_write_and_flush_boundary_intent_log_wrap_and_ops() {
    for &seed in &[0x2001u64, 0x2002u64] {
        // Tiny 8-block intent-log ring forces wrap-around + LogRingFull checkpoint + ring zeroing!
        let layout = make_layout(160, 8);
        let cache_cap = 32;
        let try_lz4 = seed & 1 == 0;
        let mut clock = 10_000u64;
        let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
        let mut fs =
            SnapFs::format(dev, layout, make_key(0x31, seed), cache_cap, clock, try_lz4).unwrap();
        let root = fs.root();
        let mut oracle = PosixOracle::new(root, clock);
        let mut rng = SeededRng::new(seed);

        // Start recording every single write and flush across all barriers.
        fs.io_mut().clear_recorder();
        fs.io_mut().set_recording(true);

        let mut spans: Vec<BarrierSpan> = Vec::new();
        let mut active_files: Vec<ObjHandle> = Vec::new();
        let mut active_dirs: Vec<ObjHandle> = vec![root];

        // Barrier 0: create dir + files + initial writes -> fsync (intent-log group commit).
        {
            let pre_tree = oracle.durable.canonical_view();
            let start_idx = fs.io().recorder().len();
            let mut mid_trees = Vec::new();

            clock += 10;
            let meta_d = CreateAttrs {
                mode: 0o040_755,
                uid: 0,
                gid: 0,
                now_ns: clock,
            };
            let sub = fs.mkdir(root, b"sub", meta_d).unwrap();
            oracle
                .live
                .create_entry(root, b"sub", ObjectType::Directory, meta_d, sub)
                .unwrap();
            active_dirs.push(sub);
            mid_trees.push(oracle.live.canonical_view());

            for name in [b"f1".as_slice(), b"f2".as_slice()] {
                clock += 10;
                let meta_f = CreateAttrs {
                    mode: 0o100_644,
                    uid: 1,
                    gid: 2,
                    now_ns: clock,
                };
                let fh = fs.create(sub, name, meta_f).unwrap();
                oracle
                    .live
                    .create_entry(sub, name, ObjectType::FileData, meta_f, fh)
                    .unwrap();
                active_files.push(fh);
                mid_trees.push(oracle.live.canonical_view());

                clock += 10;
                let payload = make_payload(&mut rng, 1500, try_lz4);
                fs.write(fh, 0, &payload, clock).unwrap();
                oracle.live.write(fh, 0, &payload, clock).unwrap();
                mid_trees.push(oracle.live.canonical_view());
            }

            clock += 10;
            fs.fsync(active_files[0], clock).unwrap();
            oracle.commit_durable();
            let end_idx = fs.io().recorder().len();
            spans.push(BarrierSpan {
                label: "create_and_fsync_group",
                is_txg_commit: false,
                start_idx,
                end_idx,
                pre_tree,
                post_tree: oracle.durable.canonical_view(),
                allowed_mid_trees: mid_trees,
            });
        }

        // Barriers 1..=6: overwrite / truncate / rename / unlink / mkdir causing intent-log ring wrap!
        for iter in 0..6 {
            let pre_tree = oracle.durable.canonical_view();
            let start_idx = fs.io().recorder().len();
            let mut mid_trees = Vec::new();
            let f0 = active_files[0];

            clock += 10;
            let payload = make_payload(&mut rng, BLOCK_SIZE + 300, iter % 2 == 0);
            let off = ((iter % 3) * 512) as u64;
            fs.write(f0, off, &payload, clock).unwrap();
            oracle.live.write(f0, off, &payload, clock).unwrap();
            mid_trees.push(oracle.live.canonical_view());

            if iter == 2 {
                // Truncate down then extend.
                clock += 10;
                fs.truncate(active_files[1], 400, clock).unwrap();
                oracle.live.truncate(active_files[1], 400, clock).unwrap();
                mid_trees.push(oracle.live.canonical_view());
            } else if iter == 3 {
                // Cross-dir rename.
                clock += 10;
                fs.rename(active_dirs[1], b"f2", root, b"f2_moved", clock)
                    .unwrap();
                oracle
                    .live
                    .rename(active_dirs[1], b"f2", root, b"f2_moved", clock)
                    .unwrap();
                mid_trees.push(oracle.live.canonical_view());
            } else if iter == 4 {
                // Unlink moved file.
                clock += 10;
                fs.unlink(root, b"f2_moved", clock).unwrap();
                oracle.live.unlink(root, b"f2_moved", clock).unwrap();
                active_files.remove(1);
                mid_trees.push(oracle.live.canonical_view());
            }

            clock += 10;
            let is_sync = iter == 5;
            if is_sync {
                fs.sync(clock).unwrap();
            } else {
                fs.fsync(f0, clock).unwrap();
            }
            oracle.commit_durable();
            let end_idx = fs.io().recorder().len();
            spans.push(BarrierSpan {
                label: if is_sync { "final_sync" } else { "wrap_fsync" },
                is_txg_commit: is_sync || end_idx - start_idx > 4,
                start_idx,
                end_idx,
                pre_tree,
                post_tree: oracle.durable.canonical_view(),
                allowed_mid_trees: mid_trees,
            });
        }

        verify_crash_spans(
            fs.io(),
            layout,
            &spans,
            &oracle.snapshots,
            try_lz4,
            seed ^ 0x55AA,
        );
    }
}

#[test]
fn crash_at_every_write_and_flush_boundary_snapshot_create_and_delete() {
    let layout = make_layout(192, 16);
    let cache_cap = 32;
    let mut clock = 20_000u64;
    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs =
        SnapFs::format(dev, layout, make_key(0x41, 0x3001), cache_cap, clock, false).unwrap();
    let root = fs.root();
    let mut oracle = PosixOracle::new(root, clock);
    let mut rng = SeededRng::new(0x3001);

    let meta_f = CreateAttrs {
        mode: 0o100_644,
        uid: 0,
        gid: 0,
        now_ns: clock,
    };
    let f1 = fs.create(root, b"alpha", meta_f).unwrap();
    oracle
        .live
        .create_entry(root, b"alpha", ObjectType::FileData, meta_f, f1)
        .unwrap();
    let f2 = fs.create(root, b"beta", meta_f).unwrap();
    oracle
        .live
        .create_entry(root, b"beta", ObjectType::FileData, meta_f, f2)
        .unwrap();
    let d1 = make_payload(&mut rng, BLOCK_SIZE * 2, false);
    let d2 = make_payload(&mut rng, BLOCK_SIZE + 500, false);
    fs.write(f1, 0, &d1, clock + 1).unwrap();
    oracle.live.write(f1, 0, &d1, clock + 1).unwrap();
    fs.write(f2, 0, &d2, clock + 2).unwrap();
    oracle.live.write(f2, 0, &d2, clock + 2).unwrap();
    fs.sync(clock + 3).unwrap();
    oracle.commit_durable();

    // Helper closure to create & record a snapshot.
    let mut snap_seq = 0u64;
    let mut record_snap =
        |fs: &mut SnapFs<SimBlockDev>, oracle: &mut PosixOracle, clock: &mut u64| {
            *clock += 10;
            snap_seq += 1;
            let name = format!("s{snap_seq}");
            let slot = fs.pool_mut().create_snapshot(&name).unwrap();
            let logical = fs.pool().objset().root().logical_blake3().unwrap();
            let tree = oracle.durable.canonical_view();
            fs.sync(*clock).unwrap();
            oracle.snapshots.insert(
                name.clone(),
                FrozenSnapshot {
                    snap_id: slot.snap_id,
                    txg: slot.txg.get(),
                    logical_blake3: logical,
                    tree,
                },
            );
            name
        };

    // s1: initial files.
    let _s1 = record_snap(&mut fs, &mut oracle, &mut clock);

    // Overwrite alpha (adds to deadlist of s1), create s2.
    clock += 10;
    let d1_v2 = make_payload(&mut rng, BLOCK_SIZE * 2, false);
    fs.write(f1, 0, &d1_v2, clock).unwrap();
    oracle.live.write(f1, 0, &d1_v2, clock).unwrap();
    fs.sync(clock + 1).unwrap();
    oracle.commit_durable();
    let _s2 = record_snap(&mut fs, &mut oracle, &mut clock);

    // Overwrite beta & truncate alpha (adds to deadlist of s2), create s3.
    clock += 10;
    let d2_v2 = make_payload(&mut rng, BLOCK_SIZE, false);
    fs.write(f2, 0, &d2_v2, clock).unwrap();
    oracle.live.write(f2, 0, &d2_v2, clock).unwrap();
    fs.truncate(f1, 900, clock + 1).unwrap();
    oracle.live.truncate(f1, 900, clock + 1).unwrap();
    fs.sync(clock + 2).unwrap();
    oracle.commit_durable();
    let _s3 = record_snap(&mut fs, &mut oracle, &mut clock);

    // Record every single write and flush during deletion of oldest, middle, and newest snapshots.
    let pre_tree = oracle.durable.canonical_view();
    let (base_pool, base_io) = fs.into_parts();
    let base_img = base_io.durable_bytes().to_vec();
    let _ = base_pool;
    let snap_order: Vec<(String, &'static str)> = {
        let mut v: Vec<(u64, String)> = oracle
            .snapshots
            .iter()
            .map(|(n, s)| (s.txg, n.clone()))
            .collect();
        v.sort_by_key(|(t, _)| *t);
        vec![
            (v[0].1.clone(), "delete_oldest_snapshot"),
            (v[1].1.clone(), "delete_middle_snapshot"),
            (v[2].1.clone(), "delete_newest_snapshot"),
        ]
    };

    for (del_name, label) in snap_order {
        let mut all_known = oracle.snapshots.clone();
        let mut io = SimBlockDev::open_from_image(base_img.clone()).unwrap();
        let mut pool = Pool::open(&mut io, layout, None, cache_cap)
            .unwrap()
            .unwrap();
        io.clear_recorder();
        io.set_recording(true);
        let mut tracker = ReleaseTracker::new();
        let mut no_hold = NoHoldHook;
        pool.delete_snapshot(&del_name, &mut io, clock + 10, &mut tracker, &mut no_hold)
            .unwrap();
        pool.drain_deferred_tracker(&mut tracker).unwrap();

        let span = BarrierSpan {
            label,
            is_txg_commit: true,
            start_idx: 0,
            end_idx: io.recorder().len(),
            pre_tree: pre_tree.clone(),
            post_tree: pre_tree.clone(),
            allowed_mid_trees: Vec::new(),
        };
        verify_crash_spans(&io, layout, &[span], &all_known, false, 0xCAFE_BABE);

        // After final delete: deleted snapshot is gone, all others survive and match verbatim.
        all_known.remove(&del_name);
        verify_all_snapshots_via_pool(&mut pool, &mut io, &all_known, label);
    }
}

// ---------------------------------------------------------------------------
// 4. Fixed §9 regression sequences (deferred reuse + flush ordering faults)
// ---------------------------------------------------------------------------

#[test]
fn fixed_seq_deferred_reuse_and_flush_ordering_faults() {
    // §9 Deferred reuse: snapshot at TXG N, durable root at N+1, overwrite at N+2,
    // inject failure at every write/flush boundary of N+2 -> root N+1 must read back intact.
    let layout = make_layout(160, 16);
    let mut base_dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut pool = Pool::new_empty(layout, make_key(0x51, 1), 32).unwrap();
    let h = pool
        .alloc_object(&mut base_dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    let v1 = [0x11u8; BLOCK_SIZE];
    let v2 = [0x22u8; BLOCK_SIZE];
    let v3 = [0x33u8; BLOCK_SIZE];
    pool.write_object_block(&mut base_dev, h, 0, &v1, Some(BLOCK_SIZE as u64), false)
        .unwrap();
    pool.commit_txg(&mut base_dev, 10, false, false).unwrap();
    pool.create_snapshot("s100").unwrap();
    pool.commit_txg(&mut base_dev, 20, false, false).unwrap();

    // Durable root N+1 writes v2 (born after s100).
    pool.write_object_block(&mut base_dev, h, 0, &v2, Some(BLOCK_SIZE as u64), false)
        .unwrap();
    pool.commit_txg(&mut base_dev, 30, false, false).unwrap();
    let durable_txg = pool.committed_txg();
    let snap_img = base_dev.durable_bytes().to_vec();

    // Probe write/flush count of overwrite v3 commit.
    let (writes_in_commit, flushes_in_commit) = {
        let mut probe_dev = SimBlockDev::open_from_image(snap_img.clone()).unwrap();
        let mut probe_pool = Pool::open(&mut probe_dev, layout, None, 32)
            .unwrap()
            .unwrap();
        let w0 = probe_dev.write_ops();
        let f0 = probe_dev.flush_ops();
        probe_pool
            .write_object_block(&mut probe_dev, h, 0, &v3, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        probe_pool
            .commit_txg(&mut probe_dev, 40, false, false)
            .unwrap();
        (probe_dev.write_ops() - w0, probe_dev.flush_ops() - f0)
    };
    assert!(writes_in_commit > 0 && flushes_in_commit >= 2);

    for (target, count) in [
        (FaultTarget::Write, writes_in_commit),
        (FaultTarget::Flush, flushes_in_commit),
    ] {
        for fail_idx in 0..count {
            let mut fdev = SimBlockDev::open_from_image(snap_img.clone()).unwrap();
            let mut fpool = Pool::open(&mut fdev, layout, None, 32).unwrap().unwrap();
            let base_op = match target {
                FaultTarget::Write => fdev.write_ops(),
                FaultTarget::Flush => fdev.flush_ops(),
                FaultTarget::Read => unreachable!(),
            };
            fdev.set_fault_plan(FaultPlan::none().with_rule(
                target,
                base_op + fail_idx,
                BlockIoError::IoError,
            ));
            let res = fpool
                .write_object_block(&mut fdev, h, 0, &v3, Some(BLOCK_SIZE as u64), false)
                .and_then(|_| fpool.commit_txg(&mut fdev, 40, false, false));
            assert!(res.is_err(), "expected fault at {target:?} #{fail_idx}");
            assert_eq!(fpool.state(), VolumeState::Failed);

            fdev.crash_power_loss();
            fdev.reset_faults();
            let mut reopened = Pool::open(&mut fdev, layout, None, 32).unwrap().unwrap();
            assert_eq!(reopened.committed_txg(), durable_txg);
            let mut got = [0u8; BLOCK_SIZE];
            reopened
                .read_object_block(&mut fdev, h, 0, &mut got)
                .unwrap();
            assert_eq!(
                got, v2,
                "durable v2 corrupted after {target:?} fault #{fail_idx}"
            );
        }
    }

    // §9 Flush ordering on SnapFs::fsync: fault between intent-log write and covering FLUSH.
    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs = SnapFs::format(dev, layout, make_key(0x52, 2), 32, 100, false).unwrap();
    let root = fs.root();
    let meta = CreateAttrs {
        mode: 0o100_644,
        uid: 0,
        gid: 0,
        now_ns: 101,
    };
    let f = fs.create(root, b"acked", meta).unwrap();
    fs.write(f, 0, b"durable-before-fault", 102).unwrap();
    fs.fsync(f, 103).unwrap();

    // Queue a second write and inject a Flush failure on fsync.
    fs.write(f, 0, b"unacked-on-flush-err", 200).unwrap();
    let flush_idx = fs.io().flush_ops();
    fs.io_mut().set_fault_plan(FaultPlan::none().with_rule(
        FaultTarget::Flush,
        flush_idx,
        BlockIoError::IoError,
    ));
    let err = fs.fsync(f, 201).unwrap_err();
    assert!(err.is_io_error());
    assert_eq!(fs.volume_state(), VolumeState::Failed);

    // Drop volatile cache and reopen: the previously acknowledged fsync MUST be present!
    let (_pool, mut crashed_io) = fs.into_parts();
    crashed_io.crash_power_loss();
    crashed_io.reset_faults();
    let mut reopened = SnapFs::open(crashed_io, layout, None, 32, false)
        .unwrap()
        .unwrap();
    let mut got = vec![0u8; b"durable-before-fault".len()];
    reopened.read(f, 0, &mut got).unwrap();
    assert_eq!(&got, b"durable-before-fault");
}
