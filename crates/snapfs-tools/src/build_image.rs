//! Deterministic SnapFS image builder from a host directory tree (`build-image`).

use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};

use snapfs_core::{
    cow_write_blocks,
    dir::{self, DirEntry, DirEntryKind},
    write_uberblock_slot, BlockCache, BlockIo, CowCtx, Dnode, Extent, ObjHandle, ObjSet,
    ObjectType, PoolAllocator, PoolLayout, Txg, Uberblock, BLOCK_SIZE, DEFAULT_LOG_BLOCKS,
    MAX_FILE_SIZE,
};

use crate::digest::{digest_bytes, ContentDigest, TreeDigest};
use crate::error::ToolsError;
use crate::file_dev::{FileBlockDev, OutputImageGuard};
use crate::mkfs::{layout_from_size, DEFAULT_CACHE_CAPACITY, DEFAULT_LOG_KEY};

/// Number of 4 KiB blocks buffered per streaming CoW batch write (256 KiB).
const STREAM_CHUNK_BLOCKS: usize = 64;

/// Configuration options for [`build_image_from_dir`].
#[derive(Clone, Debug)]
pub struct BuildImageOptions {
    /// Total image size in bytes (must be a multiple of [`BLOCK_SIZE`]).
    pub size_bytes: u64,
    /// Number of 4 KiB intent-log ring blocks (default [`DEFAULT_LOG_BLOCKS`]).
    pub log_blocks: u64,
    /// Overwrite an existing image file when `true`; otherwise fail cleanly.
    pub force: bool,
    /// Non-zero 256-bit intent-log MAC key (default [`DEFAULT_LOG_KEY`]).
    pub log_key: [u8; 32],
    /// Deterministic timestamp (ns) applied to all created dnodes and uberblock.
    pub timestamp_ns: u64,
    /// Attempt LZ4 compression for newly written data blocks.
    pub try_lz4: bool,
    /// Verified block-cache capacity in 4 KiB blocks.
    pub cache_capacity: usize,
    /// Copy host `uid`/`gid` into dnodes instead of normalizing to `0:0`.
    pub preserve_owner: bool,
}

impl BuildImageOptions {
    /// Creates default reproducible [`BuildImageOptions`] for `size_bytes`.
    pub const fn new(size_bytes: u64) -> Self {
        Self {
            size_bytes,
            log_blocks: DEFAULT_LOG_BLOCKS,
            force: false,
            log_key: DEFAULT_LOG_KEY,
            timestamp_ns: 0,
            try_lz4: true,
            cache_capacity: DEFAULT_CACHE_CAPACITY,
            preserve_owner: false,
        }
    }
}

/// Summary of an image populated by [`build_image_from_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildImageSummary {
    /// Path to the created image file.
    pub image_path: PathBuf,
    /// Source host directory path.
    pub src_dir: PathBuf,
    /// Total 4 KiB blocks in the image.
    pub total_blocks: u64,
    /// Total byte length of the image file.
    pub total_image_bytes: u64,
    /// Intent-log ring length in 4 KiB blocks.
    pub log_blocks: u64,
    /// Data region length in 4 KiB blocks.
    pub data_blocks: u64,
    /// Number of regular files written.
    pub files: u64,
    /// Number of directories written (including the root directory).
    pub dirs: u64,
    /// Number of symbolic links written.
    pub symlinks: u64,
    /// Sum of logical byte lengths across all regular files.
    pub total_bytes: u64,
    /// Committed transaction group (`Txg(1)`).
    pub committed_txg: Txg,
    /// Live blocks allocated in the data region.
    pub used_blocks: u64,
    /// Free blocks remaining in the data region.
    pub free_blocks: u64,
    /// Deterministic logical tree `BLAKE3-128` digest computed during build.
    pub logical_digest: [u8; 16],
    /// `ObjSetRoot::logical_blake3()` digest of the committed image.
    pub objset_logical_digest: [u8; 16],
}

struct BuilderState {
    layout: PoolLayout,
    curr_txg: Txg,
    try_lz4: bool,
    timestamp_ns: u64,
    preserve_owner: bool,
    dev: FileBlockDev,
    objset: ObjSet,
    allocator: PoolAllocator,
    cache: BlockCache,
    files: u64,
    dirs: u64,
    symlinks: u64,
    total_bytes: u64,
    tree_digest: TreeDigest,
}

impl BuilderState {
    fn free_same_txg(&mut self, freed: &[snapfs_core::BlkPtr]) -> Result<(), ToolsError> {
        for bp in freed {
            if !bp.is_hole() {
                let ext = Extent::new(bp.offset_blocks, 1)?;
                self.allocator.free_immediate(ext)?;
            }
        }
        Ok(())
    }

    fn write_stream_from_reader(
        &mut self,
        mut dnode: Dnode,
        src_path: &Path,
        total_expected: u64,
        reader: &mut impl Read,
    ) -> Result<(Dnode, [u8; 16]), ToolsError> {
        if total_expected > MAX_FILE_SIZE {
            return Err(ToolsError::FileTooLarge {
                path: src_path.to_path_buf(),
                size: total_expected,
            });
        }

        let mut hasher = ContentDigest::new();
        let mut raw_buf = vec![0u8; STREAM_CHUNK_BLOCKS * BLOCK_SIZE];
        let mut blocks_buf: Vec<[u8; BLOCK_SIZE]> = Vec::with_capacity(STREAM_CHUNK_BLOCKS);
        let mut offset: u64 = 0;

        loop {
            let n = read_up_to(reader, &mut raw_buf)?;
            if n == 0 {
                break;
            }
            let new_offset =
                offset
                    .checked_add(n as u64)
                    .ok_or_else(|| ToolsError::FileTooLarge {
                        path: src_path.to_path_buf(),
                        size: u64::MAX,
                    })?;
            if new_offset > MAX_FILE_SIZE {
                return Err(ToolsError::FileTooLarge {
                    path: src_path.to_path_buf(),
                    size: new_offset,
                });
            }

            blocks_buf.clear();
            let first_block_idx = offset / BLOCK_SIZE as u64;
            let mut pos = 0usize;
            while pos < n {
                let take = (n - pos).min(BLOCK_SIZE);
                hasher.update_block(&raw_buf[pos..pos + take]);
                let mut blk = [0u8; BLOCK_SIZE];
                blk[..take].copy_from_slice(&raw_buf[pos..pos + take]);
                blocks_buf.push(blk);
                pos += take;
            }

            let writes: Vec<(u64, &[u8; BLOCK_SIZE])> = blocks_buf
                .iter()
                .enumerate()
                .map(|(i, b)| (first_block_idx + i as u64, b))
                .collect();

            let commit = {
                let mut ctx = CowCtx::new(
                    &self.layout,
                    self.curr_txg,
                    self.try_lz4,
                    &mut self.dev,
                    &mut self.cache,
                    &mut self.allocator,
                );
                cow_write_blocks(&dnode, &writes, Some(new_offset), &mut ctx)
                    .map_err(|failure| ToolsError::Cow(failure.error))?
            };
            self.free_same_txg(&commit.freed)?;
            dnode = commit.dnode;
            offset = new_offset;
        }

        if offset != total_expected {
            return Err(ToolsError::ShortIo {
                op: "read",
                expected: usize::try_from(total_expected).unwrap_or(usize::MAX),
                actual: usize::try_from(offset).unwrap_or(usize::MAX),
            });
        }

        Ok((dnode, hasher.finalize()))
    }

    fn write_bytes_object(
        &mut self,
        handle: ObjHandle,
        bytes: &[u8],
        src_path: &Path,
    ) -> Result<(Dnode, [u8; 16]), ToolsError> {
        let dnode =
            self.objset
                .get_dnode_checked(handle, &mut self.dev, &mut self.cache, &self.layout)?;
        let mut cursor = std::io::Cursor::new(bytes);
        self.write_stream_from_reader(dnode, src_path, bytes.len() as u64, &mut cursor)
    }

    fn populate_dir(
        &mut self,
        root_dir: &Path,
        root_meta: &Metadata,
    ) -> Result<ObjHandle, ToolsError> {
        enum Frame {
            Enter {
                host_dir: PathBuf,
                rel_path: Vec<u8>,
                dir_meta: Metadata,
                parent_idx: Option<usize>,
                entry_name: Option<Vec<u8>>,
            },
            File {
                child_path: PathBuf,
                child_rel: Vec<u8>,
                meta: Metadata,
                parent_idx: usize,
                name_bytes: Vec<u8>,
            },
            Symlink {
                child_path: PathBuf,
                child_rel: Vec<u8>,
                meta: Metadata,
                parent_idx: usize,
                name_bytes: Vec<u8>,
            },
            Finalize {
                frame_idx: usize,
            },
        }

        struct ActiveDir {
            host_dir: PathBuf,
            handle: ObjHandle,
            parent_idx: Option<usize>,
            entry_name: Option<Vec<u8>>,
            entries: Vec<DirEntry>,
            child_dir_count: u32,
        }

        let mut active: Vec<Option<ActiveDir>> = Vec::new();
        let mut stack = vec![Frame::Enter {
            host_dir: root_dir.to_path_buf(),
            rel_path: b"/".to_vec(),
            dir_meta: root_meta.clone(),
            parent_idx: None,
            entry_name: None,
        }];
        let mut root_handle: Option<ObjHandle> = None;

        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter {
                    host_dir,
                    rel_path,
                    dir_meta,
                    parent_idx,
                    entry_name,
                } => {
                    let (uid, gid) = owner_ids(&dir_meta, self.preserve_owner);
                    let dir_mode = canonical_mode(&dir_meta, ObjectType::Directory);
                    let dir_handle = self.objset.alloc_object(
                        ObjectType::Directory,
                        dir_mode,
                        uid,
                        gid,
                        self.timestamp_ns,
                        &mut self.dev,
                        &mut self.cache,
                        &self.layout,
                    )?;
                    self.dirs += 1;
                    self.tree_digest.push_node(
                        &rel_path,
                        ObjectType::Directory,
                        dir_mode,
                        0,
                        [0u8; 16],
                    );

                    // Read and sort all direct children by raw POSIX byte order.
                    let mut children: Vec<(Vec<u8>, PathBuf, Metadata)> = Vec::new();
                    for res in fs::read_dir(&host_dir)? {
                        let entry = res?;
                        let child_path = entry.path();
                        let name_bytes = os_str_bytes(entry.file_name().as_os_str());
                        dir::validate_entry_name(&name_bytes).map_err(|reason| {
                            ToolsError::InvalidEntryName {
                                path: child_path.clone(),
                                reason,
                            }
                        })?;
                        // Strictly use symlink_metadata so we never follow symlinks outside src_dir.
                        let meta = fs::symlink_metadata(&child_path)?;
                        children.push((name_bytes, child_path, meta));
                    }
                    children.sort_by(|a, b| a.0.cmp(&b.0));

                    let my_idx = active.len();
                    active.push(Some(ActiveDir {
                        host_dir: host_dir.clone(),
                        handle: dir_handle,
                        parent_idx,
                        entry_name,
                        entries: Vec::with_capacity(children.len()),
                        child_dir_count: 0,
                    }));

                    // Push Finalize first so it runs after all child subtrees finish.
                    stack.push(Frame::Finalize { frame_idx: my_idx });

                    // Push all children (dirs, files, symlinks) onto the LIFO stack in reverse
                    // raw-byte lexicographical order so popping visits every node in exact
                    // DFS pre-order matching `verify.rs`.
                    for (name_bytes, child_path, meta) in children.into_iter().rev() {
                        let mut child_rel =
                            Vec::with_capacity(rel_path.len() + 1 + name_bytes.len());
                        child_rel.extend_from_slice(&rel_path);
                        if rel_path != b"/" {
                            child_rel.push(b'/');
                        }
                        child_rel.extend_from_slice(&name_bytes);

                        let ft = meta.file_type();
                        if ft.is_dir() {
                            stack.push(Frame::Enter {
                                host_dir: child_path,
                                rel_path: child_rel,
                                dir_meta: meta,
                                parent_idx: Some(my_idx),
                                entry_name: Some(name_bytes),
                            });
                        } else if ft.is_file() {
                            stack.push(Frame::File {
                                child_path,
                                child_rel,
                                meta,
                                parent_idx: my_idx,
                                name_bytes,
                            });
                        } else if ft.is_symlink() {
                            stack.push(Frame::Symlink {
                                child_path,
                                child_rel,
                                meta,
                                parent_idx: my_idx,
                                name_bytes,
                            });
                        } else {
                            return Err(ToolsError::SpecialFile {
                                path: child_path,
                                kind: special_file_kind(&meta),
                            });
                        }
                    }
                }
                Frame::File {
                    child_path,
                    child_rel,
                    meta,
                    parent_idx,
                    name_bytes,
                } => {
                    let (c_uid, c_gid) = owner_ids(&meta, self.preserve_owner);
                    let c_mode = canonical_mode(&meta, ObjectType::FileData);
                    let file_handle = self.objset.alloc_object(
                        ObjectType::FileData,
                        c_mode,
                        c_uid,
                        c_gid,
                        self.timestamp_ns,
                        &mut self.dev,
                        &mut self.cache,
                        &self.layout,
                    )?;
                    let mut host_file =
                        File::open(&child_path).map_err(|error| ToolsError::IoWithPath {
                            path: child_path.clone(),
                            error,
                        })?;
                    let file_len = meta.len();
                    let dnode = self.objset.get_dnode_checked(
                        file_handle,
                        &mut self.dev,
                        &mut self.cache,
                        &self.layout,
                    )?;
                    let (mut updated, content_digest) = self.write_stream_from_reader(
                        dnode,
                        &child_path,
                        file_len,
                        &mut host_file,
                    )?;
                    updated.nlink = 1;
                    self.objset.update_dnode(
                        file_handle,
                        updated,
                        &mut self.dev,
                        &mut self.cache,
                        &self.layout,
                    )?;
                    self.files += 1;
                    self.total_bytes = self.total_bytes.saturating_add(file_len);
                    self.tree_digest.push_node(
                        &child_rel,
                        ObjectType::FileData,
                        c_mode,
                        file_len,
                        content_digest,
                    );
                    active[parent_idx]
                        .as_mut()
                        .expect("parent dir active")
                        .entries
                        .push(DirEntry::new(
                            name_bytes,
                            file_handle,
                            DirEntryKind::FileData,
                        )?);
                }
                Frame::Symlink {
                    child_path,
                    child_rel,
                    meta,
                    parent_idx,
                    name_bytes,
                } => {
                    let target_os =
                        fs::read_link(&child_path).map_err(|error| ToolsError::IoWithPath {
                            path: child_path.clone(),
                            error,
                        })?;
                    let target_bytes = os_str_bytes(target_os.as_os_str());
                    if target_bytes.is_empty() {
                        return Err(ToolsError::InvalidEntryName {
                            path: child_path,
                            reason: dir::DirError::InvalidName,
                        });
                    }
                    let (c_uid, c_gid) = owner_ids(&meta, self.preserve_owner);
                    let c_mode = canonical_mode(&meta, ObjectType::Symlink);
                    let sym_handle = self.objset.alloc_object(
                        ObjectType::Symlink,
                        c_mode,
                        c_uid,
                        c_gid,
                        self.timestamp_ns,
                        &mut self.dev,
                        &mut self.cache,
                        &self.layout,
                    )?;
                    let (mut updated, _stream_digest) =
                        self.write_bytes_object(sym_handle, &target_bytes, &child_path)?;
                    updated.nlink = 1;
                    self.objset.update_dnode(
                        sym_handle,
                        updated,
                        &mut self.dev,
                        &mut self.cache,
                        &self.layout,
                    )?;
                    let content_digest = digest_bytes(&target_bytes, BLOCK_SIZE);
                    self.symlinks += 1;
                    self.tree_digest.push_node(
                        &child_rel,
                        ObjectType::Symlink,
                        c_mode,
                        target_bytes.len() as u64,
                        content_digest,
                    );
                    active[parent_idx]
                        .as_mut()
                        .expect("parent dir active")
                        .entries
                        .push(DirEntry::new(
                            name_bytes,
                            sym_handle,
                            DirEntryKind::Symlink,
                        )?);
                }
                Frame::Finalize { frame_idx } => {
                    let mut dir_state = active[frame_idx].take().expect("finalizing active dir");
                    // Subdirectories are appended after inline files/symlinks, so re-sort
                    // strictly by raw name bytes before canonical SKYUDR01 encoding.
                    dir_state.entries.sort_by(|a, b| a.name.cmp(&b.name));
                    let encoded = dir::encode_dir_entries(&dir_state.entries)?;
                    let (mut dir_dnode, _) =
                        self.write_bytes_object(dir_state.handle, &encoded, &dir_state.host_dir)?;
                    dir_dnode.nlink =
                        2u32.checked_add(dir_state.child_dir_count).ok_or_else(|| {
                            ToolsError::InvalidObject {
                                id: dir_state.handle.id,
                                reason: "directory nlink overflows u32".to_string(),
                            }
                        })?;
                    self.objset.update_dnode(
                        dir_state.handle,
                        dir_dnode,
                        &mut self.dev,
                        &mut self.cache,
                        &self.layout,
                    )?;
                    if let (Some(p_idx), Some(name)) = (dir_state.parent_idx, dir_state.entry_name)
                    {
                        let parent = active[p_idx].as_mut().expect("parent dir active");
                        parent.child_dir_count =
                            parent.child_dir_count.checked_add(1).ok_or_else(|| {
                                ToolsError::InvalidObject {
                                    id: parent.handle.id,
                                    reason: "subdirectory count overflows u32".to_string(),
                                }
                            })?;
                        parent.entries.push(DirEntry::new(
                            name,
                            dir_state.handle,
                            DirEntryKind::Directory,
                        )?);
                    } else {
                        root_handle = Some(dir_state.handle);
                    }
                }
            }
        }

        Ok(root_handle.expect("root directory always populated"))
    }
}

fn ensure_output_outside_src_dir(src_dir: &Path, image_path: &Path) -> Result<(), ToolsError> {
    let src_canon = fs::canonicalize(src_dir).map_err(|error| ToolsError::IoWithPath {
        path: src_dir.to_path_buf(),
        error,
    })?;
    let parent = match image_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_canon = fs::canonicalize(parent).map_err(|error| ToolsError::IoWithPath {
        path: parent.to_path_buf(),
        error,
    })?;
    let candidate = if image_path.symlink_metadata().is_ok() {
        fs::canonicalize(image_path).unwrap_or_else(|_| match image_path.file_name() {
            Some(name) => parent_canon.join(name),
            None => parent_canon.clone(),
        })
    } else {
        match image_path.file_name() {
            Some(name) => parent_canon.join(name),
            None => parent_canon.clone(),
        }
    };
    if candidate.starts_with(&src_canon) {
        return Err(ToolsError::SelfIngestion {
            src_dir: src_canon,
            image: candidate,
        });
    }
    Ok(())
}

/// Formats a fresh SnapFS image and populates it deterministically from `src_dir`.
///
/// Walks `src_dir` in strict raw-byte lexicographical order using
/// `std::fs::symlink_metadata` (never following symlinks into host paths).
/// Note that host-side `symlink_metadata` followed by `open` is subject to
/// standard POSIX TOCTOU races if an untrusted process mutates `src_dir`
/// concurrently (zero external crates / no `libc::O_NOFOLLOW` dependency).
/// Regular files are streamed in bounded chunks with mode bits preserved;
/// subdirectories and symbolic links (with raw target bytes verbatim) are
/// preserved; special files (FIFOs, sockets, devices) and invalid entry names
/// are rejected cleanly with no partial image left behind.
pub fn build_image_from_dir(
    src_dir: impl AsRef<Path>,
    image_path: impl AsRef<Path>,
    opts: &BuildImageOptions,
) -> Result<BuildImageSummary, ToolsError> {
    let src_dir = src_dir.as_ref();
    let image_path = image_path.as_ref();

    let root_meta = fs::metadata(src_dir).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            ToolsError::NotADirectory(src_dir.to_path_buf())
        } else {
            ToolsError::IoWithPath {
                path: src_dir.to_path_buf(),
                error: err,
            }
        }
    })?;
    if !root_meta.is_dir() {
        return Err(ToolsError::NotADirectory(src_dir.to_path_buf()));
    }
    if opts.log_key.iter().all(|&b| b == 0) {
        return Err(ToolsError::Cli("log_key must not be all zeros".to_string()));
    }
    ensure_output_outside_src_dir(src_dir, image_path)?;

    let layout = layout_from_size(opts.size_bytes, opts.log_blocks)?;
    let (dev, guard) = OutputImageGuard::prepare(image_path, layout.total_blocks(), opts.force)?;

    let cache = BlockCache::new(opts.cache_capacity)
        .map_err(|e| ToolsError::Cli(format!("invalid cache capacity: {e}")))?;
    let mut state = BuilderState {
        layout,
        curr_txg: Txg::new(1),
        try_lz4: opts.try_lz4,
        timestamp_ns: opts.timestamp_ns,
        preserve_owner: opts.preserve_owner,
        dev,
        objset: ObjSet::empty(),
        allocator: PoolAllocator::new_empty_pool(&layout),
        cache,
        files: 0,
        dirs: 0,
        symlinks: 0,
        total_bytes: 0,
        tree_digest: TreeDigest::new(),
    };

    let root_handle = state.populate_dir(src_dir, &root_meta)?;
    state
        .objset
        .set_root_dir(root_handle, &mut state.dev, &mut state.cache, &state.layout)?;

    let objset_commit = {
        let mut ctx = CowCtx::new(
            &state.layout,
            state.curr_txg,
            state.try_lz4,
            &mut state.dev,
            &mut state.cache,
            &mut state.allocator,
        );
        state
            .objset
            .flush(&mut ctx)
            .map_err(|failure| ToolsError::ObjSet(failure.error))?
    };
    state.free_same_txg(&objset_commit.freed)?;
    let objset_logical_digest = objset_commit.root.logical_blake3()?;

    let (alloc_tree_bp, _alloc_tree_bps) =
        state
            .allocator
            .persist(&state.layout, state.curr_txg, &mut state.dev)?;

    // Barrier #1: all data, metadata, ObjSetRoot, and alloc_tree blocks durable
    // before the uberblock references them.
    state.dev.flush()?;

    let ub = Uberblock::new(
        state.curr_txg,
        state.timestamp_ns,
        state.layout,
        opts.log_key,
        objset_commit.root_bp,
        alloc_tree_bp,
    );
    write_uberblock_slot(&mut state.dev, state.layout, &ub)?;

    // Barrier #2: uberblock durable before declaring the image complete.
    state.dev.flush()?;

    let free_blocks = state.allocator.on_disk_free_blocks();
    let used_blocks = state.layout.data_blocks() - free_blocks;
    let total_blocks = state.dev.num_blocks();
    let logical_digest = state.tree_digest.finalize();

    state.dev.sync_and_close()?;
    guard.commit()?;

    Ok(BuildImageSummary {
        image_path: image_path.to_path_buf(),
        src_dir: src_dir.to_path_buf(),
        total_blocks,
        total_image_bytes: total_blocks * BLOCK_SIZE as u64,
        log_blocks: state.layout.log_blocks(),
        data_blocks: state.layout.data_blocks(),
        files: state.files,
        dirs: state.dirs,
        symlinks: state.symlinks,
        total_bytes: state.total_bytes,
        committed_txg: state.curr_txg,
        used_blocks,
        free_blocks,
        logical_digest,
        objset_logical_digest,
    })
}

fn read_up_to(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize, ToolsError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ToolsError::Io(e)),
        }
    }
    Ok(filled)
}

#[cfg(unix)]
pub(crate) fn os_str_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().to_vec()
}

#[cfg(not(unix))]
pub(crate) fn os_str_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    s.to_string_lossy().as_bytes().to_vec()
}

#[cfg(unix)]
pub(crate) fn owner_ids(meta: &Metadata, preserve_owner: bool) -> (u32, u32) {
    if preserve_owner {
        use std::os::unix::fs::MetadataExt;
        (meta.uid(), meta.gid())
    } else {
        (0, 0)
    }
}

#[cfg(not(unix))]
pub(crate) fn owner_ids(_meta: &Metadata, _preserve_owner: bool) -> (u32, u32) {
    (0, 0)
}

#[cfg(unix)]
pub(crate) fn canonical_mode(meta: &Metadata, obj_type: ObjectType) -> u32 {
    use std::os::unix::fs::MetadataExt;
    let perm = meta.mode() & 0o7777;
    match obj_type {
        ObjectType::FileData => 0o100_000 | perm,
        ObjectType::Directory => 0o040_000 | perm,
        ObjectType::Symlink => 0o120_000 | perm,
        _ => meta.mode(),
    }
}

#[cfg(not(unix))]
pub(crate) fn canonical_mode(_meta: &Metadata, obj_type: ObjectType) -> u32 {
    match obj_type {
        ObjectType::FileData => 0o100_644,
        ObjectType::Directory => 0o040_755,
        ObjectType::Symlink => 0o120_777,
        _ => 0,
    }
}

#[cfg(unix)]
pub(crate) fn special_file_kind(meta: &Metadata) -> &'static str {
    use std::os::unix::fs::FileTypeExt;
    let ft = meta.file_type();
    if ft.is_fifo() {
        "fifo"
    } else if ft.is_socket() {
        "socket"
    } else if ft.is_block_device() {
        "block device"
    } else if ft.is_char_device() {
        "char device"
    } else {
        "special"
    }
}

#[cfg(not(unix))]
pub(crate) fn special_file_kind(_meta: &Metadata) -> &'static str {
    "special"
}
