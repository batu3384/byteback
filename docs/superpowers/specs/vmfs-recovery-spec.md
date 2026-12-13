# VMFS Recovery Support — Implementation Spec

Status: draft (research only). Target: `byteback-core` read-only parser
`vmfs_parser.cpp` alongside `xfs_parser.cpp`/`zfs_parser.cpp`.

## 1. Version landscape — what matters in 2026

| VMFS | ESXi versions | On-disk family | Priority |
|---|---|---|---|
| VMFS-3 | ESX(i) 3.x–4.x (resurfaced via upgrade to -5) | baseline layout | P2 (legacy) |
| VMFS-5 | ESXi 5.0–6.0; also VMFS-L local volumes | same metadata family, unified 1 MB block size, sub-blocks 8 KB, small files (<1 KB) inline in inode, >2 TB single extent | **P0** |
| VMFS-6 | ESXi 6.5+ (6.5/6.7/7.0/8.x = virtually all live deployments) | redesigned: different inode/FD struct sizes, hardcoded system-resource FD addresses, PB2 (double-indirect) cache, VM-affinity resource clusters, UNMAP-aware | **P0** |
| VMFS-L | ESXi local scratch/OSData volumes | VMFS-5 derivative, magic `0x2fabf15f` | skip |

VMFS-5 and VMFS-6 are "totally different" on disk (DiskInternals; weafon:
"different struct size... not compatible"). One parser, two backend
dialects sharing the volume/LVM/heartbeat layer.

Sources: SANS whitepaper 39980 ("Reverse Engineering VMFS 6");
deepwiki.com/glandium/vmfs-tools; deepwiki.com/nikaiw/VMkatz;
cormachogan.com "Improved block allocation mechanism on VMFS-6";
Broadcom KB 397382.

## 2. On-disk layout (verified facts)

All structures little-endian.

### Address chain (both 5 and 6)

```
partition (MBR type 0xFB / GPT) ── vmfs_base
  +0x100000  VMFS_VOLINFO  magic 0xC001D00D ("cool dood")
             fields: ver@0x04, name[28]@0x13, size/256@0x55, uuid@0x74,
             ctime/mtime @0x84/0x8C (µs)
  +0x100200  VMFS_LVMINFO  extent/segment map (logical vol size,
             num_extents, first/last segment) — multi-extent volumes need
             a DeviceAggregator (byteback already has RAID/LVM equivalents)
  +0x200000  VMFS_FSINFO   magic 0x2FABF15E (VMFS-L: 0x2FABF15F)
             fields: vol_version, ver, label[128], block_size(u64),
             subblock_size(u32), fdc_header_size, fdc_bitmap_count,
             uuid, lvm_uuid
```

Detection: probe `partitionOffset + 0x100000` for LE `0xC001D00D`,
then confirm `+0x200000` == `0x2FABF15E|0x2FABF15F` and read `ver`
(3/5/6). util-linux blkid uses exactly this probe
(siderolabs/go-blockdevice blkid vmfs.go cites libblkid superblocks/vmfs.c).

### Locking / heartbeat region

1 MB region near the volume base holding up to 2048 one-sector host
heartbeats + on-disk lock sectors (HostID 128-bit, Mode, Generation,
HBregion, HBgen). Read-only parser ignores it, but a **live** datastore
shows nonzero heartbeats — worth a "volume may be mounted/live" warning
flag in scan results. (Source: "Virtual Machine File System",
Vaghani, SOSP'10 ACM 10.1145/1899928.1899935 — the authoritative
published design doc.)

### Resource-cluster allocation model

Four bitmap-backed system metafiles, every allocation tracked per
"resource cluster" (bundle of FDs + sub-blocks + file blocks + pointer
blocks):

| Metafile | Purpose |
|---|---|
| `.fbb.sf` (FBB) | file-block bitmap — large file blocks (1 MB on VMFS-5/6) and small-file sub-blocks (8 KB) |
| `.fdc.sf` (FDC) | file-descriptor cache = the inode store; every file/dir/system file is an FD record |
| `.pbc.sf` (PBC) | pointer-block cache — single-indirect blocks |
| `.sbc.sf` (SBC) | sub-block allocator |
| `.pb2.sf` (PB2) | VMFS-6 only — double-indirect pointer blocks |

On VMFS-5 the metafiles are reached via hidden root-dir entries
(`.fbb.sf` etc.); on VMFS-6 each resource file carries an 88-byte
`FS3_ResFileMetadata` header (signature `0x72666D64` "rfmd") and the
system resources sit at **hardcoded 32-bit FD addresses**:

| VMFS-6 FD addr | Resource |
|---|---|
| 0x00000004 | root directory |
| 0x00400004 | FBB |
| 0x00800004 | FDC |
| 0x00C00004 | PBC |
| 0x01000004 | SBC |
| 0x01800004 | PB2 |

(VMkatz deepwiki "VMFS-6 Direct Access".)

### Inodes / file descriptors (VMFS-5 dialect, from vmfs-tools `vmfs_inode.c`)

FD record: metadata header (magic `VMFS_INODE_MAGIC`), then id, id2,
nlink, type (dir / file / symlink / RDM / system), flags, size(u64),
blk_size(u64), blk_count, m/c/atime, uid/gid/mode, `zla` (block-type tag;
`VMFS5_ZLA_BASE + VMFS_BLK_TYPE_FD` ⇒ file content stored **inline** in
the inode — the <1 KB small-file feature), `tbz`, `cow`, then an inline
array of `VMFS_INODE_BLK_COUNT` 32-bit block IDs; block IDs encode
block type (file block / sub-block / pointer block) in high bits —
`vmfs_block.h` in vmfs-tools documents the encoding.

Directories: linear `vmfs_dirent` records (name + inode reference) —
no B-tree, no hashing. Cheap to parse.

### Journaling

VMFS has **no journal** of file content; metadata updates are protected
by the lock/heartbeat lease protocol. No logfile replay needed — good
for recovery (no partially-replayed state) but no journal mining for
deleted metadata either.

## 3. vmfs-tools assessment (reference source)

- Repo: `github.com/glandium/vmfs-tools` (authors Christophe Fillot,
  Mike Hommey). **License: GPLv2+** — usable as *documentation* only;
  re-implement, don't copy code (byteback is presumably proprietary —
  flag to legal/owner).
- `libvmfs/` parses: volinfo, lvminfo, fsinfo, heartbeat, metadata_hdr,
  block info, bitmap header/entry, inode, dirent, file, device, volume,
  lvm, fs — i.e. a **complete VMFS-3/5 read model** including multi-extent
  aggregation. Struct offsets are fully #define'd in `vmfs_fs.h`,
  `vmfs_inode.h`, `vmfs_dirent.h`, `vmfs_bitmap.h`, `vmfs_block.h` —
  the header files alone are our fixture oracle.
- Known gaps (author's own notes): VMFS-5 support "limited" (0.2.5);
  >256 GB single file support had reverse-engineering bugs (fixed on
  master per Update 2); >2 TB single extent "maybe works"; fsck doesn't
  repair. No VMFS-6.
- **VMFS-6 reference**: `github.com/weafon/vmfs6-tool` (branch
  `vmfs6-64`) — fork with vmfs6 struct resizes; "experimental...
  guesses". Also `github.com/nikaiw/VMkatz` — a *Rust* VMFS-6 parser
  (runtime credential-dumping tool, but its `libvmfs` documents the
  VMFS-6 FD-address table and FS3_ResFileMetadata); MIT-ish, verify
  before citing offsets.
- **`imager/` utility in vmfs-tools generates synthetic VMFS images** —
  answers the fixture question: yes, synthetic VMFS-3/5 images can be
  produced on Linux/WSL without ESXi. No VMFS-6 imager exists.
- Parser architecture verdict: vmfs-tools' layering
  (device → volume → lvm → fs → bitmap metafiles → inode → dirent)
  maps cleanly onto byteback's `DiskReader`-backed parser style and is
  a viable blueprint, struct-for-struct.

## 4. Competitor positioning

- UFS Explorer Pro manual: "VMware VMFS: support of RAID recovery,
  data access, very limited support of virtual disk recovery" + open
  VMDK-on-VMFS as virtual disk. So parity bar = enumerate files on
  VMFS + hand off -flat.vmdk extents to the existing VMDK/virtual-disk
  layer; "deleted file recovery" is where even UFS admits limits.
- DiskInternals VMFS Recovery markets ESX 3.5–6.5 coverage; states
  thick-provisioned VMDK recovery is easier than thin (thin fragments
  data across on-demand block allocations).
- Broadcom KB 397382 confirms: deleted VMDK blocks are freed, not
  zeroed; no supported path back — recovery tools' window.

## 5. Deleted-file / VMDK recovery feasibility

- Deletion on VMFS: FD record freed in FDC bitmap, dirent removed, data
  blocks freed in FBB/SBC — **data not zeroed** (Broadcom KB). Classic
  carve-feasible.
- Deleted recovery = scan FDC for FD records whose bitmap bit is clear
  but struct still parses (VMFS does not aggressively wipe FDs; inode
  reuse is the risk — new VMs create many small FDs). Cross-check
  pointer chains against FBB free-set like `unallocated_map.cpp` does
  for NTFS.
- Thick VMDK: -flat.vmdk is one big file; block IDs are contiguous-ish
  runs → recovery via surviving FD or via FBB-free-set + signature
  carve of the extent region.
- Thin VMDK: same VMFS-level file, but physical blocks allocated
  lazily → sparse map, more fragmentation, and **unwritten regions were
  never allocated** — carving must respect the extent's own block map;
  expect interleaved allocations from resource clusters shared per-VM
  (VMFS-6 VM-affinity actually *helps* us: one VM's files cluster
  together).
- ESXi is also a UNMAP source (VMFS-6 auto-UNMAP): on thin SAN storage
  the array may have already reclaimed LBAs → reads return zeros;
  surface this as "allocated-but-zero" confidence, same pattern as
  existing TRIM-aware SSD gating (`shell_ssd_gate` precedent).

## 6. byteback integration shape

Follow `xfs_parser.cpp` exactly — it is the closest model (no boot
sector, magic at fixed offset, callback-driven tree walk):

- New `engine/src/fs/vmfs_parser.cpp` + `engine/include/fs/vmfs_parser.h`:
  class `VmfsParser { bool open(DiskReader&, uint64_t volOffBytes);
  bool walkTree(FileCallback); }` emitting
  (path, fdId, sizeBytes, isDir, extent-runs, confidence, mtime) —
  same signature as `XfsParser::walkTree` (see
  `engine/include/fs/xfs_parser.h:53-62` and emit path at
  `engine/src/scan_coordinator.cpp:146, 885-897`).
- Little-endian reader helpers (VMFS is LE; XFS helpers are BE — write
  `Le16/32/64`, don't share).
- Detection: add `VolumeFsKind::Vmfs` to the enum
  (`engine/include/fs/partition_scanner.h:13`) and a probe in
  `probeVolumeAt` (`partition_scanner.cpp`): read 4 bytes at
  `partOff + 0x100000`; if `0x0DD001C0` on disk (LE 0xC001D00D),
  confirm `partOff + 0x200000` ∈ {0x2FABF15E, 0x2FABF15F} → `Vmfs`.
  Two extra reads ≈ free (btrfs/zfs probes already do off-boot reads).
- Scan wiring: one `case VolumeFsKind::Vmfs` arm in the `switch` at
  `scan_coordinator.cpp:840` calling `vmfs.open()` + `walkTree` →
  `emitXfsRecord`-style emitter. No new plumbing.
- Multi-extent: `lvminfo` extent list → reuse the LVM/RAID
  `DiskReader` backend pattern (`scan_coordinator.cpp:801-819` shows
  `setRaidBackend` + `probeVolumeAt(lvR,0)`); VMFS spans are far
  simpler than RAID (concatenated extents).
- ABI: `VolumeFsKind` is a facade-visible enum →
  `engine/src/api/api_layout_pins.cpp` must be updated in the same
  commit (repo rule), plus `api_expert.cpp` kind-name mapping
  (lines 271-277) and `volume_mapper_win.cpp` FS-kind table.
- FDC-free-FD sweep for deleted files feeds `unallocated_map.cpp`
  conventions (it already takes `VolumeFsKind` arms at ~line 768).

## 7. Test-fixture strategy

- Primary: **synthetic in-memory images**, the established pattern
  (`test_xfs_parser.cpp:1-4`: "no mkfs.xfs on Windows — fixtures written
  byte-by-byte citing the struct member at each offset"). Write LE
  writers `Wl16/32/64`, build volinfo+lvminfo+fsinfo+FBB/FDC/PBC/SBC
  stubs + a 2-dir/3-file FD set. Struct offsets cited from
  vmfs-tools headers.
- VMFS-5 fixtures: also generatable with vmfs-tools `imager` on WSL for
  a cross-validation image (optional, not in the unit gate — no Linux
  dep in CI beyond the existing POSIX syntax check).
- VMFS-6 fixtures: synthetic only — cite weafon/vmfs6-tool and VMkatz
  offsets; keep the 6-dialect behind a small struct-offset table so a
  wrong guess is a one-line fix, matching repo philosophy of real
  on-disk layouts.
- POSIX gate: parser must be platform-independent TU —
  `engine/scripts/posix-syntax-check.sh` will compile it; remember the
  `std::min/max` explicit-template rule for `uint64_t` vs `ull`.

## 8. Phased plan & estimate

| Phase | Work | Days |
|---|---|---|
| 0 | Fixture builder + volinfo/lvminfo/fsinfo structs (LE) | 1 |
| 1 | VMFS-5 dialect: FDC bitmap walk, FD parse, dirent walk, block-ID decode (file/sub/ptr blocks incl. PB indirect), `walkTree` → records | 3–4 |
| 2 | Probe + enum + coordinator arm + API pins + kind strings + 1 smoke test | 1 |
| 3 | Deleted-FD sweep + FBB free-set extents into unallocated map | 2 |
| 4 | VMFS-6 dialect: ResFileMetadata bootstrap, FD v6 layout, PB2 double-indirect, hardcoded system-FD table | 3–5 (highest uncertainty — only experimental references) |
| 5 | Multi-extent lvminfo aggregation | 1 |
| **Total** | | **11–14 days** |

P0 = phases 0–3 (VMFS-5 + deleted recovery = ESXi ≤6.0 estates and all
upgraded-from-5 datastores). Phase 4 can ship as "VMFS-6 detected,
metadata parse" first, data extents second.

## 9. Risks

- **GPL contamination**: vmfs-tools is GPLv2 — treat headers as
  documentation of a proprietary format (facts aren't copyrightable;
  structure is grey). Re-derive struct layouts in our own naming;
  cite source per field comment as repo style already does.
- **VMFS-6 offsets are community-reverse-engineered only** — weafon
  calls parts "guesses"; VMkatz (Rust) corroborates the FD-address
  table but single-source fields remain risk. Mitigation: version-
  guard the dialect, fail loudly on unknown magics, keep offset table
  isolated.
- **No ESXi in the dev loop** — real-image validation needs a donated
  datastore image or a lab ESXi; without it VMFS-6 stays
  fixture-verified only.
- **Live volumes**: heartbeat region nonzero ⇒ mounted; concurrent
  writes can produce torn FD reads. Mitigation: flag, rescan, never
  trust a single read of a metadata sector.
- Thin-pool UNMAP on the SAN side can silently zero freed blocks —
  set user expectations in copy (deleted-VMDK recovery is
  best-effort).
