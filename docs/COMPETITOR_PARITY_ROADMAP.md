# Byteback — Competitor Parity Engineering Roadmap (v1.2 – v2.0)

> **Purpose:** Actionable, phase-by-phase engineering specification to close every functional, algorithmic, filesystem, imaging, preview, and platform gap between **Byteback v1.1.0** and commercial market leaders (**Disk Drill 6**, **R-Studio 9**, **UFS Explorer Professional**, **DMDE 4**, **PhotoRec**, and **GNU ddrescue**).
>
> **Audience:** Designed as a direct handoff blueprint for autonomous coding agents and senior C++/Qt engineers. Every phase specifies exact modules, data structures, C ABI changes, UI wiring, edge cases, test fixtures, and acceptance gates.

---

## 0. Agent Execution Protocol & Non-Negotiable Invariants

Any agent executing phases from this plan **must** follow these repository rules on every phase:

1. **Read-only source invariant:** Source physical drives, partitions, RAID members, and disk images are **never** opened with write access. Recovery, imaging, CSV export, and HTML reports must reject canonical destinations residing on the scanned physical drive, protected OS paths, or UNC/network shares.
2. **Real on-disk specs only:** Never invent synthetic shortcuts for NTFS, ext4, XFS, Btrfs, APFS, ZFS, ReFS, Storage Spaces, BitLocker, FileVault2, VMDK, QCOW2, or MP4/ISOBMFF layouts. Cite kernel headers or official format specs in test fixture comments.
3. **C ABI layout pinning:** Every new struct, field, or enum added to `engine/include/byteback_api.h` **must** be pinned in `engine/src/api/api_layout_pins.cpp` and verified by `engine/tests/test_api_header.cpp` in the same commit. Prefer additive `*_ex` / `*_v2` APIs over breaking existing signatures.
4. **POSIX portability gate (`engine/scripts/posix-syntax-check.sh`):**
   - Linux `uint64_t` is `unsigned long`; Windows `uint64_t` is `unsigned long long`. Always pass explicit template arguments (`std::min<uint64_t>`, `std::max<size_t>`) when mixing with `ull` literals.
   - Never use Win32-only symbols (`SecureZeroMemory`, `HANDLE`, `<windows.h>`) in platform-independent engine TUs; use portable volatile zeroing or `#ifdef _WIN32` wrappers.
   - Never call locking methods (e.g. `clearXtsFvek()`) inside `*Unlocked()` helpers that already hold non-recursive `ioMutex_`.
5. **Qt Shell invariants (`ctest --test-dir shell/build -C Release`):**
   - `shell_plain_language`: Consumer `.qml`/`.js` files (all except `Expert*.qml`) and consumer strings in `shell/translations/byteback_tr.ts` must **never** contain whole words `mft`, `sector`, `carve`, `carving`, `fvek`, `e01`, `nsrl`, `audit`, `hash`, `lba`, `checkpoint`, `hex`, `unallocated`, `fragment`.
   - `shell_smoke`: Every user-visible `Text { ... }` across all production QML files must declare `textFormat: Text.PlainText` directly inside the `Text` block and use integer `font.pixelSize` values.
   - `shell_ssd_gate`: Preserve `objectName`s `quickStart`, `deepStart`, `ssdNotice`, `ssdAck` (inheriting `Button`), and `secretField` in `shell/qml/ScanTypePage.qml`, and guard `typeof uiSettings !== "undefined" && uiSettings`.
   - `shell_i18n`: After any `qsTr`/`tr` addition, run `lupdate.exe shell/src shell/qml -ts shell/translations/byteback_tr.ts -no-obsolete` and translate 100% of strings (`0` `type="unfinished"`).
   - Theme colors must come exclusively from `shell/qml/Theme.js` using QML `#AARRGGBB` (alpha-first) notation and meeting WCAG AA 4.5:1 text contrast.
6. **Mandatory verification gate at the end of EVERY phase:**
   ```powershell
   # 1. Engine Release build + full test suite
   cmake --build engine/build --config Release --target byteback_tests --parallel 4
   ctest --test-dir engine/build -C Release -j 8 --output-on-failure

   # 2. Shell Release build + full 22+ test suite
   cmake --build shell/build --config Release --parallel 4
   ctest --test-dir shell/build -C Release --output-on-failure

   # 3. ASan check (from x64 VS Developer PowerShell)
   cmake -S engine -B engine/build-asan -A x64 -DBYTEBACK_BUILD_TESTS=ON -DBYTEBACK_SANITIZERS=ON
   cmake --build engine/build-asan --config RelWithDebInfo --target byteback_tests --parallel 4
   ctest --test-dir engine/build-asan -C RelWithDebInfo -j 8 --output-on-failure

   # 4. Windows packaging + Qt-free PATH smoke
   powershell -ExecutionPolicy Bypass -File scripts/package-windows.ps1 -Version <VER> -QtBin "C:/Qt/6.8.3/msvc2022_64/bin"
   ```

---

## 1. Baseline vs. Commercial Leaders Gap Matrix

| Capability | Byteback v1.1.0 | Commercial Leaders (Benchmark) | Target Phase |
|---|---|---|---|
| **Signature carving catalog** | ~200 signatures (140+ built-in + 61 JSON) | Disk Drill 400+, PhotoRec 480+, R-Studio 300+ | **Phase 1A (v1.2)** |
| **Fragmented camera video (`moov`/`mdat`)** | Contiguous MP4/MOV + BGC 2–3 fragments | Disk Drill Advanced Camera Recovery, UFS Explorer Video | **Phase 1B (v1.2)** |
| **Corrupted photo/video repair** | Missing JPEG `FF D9` EOI append only | Disk Drill / Stellar / CleverFiles header/DHT graft | **Phase 1C (v1.2)** |
| **PDF & video/audio in-app preview** | Images, RAW embedded JPEG, UTF-8 text, Office XML text | Disk Drill / R-Studio full PDF pages, video frame scrub, WebP/TIFF | **Phase 2A–B (v1.3)** |
| **Hex structure template decoder** | Raw hex/ASCII + Shannon entropy + search | DMDE / WinHex / UFS Explorer live struct inspector | **Phase 2C (v1.3)** |
| **Folder-tree batch selection & pre-flight size check** | Single-folder filter + Select matching | Disk Drill / R-Studio hierarchical checkboxes + space gauge | **Phase 2D (v1.3)** |
| **Bad-sector imaging engine** | Single-pass skip-ahead + simple edge trim | GNU ddrescue / UFS Explorer 4-phase mapfile + reverse scrape + heatmap | **Phase 3 (v1.4)** |
| **Windows Storage Spaces** | `SPACEDB ` signature detection warning only | UFS Explorer / ReclaiMe / Disk Drill full pool/slab assembly | **Phase 4A (v1.5)** |
| **ZFS recovery** | Not implemented | UFS Explorer / R-Studio vdev label, uberblock TXG, LZ4/RAID-Z | **Phase 4B (v1.5)** |
| **Btrfs multi-device + compressed recovery** | Single-device + DUP/RAID1 + uncompressed/inline | UFS Explorer / R-Studio RAID5/6, subvolumes/snapshots, zstd/lzo/zlib | **Phase 4C (v1.5)** |
| **APFS FileVault2 & snapshots** | Unencrypted APFS catalog B-tree + checkpoints | UFS Explorer / Disk Drill Keybag PBKDF2/AES-KW/XTS + snapshots | **Phase 4D (v1.5)** |
| **ReFS full B+tree recovery** | Superblock / basic discovery only | UFS Explorer / R-Studio v1.2 & v3.x `MSB+` B+tree + extent walk | **Phase 4E (v1.5)** |
| **Multi-GB virtual disks (VMDK/QCOW2/VDI/DMG)** | Streaming for VHD/VHDX; 64 MiB cap on VMDK/QCOW2/VDI/DMG | R-Studio / UFS Explorer O(1)-RAM streaming for all VM formats | **Phase 4F (v1.5)** |
| **macOS & Linux native apps + code signing** | Windows unsigned only (POSIX engine syntax checked) | Disk Drill (Win+macOS signed), R-Studio (Win+macOS+Linux signed) | **Phase 5A–B (v2.0)** |
| **Remote LAN recovery & bootable rescue media** | Local disks/images only | R-Studio Agent (mTLS over LAN) + Live ISO / WinPE builder | **Phase 5C–D (v2.0)** |

---

## 2. Phase 1 (v1.2) — Signature Expansion (360+), Fragmented Camera Video Reconstruction & Media Repair

### Goal
Close the biggest consumer & prosumer gap versus Disk Drill and PhotoRec: recover modern camera RAW/video formats (including fragmented GoPro/DJI/Sony/Canon MP4/MOV streams whose `moov` atom is missing or separated) and repair partially truncated JPEGs/MP4s.

### Phase 1A — Validated Signature Catalog Expansion (200 → 360+)
- **Files to create / modify:**
  - `resources/signatures-camera-pro.json` (new curated overlay loaded alongside `signatures-extended.json` and `signatures-supplement.json` in `engine/src/carver/signature_engine.cpp` and bundled in `scripts/package-windows.ps1` + `installer/byteback.nsi`)
  - `engine/include/carver/structural_parsers.h`
  - `engine/src/carver/parsers/bounded_size_parsers.cpp`
  - `engine/src/carver/parsers/mp4_carver.cpp`
  - `engine/src/carver/parsers/raw_camera_parsers.cpp` (new)
  - `engine/src/carver/parsers/media_container_parsers.cpp` (new)
  - `engine/src/carver/signature_engine.cpp`
  - `engine/CMakeLists.txt`
- **Engineering details:**
  1. **Zero noisy signatures policy:** Every new signature MUST have either (a) a structural size parser returning an exact byte length from container headers/chunk tables, OR (b) an unambiguous header (≥4 bytes or header + secondary magic at fixed offset) + exact footer + structural validator.
  2. **Priority format groups (+160 formats):**
     - *Camera RAW & Pro Photo:* Canon `CR3` (ISOBMFF `ftypcrx `), Nikon `NEF`/`NRW` (TIFF-IFD SubIFD max offset walker), Sony `ARW`/`SR2`, Fujifilm `RAF` (`FUJIFILMCCD-RAW ` header @0x54 JPEG offset + @0x58 length + @0x64 CFA offset/len), Panasonic `RW2` (`II\x55\x00`), Olympus `ORF` (`IIRO`/`IIRS`), Adobe/Leica `DNG`, Hasselblad `3FR`, Phase One `IIQ`, Pentax `PEF`, Sigma `X3F` (`FOVb`), `HEIC`/`HEIF`/`AVIF` (ISOBMFF brands), `JXL` (`\xFF\x0A` / `00 00 00 0C 4A 58 4C 20`), `EXR` (`76 2F 31 01`), `WEBP` (RIFF size), `ICNS`, `DDS`, `TGA` (validated footer `TRUEVISION-XFILE.\0`).
     - *Pro Video & Broadcast:* `MXF` (SMPTE KLV partition pack walker), `BRAW` (Blackmagic ISOBMFF `ftypbraw`), `R3D` (`RED1`/`RED2`), `MTS`/`M2TS` (192-byte TS sync `0x47` periodicity parser), `TS` (188-byte sync parser), `WEBM`/`MKV` (EBML Segment size + cluster walker), `ASF`/`WMV`/`WMA` (GUID header object size).
     - *Audio & DAW:* `FLAC` (metadata blocks + frame sync walker), `OGG`/`OPUS` (OggS page sequence + granule/segment-table exact length), `M4A`/`ALAC` (ISOBMFF), `AIF`/`AIFF`, `CAF` (`caff`), `DSF` (`DSD ` chunk length), `WAV`/`RF64` (`ds64` 64-bit size), `ALS` (Ableton gzip), `FLP` (`FLhd` chunk length).
     - *Databases, Mail & Forensics:* `SQLite` (page_size × page_count exact size), `PST`/`OST` (`!BDN` 64-bit `ibFileEof` @0xB8), `ESE`/`EDB` (Jet Blue DB header), `MDB`/`ACCDB` (`Standard Jet DB`/`Standard ACE DB`), `REGF` (Windows Registry hive `hbin` walker), `LNK`, `PF` (Prefetch), `EVTX` (chunk count × 65536).
     - *CAD, 3D, Design & Archives:* `DWG` (`AC10xx` section map), `SKP`, `BLEND` (`BLENDER` + `ENDB` footer), `GLB` (`glTF` 12B total length), `STL` (binary `84 + triCount * 50`), `FBX` (`Kaydara FBX Binary`), `AI`/`EPS`, `INDD`, `AFPHOTO`/`AFDESIGN`, `LZ4` (`04 22 4D 18` frame walker), `ZST` (frame walker), `WIM` (`MSWIM\0\0\0` XML/lookup table end), `CAB` (`MSCF` `cbCabinet` @8), `RPM`, `DEB` (`!<arch>\n`), `VDI`/`VMDK`/`QCOW2`/`VHDX` carve headers.
  3. **Extend `TiffIfdSizeParser` (`raw_camera_parsers.cpp`):** Walk IFD0, SubIFDs (`0x014A`), ExifIFD (`0x8769`), StripOffsets/StripByteCounts (`0x0111`/`0x0117`), TileOffsets/TileByteCounts (`0x0144`/`0x0145`), and JpegInterchangeFormat (`0x0201`/`0x0202`) up to 100 GiB ceiling with visited-IFD cycle guard.
- **Tests:** `engine/tests/test_signature_coverage.cpp` (`EXPECT_GE(carver.signatureCount(), 350u)`), `engine/tests/test_raw_camera_parsers.cpp` (synthetic CR3/RAF/NEF/RW2/PST/GLB/OGG/MXF/MTS boundary + overflow fuzz fixtures).

### Phase 1B — Fragmented MP4/MOV Camera Video Reconstruction ("Advanced Camera Recovery")
- **Problem:** Action cams (GoPro, DJI, Insta360) and mirrorless cameras (Sony, Canon, Panasonic) interleave video/audio frames (`mdat`) with metadata/LRV/THM files on FAT32/exFAT SD cards, writing `moov` last. Deleting or formatting fragments `mdat` across non-contiguous clusters and often orphans or corrupts `moov`.
- **Files to create / modify:**
  - `engine/include/carver/video_reconstructor.h`
  - `engine/src/carver/video_reconstructor.cpp`
  - `engine/src/carver/parsers/mp4_carver.cpp`
  - `engine/src/scan_coordinator.cpp` (post-carve reconstruction pass for unallocated/orphan `ftyp`+`mdat` hits when deep scan finishes)
  - `engine/src/recovery/recovery_engine.cpp` (materialize reconstructed `moov` on recovery)
  - `engine/include/byteback_db.h` (`FileRecord::reconstructed` flag + `reconstructParamsJson` persisted in SQLite `files` table via schema migration)
- **Algorithm:**
  1. **Reference Profile Harvester:** Scan already-found valid intact `.mp4`/`.mov` files on the same volume to extract codec template descriptors (`stsd` box: `avc1`/`avcC` SPS+PPS or `hvc1`/`hev1`/`hvcC` VPS+SPS+PPS, audio `mp4a`/`esds` or `lpcm`/`sowt`, timescale, width, height, sample rate, channel count). If no intact sibling exists, extract SPS/PPS/VPS directly from inline Annex-B / length-prefixed IDR frames inside `mdat`.
  2. **Cluster Frame Classifier (H.264 / H.265 / AAC / PCM):**
     - Walk candidate clusters starting from an orphaned `ftyp`+`mdat` header across unallocated clusters (using `UnallocatedMap` so live-owned clusters are skipped).
     - Validate length-prefixed NAL units (`uint32_be nalLen`, `nalType = header & 0x1F` for AVC or `(header >> 1) & 0x3F` for HEVC): require valid NAL length bounds, IDR (`5` / `19`–`20`), non-IDR slice (`1`), SEI (`6`), SPS/PPS consistency, and entropy range (exclude zero/ASCII/other-file clusters like `.LRV` or `.JPG` headers).
     - Detect interleaved audio frames (AAC ADTS/raw frame size heuristics or 16-bit PCM cadence) and collect per-frame `(physicalByteOffset, byteLength, isKeyframe, trackId)` index.
     - Stop assembling a stream when consecutive non-matching clusters exceed camera interleave window (e.g. 64 MiB) or a new `ftyp` begins.
  3. **Synthetic `moov` Box Synthesizer:**
     - Emit a standards-compliant ISO/IEC 14496-12 `moov` atom containing `mvhd`, video `trak` (`tkhd`, `mdia` -> `mdhd`, `hdlr("vide")`, `minf` -> `vmhd`, `dinf`, `stbl` -> `stsd`, `stts`, `stsc`, `stsz`, `co64`, `stss` keyframe index), and optional audio `trak` (`hdlr("soun")`).
     - Compute exact `co64` chunk offsets relative to the output file's rewritten `[ftyp][mdat (contiguous packed frames)][moov]` layout!
  4. **Confidence & Honesty:** Tag reconstructed records with `reconstructed = true`, `source = "video_reconstructed"`, and confidence proportional to valid keyframe count + SPS/PPS match (`55–85`). Never mark an empty or 0-keyframe stream as recoverable.
- **Tests:** `engine/tests/test_video_reconstructor.cpp` — build a fragmented 2-chunk + interleaved-junk synthetic H.264 MP4 (missing `moov`) plus an intact reference MP4 on a FAT32 memory image; verify `VideoReconstructor` rebuilds a valid playable `[ftyp][mdat][moov]` whose `stsz`/`co64`/`stss` point to the exact original NAL payloads byte-for-byte!

### Phase 1C — Corrupted JPEG & PNG Media Repair
- **Files to create / modify:**
  - `engine/include/recovery/media_repair.h`
  - `engine/src/recovery/media_repair.cpp`
  - `engine/include/byteback_api.h` (`bb_recover_options`: add `int repair_corrupted_media;` + update `engine/src/api/api_layout_pins.cpp`!)
  - `engine/src/recovery/recovery_engine.cpp`
  - `shell/qml/RecoveryPage.qml` (plain-language checkbox: `"Attempt repair on damaged photos and videos"`)
- **Algorithm:**
  - **JPEG Repair:** If a recovered JPEG lacks `DHT` (`FF C4`) or `DQT` (`FF DB`) tables (common in MJPEG/stripped camera JPEGs), inject standard Annex K Huffman tables (or graft DQT/DHT from an intact camera sibling with matching `SOF0` chroma subsampling); if `SOS` scan data ends prematurely or contains trailing garbage/zeros, truncate cleanly at the last valid MCU/restart marker and append `FF D9`.
  - **PNG Repair:** Verify `IHDR` CRC and chunk chain; if final `IDAT` is slightly truncated and `IEND` is missing, fix the last `IDAT` length/CRC and append a valid `IEND` chunk so image viewers render the surviving top portion instead of failing completely.
  - **Strict honesty:** Write repaired files only when `repair_corrupted_media != 0` and report distinct outcome `"Recovered (repaired)"` (plain-language) vs `"Recovered"` so forensic untouched bit-for-bit integrity is preserved by default!
- **Tests:** `engine/tests/test_media_repair.cpp` (truncated JPEG, DHT-less JPEG, missing-IEND PNG, verify bit-exact unmodified mode when `repair_corrupted_media == 0`).

---

## 3. Phase 2 (v1.3) — Rich In-App Previews, Hex Structure Templates & Power-User UX

### Goal
Match Disk Drill's visual preview experience (real PDF pages, real video frames, WebP/TIFF rendering) and DMDE/R-Studio's expert inspection depth (decoded hex struct trees and folder-level batch selection with free-space pre-flight).

### Phase 2A — Native PDF Page Preview
- **Files to create / modify:**
  - `shell/src/pdf_preview.h` & `shell/src/pdf_preview.cpp` (Windows: WinRT `Windows.Data.Pdf.PdfDocument` — **zero external DLL bloat**, ships built into Windows 10/11! Linux/macOS fallback: optional `libpdfium` / `poppler-cpp` via CMake `find_package`).
  - `shell/src/preview_provider.h` & `shell/src/preview_provider.cpp` (route `image://preview-pdf/<fileId>/<pageIdx>/<sessionToken>` + return page count via `ScanController::loadPdfPageCountAsync(fileId)`).
  - `shell/qml/PreviewPane.qml` (multi-page PDF viewer with `Prev / Page X of Y / Next` buttons, 1024px crisp render, plain-language fallback if encrypted/corrupt PDF).
- **Security invariant:** Cap input PDF buffer at 16 MiB and render timeout at 3 seconds on the worker thread pool (`PreviewGate` shared lock). Never invoke external PDF viewers.

### Phase 2B — WebP/TIFF Plugins & Real Video Keyframe Extraction
- **Files to create / modify:**
  - `scripts/package-windows.ps1` (verify and stage `qwebp.dll`, `qtiff.dll` if present via `qtimageformats` module in `scripts/setup-qt.ps1`).
  - `engine/src/recovery/preview_reader.cpp` (optional compile-time `BYTEBACK_HAS_MEDIA_DECODE`: on Windows use built-in **Media Foundation** `IMFSourceReader` over an in-memory `IMFByteStream` to extract a crisp RGB/JPEG keyframe from H.264/HEVC/MP4/MOV/MKV/WMV without shipping 40 MB of FFmpeg DLLs! Keep pure-C++ embedded JPEG fallback for POSIX/offscreen).
  - `shell/qml/PreviewPane.qml` (show extracted video frame with subtle `"Video frame"` pill and resolution/duration metadata).

### Phase 2C — Expert Hex Structure Templates (`ExpertPage.qml`)
- **Files to create / modify:**
  - `engine/include/forensic/hex_templates.h`
  - `engine/src/forensic/hex_templates.cpp`
  - `engine/include/byteback_api.h` (`bb_hex_decode_template(const uint8_t* data, uint32_t len, const char* template_name, char* json_out, uint32_t json_cap)` — auto-detects or decodes named structure at current offset into field array `{name, offset, length, rawHex, decodedValue}`)
  - `engine/src/api/api_expert.cpp` & `engine/src/api/api_layout_pins.cpp`
  - `shell/src/scan_controller.h` & `shell/src/scan_controller.cpp` (`decodeHexTemplate(templateName)`)
  - `shell/qml/ExpertPage.qml` (collapsible right-hand **Structure Inspector** panel: Auto / MBR / GPT / NTFS Boot / MFT Record / FAT32 BPB / exFAT Boot / ext4 Superblock / XFS Superblock / Btrfs Superblock / APFS NXSB / BitLocker FVE / LUKS / PE / ELF; clicking any field highlights its byte span in the hex view).
- **Tests:** `engine/tests/test_hex_templates.cpp` (verify every template against golden byte fixtures and truncated/hostile inputs).

### Phase 2D — Folder-Tree Multi-Select & Recovery Free-Space Pre-Flight
- **Files to create / modify:**
  - `engine/include/byteback_api.h` (`bb_query_selected_bytes(bb_scan_session*, const uint64_t* ids, uint32_t count, uint64_t* total_bytes_out)` & `bb_check_dest_space(const char* folder, uint64_t required_bytes, uint64_t* available_bytes_out)`)
  - `shell/src/results_model.h` & `shell/src/results_model.cpp` (`Q_INVOKABLE void selectFolder(const QString& folderPrefix, bool selected)` + `Q_PROPERTY(qulonglong selectedTotalBytes READ selectedTotalBytes NOTIFY selectionChanged)`)
  - `shell/qml/ResultsPage.qml` (checkbox beside each folder in `folderSidebar` + extension filter input in advanced filter drawer)
  - `shell/qml/RecoveryPage.qml` (live capacity bar comparing `selectedTotalBytes` vs destination drive's available space BEFORE clicking Start recovery, preventing mid-recovery disk-full surprises!).
- **Tests:** `shell/tests/results_paging.cpp` (verify `selectFolder` & `selectedTotalBytes`), `shell_plain_language` + `shell_i18n` pass.

---

## 4. Phase 3 (v1.4) — `ddrescue`-Class Multi-Pass Bad-Sector Imaging Engine

### Goal
Match GNU `ddrescue` and UFS Explorer on physically failing HDDs/SSDs: never re-stress already-read sectors, isolate bad regions precisely without wasting head seeks, persist state in a standard `.map` file across power cycles, and visualize progress live.

### Phase 3A — GNU `ddrescue`-Compatible Persistent Mapfile
- **Files to create / modify:**
  - `engine/include/imager/rescue_mapfile.h`
  - `engine/src/imager/rescue_mapfile.cpp`
  - `engine/CMakeLists.txt`
- **Format & Data Structures:**
  - Standard GNU `ddrescue` ASCII mapfile format (interoperable with `ddrescue` / `ddrescueview`!):
    ```text
    # Mapfile. Created by Byteback
    # current_pos  current_status  current_pass
    0x00000000     ?               1
    #      pos        size  status
    0x00000000  0x10000000  +
    0x10000000  0x00010000  *
    0x10010000  0x00000200  -
    ```
  - Status enum: `NonTried ('?')`, `NonTrimmed ('*')`, `NonScraped ('/')`, `BadSector ('-')`, `Finished ('+')`.
  - Sorted non-overlapping interval vector with `setRange(offset, size, status)` that splits/merges adjacent identical-status ranges in O(log N) + atomic save (`<dest>.map.tmp` -> `fsync`/`FlushFileBuffers` -> rename to `<dest>.map`).
  - Strict parser bounds: reject overlapping/unsorted/overflowing intervals on load.

### Phase 3B — 4-Phase Multi-Pass State Machine (`DiskImager`)
- **Files to create / modify:**
  - `engine/include/byteback_imager.h`
  - `engine/src/imager/disk_imager.cpp`
  - `engine/include/byteback_api.h` (`bb_image_options_v2`: `format`, `allow_resume`, `reverse_pass`, `max_retries`, `read_timeout_ms`, `mapfile_path`; `bb_image_map_summary(job, buckets_out, bucket_count)` returning downsampled heatmap buckets `0=untried, 1=good, 2=retrying, 3=bad` + pass name + current speed)
  - `engine/src/api/api_expert.cpp` & `engine/src/api/api_layout_pins.cpp`
- **4-Phase Rescue Algorithm:**
  1. **Phase 1 — Copying (`?`):** Read forward (or reverse if `reverse_pass != 0`) in 64 KiB–1 MiB clusters. On read failure, mark failed cluster `*` (NonTrimmed) and exponentially skip ahead (`skipSize = min(maxSkip, skipSize * 2)` starting at 64 KiB up to 64 MiB), resetting `skipSize` on first good read. Loop until no `?` remains.
  2. **Phase 2 — Trimming (`*`):** For each `*` interval, read sector-by-sector from its leading edge until the first bad sector (mark bad sector `-`), then from its trailing edge inward until a bad sector; mark the untouched interior `/` (NonScraped).
  3. **Phase 3 — Scraping (`/`):** Read each remaining `/` interval one sector at a time (either forward or reverse); mark successes `+` and failures `-`.
  4. **Phase 4 — Retrying (`-`):** Optional `max_retries` (0..3) passes over `-` sectors alternating forward/reverse direction.
  5. **In-place patching & hash finalization:** Write every newly recovered `+` sector at its exact byte offset in `<dest>.part` (for RAW) or finalize E01 after rescue completes; compute final MD5 + SHA-256 over the completed image stream.

### Phase 3C — Live Sector Heatmap UI (`ExpertImagePage.qml`)
- **Files to modify:**
  - `shell/src/expert_tools.h` & `shell/src/expert_tools.cpp` (expose `imagePhase`, `imageSpeedBps`, `imageHeatmap` (`QVariantList` of 256 downsampled status ints), `imageMapPath`)
  - `shell/qml/ExpertImagePage.qml` (render a crisp 256-cell sector heatmap bar using `Theme.js` `success` / `warning` / `danger` / `surfaceMuted` tokens, phase badge `"Copying / Trimming / Scraping / Retrying"`, reverse-pass toggle, retry count combo, and mapfile location display).
- **Tests:** `engine/tests/test_rescue_mapfile.cpp` (interval split/merge, roundtrip parse/write, hostile mapfile rejection), `engine/tests/test_disk_imager_multipass.cpp` (memory volume with injected bad-sector islands: verify Phase 1 skip-ahead -> Phase 2 trim -> Phase 3 scrape recovers 100% of healthy sectors adjacent to bad sectors, persists `.map`, resumes cleanly after simulated mid-copy cancel, and produces exact MD5/SHA-256).

---

## 5. Phase 4 (v1.5) — Enterprise Storage Layers & Deep Filesystem Recovery

### Goal
Reach R-Studio / UFS Explorer territory on modern enterprise/prosumer storage: Windows Storage Spaces, ZFS, multi-device compressed Btrfs, encrypted APFS FileVault2, full ReFS B+tree, and streaming multi-TB virtual disks.

### Phase 4A — Windows Storage Spaces Assembly
- **Files to create / modify:**
  - `engine/include/fs/storage_spaces.h`
  - `engine/src/fs/storage_spaces.cpp`
  - `engine/src/fs/raid_detect.cpp` & `engine/src/api/api_drives.cpp` (support `ss:` multi-disk source URI alongside `raid:`, `lvm:`, `ldm:`)
  - `shell/qml/RaidPage.qml` (auto-detect & assemble Windows Storage Spaces pools alongside RAID/LVM2/LDM)
- **On-disk specification:**
  - Parse `SDBC` header (`offset 0x1000` / GPT Storage Spaces partition `E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D`) -> `SPACEDB ` metadata blocks (`SDBB` / `SDBD` record tables): Pool record (`type 1`), Drive record (`type 2`, GUID + size), Virtual Space record (`type 3`, provisioning type Simple/Mirror/Parity, column count, interleave bytes = 256 KiB default, slab size = 256 MiB default), Slab Extent records (`type 4`, mapping `(spaceId, logicalSlabIndex, columnIndex)` -> `(driveId, physicalSlabOffset)`).
  - Build a `StorageSpacesByteSource` implementing `ByteSource` (and attachable to `DiskReader`) supporting Simple (striped), 2-way/3-way Mirror (automatic fallback to live copy on degraded/missing drive), and Single/Dual Parity (XOR / GF(256) reconstruction via existing `raid6_math`).
- **Tests:** `engine/tests/test_storage_spaces.cpp` (synthetic 3-disk Simple, 2-way Mirror with 1 missing disk, and 3-disk Parity pools hosting FAT32/NTFS -> verify full scan & MD5 recovery).

### Phase 4B — ZFS Read-Only Recovery Parser
- **Files to create / modify:**
  - `engine/include/fs/zfs_parser.h`
  - `engine/src/fs/zfs_parser.cpp`
  - `engine/third_party/lz4/` (vendor minimal single-file BSD-2-Clause `lz4.c`/`lz4.h` — ~60 KB, zero deps!)
  - `engine/src/fs/partition_scanner.cpp` (`VolumeFsKind::Zfs` probe for `uberblock` magic `0x00BAB10C` at L0..L3)
  - `engine/src/scan_coordinator.cpp` (dispatch `VolumeFsKind::Zfs`)
  - `engine/CMakeLists.txt`
- **On-disk specification (OpenZFS `spa.h` / `dnode.h` / `zap_impl.h`):**
  1. Read all 4 `vdev_label_t` copies (L0 `@0`, L1 `@256 KiB`, L2 `@end-512 KiB`, L3 `@end-256 KiB`), parse XDR `nvlist` (`pool_guid`, `vdev_tree`, `ashift`, `type`: disk/mirror/raidz).
  2. Scan all 128 `uberblock_t` slots (`0x00BAB10C`, native or byte-swapped endianness) across all 4 labels; sort valid uberblocks by `ub_txg` descending. Walk the highest TXG for live files AND walk older surviving TXG uberblocks (`zfs_stale_txg`) for deleted file / rollback recovery!
  3. Implement `readBlockPtr(blkptr_t)`: resolve up to 3 DVA copies (`asize`, `offset = (dva_offset << 9) + 4 MiB`), decompress `LZJB` / `LZ4` / `GZIP` / `ZSTD`, verify `Fletcher4` / `SHA-256` checksum (lower confidence on mismatch, never silently trust garbage).
  4. Walk MOS (`DMU_OT_OBJECT_DIRECTORY` -> `root_dataset` -> `dsl_dir_phys_t` -> `dsl_dataset_phys_t` -> `ds_bp` -> ZPL `objset_phys_t`), parse `ZAP` micro-ZAP (`ZBT_MICRO`) and fat-ZAP (`ZBT_HEADER` + leaf chunks) directories, extract ZPL `znode_phys_t` / System Attributes (`SA_MAGIC`) timestamps/mode/size, emit indirect `blkptr_t` data runs.
  5. **RAID-Z1 / RAID-Z2 support:** Add `zfs_raidz` virtual block mapper (`vdev_raidz_map_alloc` geometry) for multi-disk ZFS vdevs in `RaidPage.qml`.
- **Tests:** `engine/tests/test_zfs_parser.cpp` (synthetic OpenZFS single-vdev image with nvlist, uberblock ring with 2 TXGs, LZ4-compressed file, micro-ZAP & fat-ZAP directories, deleted file recovered from TXG-1 uberblock, corrupt checksum confidence downgrade).

### Phase 4C — Btrfs Deep Recovery (Multi-Device, Subvolumes/Snapshots & Compression)
- **Files to modify:**
  - `engine/src/fs/btrfs_parser.cpp`
  - `engine/src/recovery/recovery_engine.cpp`
  - `engine/third_party/zstd/` (or lightweight vendored zstd/lzo decompressor if not already linked; check `engine/CMakeLists.txt`)
- **Engineering details:**
  1. **Multi-device chunk translation:** Accept a multi-disk `VirtualRaid` / device map keyed by `devid` so `ChunkMap::translate` resolves `RAID0`, `RAID1`, `RAID1C3/C4`, `RAID10`, `RAID5`, and `RAID6` chunks across multiple physical/image members.
  2. **Subvolumes & Snapshots:** Walk `ROOT_TREE` for all `BTRFS_ROOT_ITEM_KEY` (`132`) entries with objectid `>= 256` (`FS_TREE` + subvolumes + read-only/deleted snapshots), resolve subvolume mount names via `BTRFS_ROOT_REF_KEY` (`156`), and prefix paths cleanly (`/@home/...`, `/@snapshots/2026-12-01/...`).
  3. **Compressed Extent Recovery:** Extend `FileRecord::DataRun` (or `FileRecord::compressionCodec` enum: `None=0, Lznt1=1, Zlib=2, Lzo=3, Zstd=4`) and decompress `BTRFS_COMPRESS_ZLIB (1)`, `BTRFS_COMPRESS_LZO (2)`, and `BTRFS_COMPRESS_ZSTD (3)` extents byte-exact in `RecoveryEngine::recoverFile` and `PreviewReader`!
- **Tests:** `engine/tests/test_btrfs_parser.cpp` (add subvolume + snapshot test, zlib/lzo/zstd compressed extent recovery roundtrip, 2-disk RAID0/RAID1 chunk test).

### Phase 4D — APFS FileVault2 Encryption & Snapshots
- **Files to create / modify:**
  - `engine/include/fs/apfs_crypto.h`
  - `engine/src/fs/apfs_crypto.cpp`
  - `engine/src/fs/apfs_container.cpp`
  - `engine/src/fs/partition_scanner.cpp` (`bb_detect_encryption_at` returns new `BB_ENCRYPTION_FILEVAULT2`)
  - `engine/include/byteback_api.h` (`BB_ENCRYPTION_FILEVAULT2`, `BB_UNLOCK_FILEVAULT2_PASSWORD`, update `api_layout_pins.cpp`)
- **On-disk specification (Apple APFS Reference):**
  1. Read container keybag (`nx_keylocker` `prange_t` in `NXSB` @0x508), decrypt container keybag using AES-XTS-128 with container UUID as key + block number as tweak.
  2. Locate volume keybag (`KB_TAG_VOLUME_KEY` = `0x02`) -> read volume keybag -> locate `KB_TAG_VOLUME_UNLOCK_RECORDS` (`0x03`) matching user password or Personal Recovery Key (PRK `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
  3. Derive KEK via `PBKDF2-HMAC-SHA256(password, salt, iterations)`, unwrap VEK via existing `engine/src/crypto/aes_kwp.cpp` (RFC 3394 AES Key Wrap!).
  4. Decrypt APFS encrypted file extents (`APFS_DSTREAM_ID` / `crypto_id` -> `cpx_key` via `AES-XTS-128` using 512B/block tweak) during `RecoveryEngine` & `PreviewReader` reads.
  5. Walk `apfs_snap_meta_tree_oid` (`APSB` @0xB0) to enumerate and recover files from APFS snapshots.
- **Tests:** `engine/tests/test_apfs_crypto.cpp` (synthetic container+volume keybag encrypted with real PBKDF2 + RFC3394 KEK + AES-XTS-128 VEK -> unlock with password, reject wrong password, recover plaintext file).

### Phase 4E — Full ReFS (v1.2 & v3.x) B+Tree Recovery
- **Files to modify:**
  - `engine/src/fs/refs_parser.cpp`
- **Engineering details:**
  - Parse VBR (`ReFS\0\0\0\0`), Superblock (`SUPB` at LCN 0x1E + backups), dual Checkpoints (`CHKP` — select highest sequence number, keep older checkpoint for stale/deleted recovery), Object ID Table (`MSB+` tree), Directory Tables (`0x30` name entries + `0x20`/`0x80` standard info + `$DATA` extent runs), and Container/Allocator translation for ReFS v3.x (virtual cluster -> physical cluster mapping via Container Table!).
- **Tests:** `engine/tests/test_refs_parser.cpp` (synthetic ReFS v3.4 image with SUPB, CHKP, Container Table, Object Table, and nested directory + multi-extent file recovery).

### Phase 4F — O(1)-RAM Streaming Virtual Disk Readers (VMDK, QCOW2, VDI, DMG)
- **Files to modify:**
  - `engine/src/io/vhd_source.cpp` & `engine/include/io/vhd_source_internal.h`
- **Engineering details:**
  - Replace the 64 MiB `extract*Payload` in-memory expansion for large disk images with streaming `ByteSource` subclasses (mirroring existing `DynamicVhdByteSource` & `VhdxStreamingByteSource`):
    - `VmdkStreamingByteSource`: hold only Grain Directory + LRU cache of 64 Grain Tables (supports Sparse, `GD_AT_END` StreamOptimized zlib grains, `VMDK_GTE_ZERO`, and parent backing-file chains).
    - `Qcow2StreamingByteSource`: hold L1 table + LRU cache of 64 L2 tables (supports `QCOW_OFLAG_ZERO`, compressed zlib clusters, and backing files).
    - `VdiStreamingByteSource`: hold BAM (Block Allocation Map) + streaming block reads (supports `0xFFFFFFFF` zero/unallocated blocks).
    - `DmgStreamingByteSource`: parse `koly` trailer + XML `blkx`/`mish` chunk table once, stream-read and LRU-cache decompressed UDZO (zlib) / UDBZ (bzip2) / UDCO (ADC) / UDRW chunks on demand!
- **Tests:** `engine/tests/test_vhd_source.cpp` (add >64 MiB sparse virtual-size streaming tests for VMDK, QCOW2, VDI, and DMG proving O(1) RAM usage and byte-exact reads).

---

## 6. Phase 5 (v2.0) — Cross-Platform Desktop, Code Signing & Remote Recovery Agent

### Goal
Ship trusted, signed, first-class native installers across Windows, macOS, and Linux, plus R-Studio-style LAN remote recovery and bootable rescue media.

### Phase 5A — Native macOS & Linux Desktop Builds
- **Files to create / modify:**
  - `engine/src/io/volume_mapper_posix.cpp` (Linux `/proc/mounts` + `/sys/block` + `lsblk` topology; macOS `statfs` + `DiskArbitration`/`IOKit` whole-disk mapping so evidence-disk protection works identically to Windows!)
  - `engine/src/smart/smart_monitor_posix.cpp` (Linux `SG_IO` ATA PASS-THROUGH + `/dev/nvme*` `NVME_IOCTL_ADMIN_CMD`; macOS `IOKit` `IOATASMARTInterface` / `IONVMeSMARTInterface`)
  - `engine/src/io/disk_reader_posix.cpp` (`listPhysicalDrives()` via `/sys/block` on Linux and `IOKit` `IOMedia` on macOS, plus SSD detection via `/sys/block/*/queue/rotational` and `kIOPropertyMediumTypeSolidStateKey`)
  - `shell/CMakeLists.txt` (platform-specific bundle/RPATH settings: `.app` bundle + `Info.plist` on macOS, AppDir/desktop file on Linux)
  - `shell/src/ui_settings.h` (macOS dark-mode `NSAppearance` sync; Linux `pkexec` relaunch-as-root)
  - `.github/workflows/release-linux.yml` (`.AppImage` + `.deb` + `SHA256SUMS.txt`)
  - `.github/workflows/release-macos.yml` (Universal2 `arm64+x86_64` `.dmg` + `SHA256SUMS.txt`)
- **Tests:** Run full 1,064+ engine tests and 22+ Qt offscreen shell tests on `ubuntu-latest` AND `macos-14` CI runners on every push!

### Phase 5B — Code Signing & Supply-Chain Integrity
- **Files to modify:**
  - `.github/workflows/release-windows.yml` (optional Authenticode signing step via Azure Trusted Signing / `signtool.exe` when signing secrets are present, signing BOTH `byteback-shell.exe` AND `byteback-<ver>-win64-setup.exe` with RFC 3161 timestamp)
  - `.github/workflows/release-macos.yml` (`codesign --options runtime --timestamp` + `xcrun notarytool submit --wait` + `xcrun stapler staple`)
  - Add CycloneDX/SPDX SBOM generation and GitHub Artifact Attestations (`actions/attest-build-provenance@v1`) for every release archive.

### Phase 5C — Read-Only Remote Recovery Agent (`byteback-agent`)
- **Files to create / modify:**
  - `engine/agent/main.cpp` (standalone minimal CLI binary `byteback-agent`: serves read-only block reads, drive list, and SMART queries over TLS 1.3 with an ephemeral one-time pairing token printed to stdout; zero write opcodes in the wire protocol!)
  - `engine/include/io/remote_source.h` & `engine/src/io/remote_source.cpp` (`RemoteByteSource` with LRU 1 MiB block cache + automatic reconnect, wired to `remote://host:port/diskN` source URI)
  - `shell/qml/RemoteConnectDialog.qml` (Expert-mode `"Connect to remote PC"` modal on `DrivePage.qml` / sidebar).
- **Security invariant:** Protocol has ONLY 4 opcodes (`LIST_DRIVES`, `OPEN_READONLY`, `READ_BLOCK`, `GET_SMART`). Pairing token uses SPAKE2/TLS-PSK or pinned ephemeral self-signed cert fingerprint verified by the user. Rate-limited auth; binds to user-specified interface only.

### Phase 5D — Bootable Rescue Media Script
- **Files to create:**
  - `scripts/build-rescue-iso.sh` (reproducible Debian Live / Alpine Linux minimal bootable ISO with Qt6 + `byteback-shell` auto-launched in kiosk mode, read-only udev automount disabled so damaged disks are never mounted writable by the OS!).

---

## 7. Execution Order & Milestone Acceptance Criteria

| Milestone | Target | Required Gates Before Tagging |
|---|---|---|
| **v1.2.0** | Phase 1 (1A + 1B + 1C) | ≥350 signatures with structural/footer bounds; fragmented MP4/MOV reconstruction E2E test passes; JPEG/PNG repair tests pass; ASan/UBSan 0 errors; `22/22` shell tests + `0` unfinished TR strings |
| **v1.3.0** | Phase 2 (2A + 2B + 2C + 2D) | Multi-page PDF preview + video keyframe + WebP/TIFF render verified; 14+ hex structure templates tested; folder checkbox batch select + destination free-space pre-check verified; Dark/Light screenshots inspected |
| **v1.4.0** | Phase 3 (3A + 3B + 3C) | GNU `ddrescue` mapfile interoperability test passes; 4-phase skip/trim/scrape/retry bad-sector imaging E2E test passes; live sector heatmap rendered in `ExpertImagePage.qml` |
| **v1.5.0** | Phase 4 (4A–4F) | Storage Spaces (Simple/Mirror/Parity), ZFS (multi-TXG + LZ4), Btrfs (multi-device + subvols + zstd/zlib/lzo), APFS FileVault2 (PBKDF2+AES-KW+XTS), ReFS v3 B+tree, and >64 MiB streaming VMDK/QCOW2/VDI/DMG all pass synthetic golden recovery tests + ASan/UBSan |
| **v2.0.0** | Phase 5 (5A–5D) | Windows, macOS, and Linux CI builds + tests green; signed installers (when certs configured); read-only mTLS `byteback-agent` LAN scan E2E test passes; bootable rescue ISO boots cleanly in QEMU |
