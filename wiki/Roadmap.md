# Roadmap

## Delivered (v1.0.0 – v1.1.0)

| Phase | Status | What it delivered |
|---|---|---|
| 1. Core extraction | Done | `byteback-core` static library and layout-pinned C facade (`byteback_api.h`) |
| 2. Qt 6 shell foundation | Done | Native Qt 6.8 / QML shell, live drive enumeration, end-to-end scan lifecycle |
| 3A. Consumer flow | Done | Drive → Search → Results → Recover flow, 500-row paged results, SSD notice, plain-language CI gate |
| 3B. Previews | Done | Worker-decoded session-isolated thumbnails + inline UTF-8 text, Office XML (`DOCX/XLSX/PPTX/ODT`), and Camera RAW/TIFF embedded-JPEG preview |
| 3C. Recovery & encryption | Done | Per-file outcomes, pause/resume, BitLocker (password / 48-digit recovery key / FVEK) and LUKS1/2 unlock with x86-64 AES-NI |
| 4. Expert & forensic suite | Done | File/raw hex inspector + search + Shannon entropy, SHA-256 audit verification, CSV & HTML case reports, drive details (partitions, ATA/NVMe SMART, USN timeline, lost partitions), stoppable content search, resumable RAW/E01 imaging + `.E01` verify, RAID `0/1/1E/5/6/10/JBOD` + LVM2 + LDM builder |
| 5. Windows 1.1 Studio UI & hardening | Done | Recessed-rail Carbon Studio (Dark) & Swiss Alabaster (Light) UI with Win11 DWM titlebar sync, 100% EN/TR (`446/446`), 30-day saved sessions, protected Program Files NSIS installer, portable ZIP, 1,064 engine tests + 22 shell tests |

## Upcoming Competitor-Parity Roadmap (v1.2 – v2.0)

See the full phase-by-phase engineering specification in [docs/COMPETITOR_PARITY_ROADMAP.md](../docs/COMPETITOR_PARITY_ROADMAP.md):

| Phase | Target | Focus |
|---|---|---|
| **Phase 1 (v1.2)** | Carving & Media | 350+ validated file signatures + fragmented MP4/MOV/Camera `moov` reconstruction + JPEG/RAW repair |
| **Phase 2 (v1.3)** | Rich Previews & UX | Native PDF page rendering, live video/audio preview, hex structure templates, multi-tab workspace |
| **Phase 3 (v1.4)** | Bad-Sector Imaging | `ddrescue`-class multi-pass imaging (scrape, trim, reverse pass, persistent mapfile, bad-sector heatmap) |
| **Phase 4 (v1.5)** | Advanced Storage & FS | Windows Storage Spaces, ZFS read-only parser, Btrfs RAID5/6 + subvolumes/snapshots, APFS FileVault2, full ReFS B+tree |
| **Phase 5 (v2.0)** | Cross-Platform & Trust | macOS (`.dmg`) & Linux (`.AppImage`/`.deb`) native builds, Windows/macOS code signing, remote network agent |
