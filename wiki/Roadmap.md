# Roadmap

| Phase | Status | What it delivered |
|---|---|---|
| 1. Core extraction | Done | `byteback-core` static library and the C facade |
| 2. Qt skeleton | Done | QML shell, live drive list, end-to-end scan |
| 3A. Simple flow | Done | Drive → search → results pages, paged results, SSD notice, plain-language copy |
| 3B. Previews | Done | Thumbnails on a worker-decoded, cached provider; selection preview pane |
| 3C. Recovery and unlock | Done (limits noted) | Recovery wizard with per-file outcomes, pause and resume, BitLocker and LUKS unlock for containers at the start of a source. Encrypted partitions behind a partition table are not detected yet |
| 4. Expert view | Done, except RAID recovery | Raw bytes, activity log check, CSV export, drive details (partitions, SMART), results table, HTML report, content search, disk image, lost-partition search, RAID layout check and RAID scan (member images); Electron shell removed. Recovery, previews and imaging of RAID sets are not built yet |
| 5. Windows release | In progress | Installer, portable zip, checksums, SmartScreen guide |
| 6. macOS | Later | Starts after Windows is complete and field-tested |

Version 1.0 ships phases 1 to 5 for Windows.
