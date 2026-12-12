# Troubleshooting

## Qt not found when configuring the shell

Install Qt 6.8.3 (MSVC 2022, 64-bit) with `scripts/setup-qt.ps1`, then pass its location:

```powershell
cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64
```

## The app does not start (missing Qt DLLs)

Add `C:\Qt\6.8.3\msvc2022_64\bin` to `PATH` for development runs, or run the portable build from `dist/byteback-1.1.0-win64/`, which bundles all required Qt DLLs and MSVC runtime files.

## Physical drives cannot be scanned (non-admin notice)

Windows requires administrator rights for raw physical disk reads. Click **Restart as admin** in the status bar on the Drives page (or run the installed application from Start Menu). Disk images can always be scanned without administrator rights.

## The application shows no drives

Click **Refresh**. If a newly connected USB drive does not appear, verify it is visible in Windows Disk Management and click **Refresh** again.

## Recovery says the folder cannot be used

The destination folder must exist, be writable, have enough free space, and live on a **different physical drive** from the one being recovered. Network shares and protected OS folders are rejected by design.

## Previews are missing for some files

Built-in thumbnails decode JPEG, PNG, GIF, BMP, ICO, SVG, embedded Camera RAW/TIFF JPEGs, inline UTF-8 text, and Office XML (`DOCX/XLSX/PPTX/ODT/ODS/ODP`) text. Full PDF page rendering and live video playback are scheduled for Phase 2 of [docs/COMPETITOR_PARITY_ROADMAP.md](../docs/COMPETITOR_PARITY_ROADMAP.md).

## Engine tests fail after a clean checkout

Ensure the engine build tree is configured with tests enabled and run CTest in parallel:

```powershell
cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
cmake --build engine/build --config Release --target byteback_tests --parallel 4
ctest --test-dir engine/build -C Release -j 8 --output-on-failure
```
