# Troubleshooting

## Qt not found when configuring the shell

Install Qt 6.8.3 (MSVC 2022, 64-bit) with `scripts/setup-qt.ps1`, then pass its
location:

```powershell
cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64
```

## The app does not start (missing Qt DLLs)

Add Qt's `bin` directory to `PATH` for the session, or run the portable build
from the release zip, which bundles the DLLs.

## The application shows no drives

Click **Refresh**. If the list stays empty, connect a USB drive and refresh
again. Drives that Windows will not describe are not listed.

## Recovery says the folder cannot be used

The output folder must exist, be writable, and be on a different drive from the
one you are recovering from. Choose another folder.

## Previews are missing for some images

Thumbnails use the image formats Qt ships with (JPEG, PNG, GIF, BMP, ICO, SVG).
WebP and TIFF previews are not shown in this release.

## Engine tests fail after a clean checkout

Make sure the engine build tree is configured with tests:

```powershell
cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
```
