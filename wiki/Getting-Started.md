# Getting Started

## Use Byteback

1. Download the installer (or the portable zip) from the GitHub Releases page.
2. Run it. SmartScreen may warn because the installer is not code-signed; see
   the install guide in `docs/` for the steps.
3. Choose the drive you lost files from.
4. Choose a quick search (fast, lists what is still on the drive) or a deep
   search (also looks for deleted files in free space, slower).
5. Select the files you want, choose an output folder, and start recovery.
   Each file reports whether it was recovered and why not if it was not.

Turn on **Expert mode** on the first screen for raw bytes, the activity log
check and a CSV export.

## Build from source

Requirements: Windows 10/11, Visual Studio 2022 (MSVC), CMake 3.20+, Qt 6.8.3
(MSVC 2022, 64-bit). `scripts/setup-qt.ps1` installs Qt to `C:\Qt\6.8.3\msvc2022_64`.

```powershell
cmake -S shell -B shell/build -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64
cmake --build shell/build --config Release
shell\build\Release\byteback-shell.exe
```

Engine tests:

```powershell
cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
cmake --build engine/build --config Release --target byteback_tests
ctest --test-dir engine/build -C Release --output-on-failure
```
