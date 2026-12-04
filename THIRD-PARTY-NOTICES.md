# Third-party notices — StartupGuard 1.0.0 for Windows x64

StartupGuard itself is MIT-licensed. The following components in the Windows distribution retain their own copyright and license terms. License texts are included in `licenses/` in the binary archive.

| Component | License and corresponding upstream source |
|---|---|
| CPython 3.13.15 | Python Software Foundation license and incorporated notices (`Python.txt`); [corresponding source](https://github.com/python/cpython/tree/v3.13.15). |
| Qt 6.12.1 | Qt Base libraries and Windows plugins under LGPL-3.0-only for this distribution (`LGPL-3.0-only.txt` and `GPL-3.0-only.txt`); [Qt Base source](https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/qtbase-everywhere-src-6.12.1.tar.xz), [translations source](https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/qttranslations-everywhere-src-6.12.1.tar.xz), and [Qt Base third-party attributions](https://doc.qt.io/qt-6/licenses-used-in-qt.html#qt-base). |
| PySide6 and Shiboken6 6.12.1 | LGPL-3.0-only for this distribution; [corresponding Qt for Python source](https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/pyside-setup-everywhere-src-6.12.1.tar.xz). |
| pywin32 312 | Upstream license and copyright notices (`pywin32/`); [corresponding source](https://github.com/mhammond/pywin32/tree/b312). |
| PyInstaller 6.22.3 | GPL-2.0-or-later with the bootloader distribution exception (`PyInstaller.txt`); [corresponding source](https://github.com/pyinstaller/pyinstaller/tree/v6.22.3). Build hooks: pyinstaller-hooks-contrib 2026.10 (`PyInstaller-hooks-contrib.txt`). |
| OpenSSL 3.0.21, libffi 3.4.4, bzip2 1.0.8, XZ Utils 5.2.5 and zlib 1.3.1 | CPython Windows runtime dependencies. See `licenses/CPython-dependencies/` and the [CPython Windows build manifest](https://github.com/python/cpython/blob/v3.13.15/PCbuild/get_externals.bat). |
| Microsoft Visual C++ runtime | Redistributable runtime files, copyright Microsoft Corporation; [Microsoft redistribution terms and files](https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files). |

Qt and the Python bindings are distributed as replaceable shared libraries under `_internal/PySide6` and `_internal/shiboken6`. To use compatible modified versions, build the matching Qt for Python and Qt components for Windows x64 and replace the corresponding bindings, DLLs and plugins in those directories. This distribution does not restrict modification of those LGPL components or reverse engineering to debug those modifications. Upstream source and build instructions are available through the links above.
