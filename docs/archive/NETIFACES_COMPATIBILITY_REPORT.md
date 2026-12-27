# netifaces Compatibility Report

## Findings

- The only runtime import is in `treatmind_security_engine/scanners/network.py`, inside `NetworkInterfaceScanner.run_scan()` (`import netifaces` around line 502).
- The scanner calls `gateways()`, `interfaces()`, and `ifaddresses()` and reads `AF_INET` and `AF_INET6`. It returns per-interface IPv4/IPv6 address and netmask data, plus gateway data. `InterfaceTarget("*")` enumerates all interfaces; a named target limits returned interface records to that name.
- `NetworkInterfaceScanner` is one of six registered network scanners. It is an optional scanner capability, not a module import needed to start the engine. The import happens only when that scanner runs.
- `core/assessment.py` mentions `netifaces` in a tool-to-category mapping. This is classification metadata and does not import or invoke the package.
- The test suite includes `test_netifaces_mock_enumeration_and_dependency_status`, which injects a fake module into `sys.modules` and checks address/gateway normalization. It does not require a real installation or exercise platform APIs.
- No additional dynamic import, `importlib` lookup, subprocess call, or indirect package invocation for netifaces was found in the source tree. References elsewhere are dependency declarations, docs, inventory, or tests.

## Runtime impact and fallback

`netifaces` is required only to execute `NetworkInterfaceScanner`. It is not required for other registered network scanners or general engine startup. `check_dependencies()` checks for the package before orchestration invokes a scanner. When unavailable, the orchestrator records that scanner as `NOT_INSTALLED` and does not call its `run_scan()` method. There is no fallback inside `NetworkInterfaceScanner`; if it is invoked directly without the package, the caught `ModuleNotFoundError` is returned as a failed interface-enumeration execution.

The scanner's behavior could be reimplemented, but a drop-in standard-library replacement is not straightforward. Python's standard library does not provide one portable API with this interface, especially for gateway enumeration and consistent IPv4/IPv6 interface details across Windows and POSIX. Replacing it risks platform-specific behavior changes. Keep the integration unless project owners explicitly choose to remove or replace local interface inventory.

## Dependency declarations

Both `pyproject.toml` and `requirements.txt` declare `netifaces>=0.11` as a main dependency. `pyproject.toml` declares Python `>=3.10`; it does not set an upper bound. The checked-in egg-info also lists the same requirement. The declarations currently make pip attempt to install netifaces even though its runtime use is confined to the optional interface scanner.

## Python and wheel compatibility

- The existing `.venv\Scripts\python.exe` reports **Python 3.14.5**. Its pip package list contains only `pip==26.1.1`; `netifaces` and `pytest` are not installed there. The venv was inspected but not changed.
- The Windows `py.exe` launcher and global `python` command resolve to Windows Store aliases that could not be executed. Therefore **Python 3.12.10 was not independently verified as installed or available locally** in this investigation.
- PyPI's `netifaces` 0.11.0 release files show Windows wheels for older CPython versions (including CPython 3.7 and 3.8), but no `cp312` or `cp314` Windows wheel. Pip on either Python 3.12.10 or 3.14.5 therefore has to build the package from its source distribution on Windows. Python 3.12 does not, by itself, remove the compiler requirement. A source build requires a compatible C compiler/toolchain; no Build Tools were installed or tested.
- This wheel finding is specific to the published upstream `netifaces` 0.11.0 release. Third-party wheels or alternate package names are not treated as equivalent or recommended without separate provenance and compatibility review.
- Other project dependencies were not installed or exhaustively compatibility-checked. The declared range `>=3.10` is not proof that the full dependency set supports Python 3.12 or 3.14. This report makes no whole-project compatibility claim.

Sources: [netifaces files on PyPI](https://pypi.org/project/netifaces/), [netifaces 0.11.0 release files](https://pypi.org/project/netifaces/0.11.0/).

## Available options

1. **Build upstream netifaces from source** using a compiler compatible with the selected interpreter. This is the most direct way to preserve current scanner behavior, but requires installing/configuring a C toolchain, which was explicitly out of scope for this investigation.
2. **Use a compatible older Python only if the rest of the project supports it.** This does not solve the absence of a CPython 3.12 Windows wheel for netifaces 0.11.0, so a compiler may still be required.
3. **Make netifaces an optional dependency for the interface-inventory feature.** This avoids blocking installation of the rest of the project on this optional scanner. The scanner should continue to report `NOT_INSTALLED` when the extra is absent. This preserves scanner behavior when installed, while allowing the overall project to install without it.
4. **Replace the scanner implementation.** This needs a separately designed, cross-platform adapter and tests for interface and gateway results. No source change is made in this investigation.

## Recommended solution

Treat `netifaces` as an optional dependency for local interface inventory, while retaining `NetworkInterfaceScanner` and its existing result shape. This matches its current runtime isolation and avoids requiring a compiler for unrelated project functionality. If interface inventory must be available in every installation, retain the dependency and use a suitable native build toolchain; switching to Python 3.12 alone is not a verified fix.

## Required code and packaging changes if approved

No code or dependency files were changed. If the optional-dependency recommendation is adopted:

- Move `netifaces>=0.11` from the main `pyproject.toml` dependency list to a named optional extra (for example, `interface-inventory`).
- Remove it from the unconditional `requirements.txt`, or document/provide a separate extra requirements file for that feature.
- Keep the scanner registration and its dependency check. Confirm that an absent package yields `NOT_INSTALLED` during normal orchestration and that direct scanner execution returns an explicit failure.
- Preserve and run the existing mocked scanner test, and add a dependency-absent orchestration test if coverage does not already verify that status path.
- Regenerate package metadata only through the project's normal build process after an approved dependency change.

## Verification performed and limits

Read-only source and manifest inspection found the locations above. No packages were installed, no dependency files or `.venv` were modified, and no tests were run because `pytest` is absent from the existing environment. Python 3.14.5 was verified from the project venv. Python 3.12.10 was not locally discoverable with the unavailable launcher, so its local installation status remains unverified. No files under the legacy project were accessed.
