# Optional Dependency Packaging Metadata Audit

## Scope

Inspected the project manifests, checked-in `treatmind_security_engine.egg-info` files, available build tools in the existing `.venv`, and the new netifaces tests. No package was installed, no metadata was regenerated, `.venv` was not changed, and application source was not edited. The legacy project was not accessed.

## Source manifest status

- `pyproject.toml` declares `netifaces>=0.11` under `[project.optional-dependencies]` as `interface-inventory = ["netifaces>=0.11"]`. This is the correct optional extra name and supports the usual `pip install -e ".[interface-inventory]"` syntax.
- `requirements.txt` no longer contains netifaces.
- `requirements-interface-inventory.txt` contains `netifaces>=0.11` as the separate optional requirements file.

The source declarations are consistent with the intended optional capability.

## Stale generated metadata

Two generated files still declare netifaces as a mandatory dependency:

- `treatmind_security_engine.egg-info\PKG-INFO`: `Requires-Dist: netifaces>=0.11` (line 17 in the inspected file). It also has `Provides-Extra: dev`, but no `interface-inventory` extra entry.
- `treatmind_security_engine.egg-info\requires.txt`: `netifaces>=0.11` appears in the base requirements section. It also has no `[interface-inventory]` section.

The other inspected egg-info files (`dependency_links.txt`, `entry_points.txt`, `SOURCES.txt`, and `top_level.txt`) had no netifaces declaration.

These files were not edited by hand.

## Build tooling and metadata regeneration

The declared build backend in `pyproject.toml` is `setuptools.build_meta`, with build requirement `setuptools>=68`. The normal standards-based project build command is:

```powershell
cd E:\Programing\TreatMind-Agent
python -m build
```

Run it with an environment that already has the `build` frontend and the declared setuptools build backend available. The command builds the configured project artifacts and lets the backend regenerate package metadata from `pyproject.toml`; it does not involve manually editing egg-info. It normally writes build artifacts such as `dist\` and may refresh generated metadata in the source tree.

The current project venv was checked with:

```powershell
.\.venv\Scripts\python.exe -m pip show setuptools wheel build pytest
.\.venv\Scripts\python.exe -m pip --version
```

`pip show` reported that `build`, `pytest`, `setuptools`, and `wheel` are not installed. Pip is present as version `26.1.1` under Python 3.14. Because the backend and build frontend are absent, do not run `python -m build` in this environment and do not install them as part of this audit. Metadata remains stale until a suitable build environment is provided.

## Test inspection

The four netifaces-related test cases in `tests\test_network.py` are pytest tests:

- `test_netifaces_mock_enumeration_and_dependency_status`
- `test_netifaces_missing_is_not_installed_in_orchestration`
- `test_netifaces_missing_direct_execution_fails_explicitly`
- `test_other_network_scanners_run_when_netifaces_is_missing`

All use pytest conventions and/or the pytest `monkeypatch` fixture, and the test module imports `pytest`. None can be run as tests without pytest. Python's built-in `py_compile` can check syntax only; it does not execute or verify test behavior. No tests were run in this audit.

## Exact audit commands

The inspection commands run from the project root were:

```powershell
Get-Content pyproject.toml
Get-Content requirements.txt
Get-Content requirements-interface-inventory.txt
Get-ChildItem treatmind_security_engine.egg-info -File | Select-Object Name
rg -n -i "netifaces|Requires-Dist|Provides-Extra" treatmind_security_engine.egg-info
Get-Content treatmind_security_engine.egg-info\requires.txt
Get-Content treatmind_security_engine.egg-info\PKG-INFO
Get-Content tests\test_network.py | Select-Object -Skip 338 -First 55
.\.venv\Scripts\python.exe -m pip show setuptools wheel build pytest
.\.venv\Scripts\python.exe -m pip --version
```

## Remaining steps

1. In an approved build environment that already has the `build` frontend and setuptools backend, run `python -m build` from the workspace root.
2. Inspect regenerated `PKG-INFO` and `requires.txt`: the base dependency list must not include netifaces, while the `interface-inventory` extra must include `netifaces>=0.11`.
3. When pytest and project test dependencies are already available, run the relevant network tests and then the full suite as required. Do not infer test success from syntax checks or metadata generation.

No changes were made other than this audit report.
