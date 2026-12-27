# Safe Packaging and Installed Artifact Verification

## Result: PARTIAL

The source manifest is correct for the inspected package layout. A clean,
temporary build produced a wheel and source distribution with all 46 current
Python modules and all three console-script entry points. The wheel installed
successfully into a newly created temporary venv with `--no-index --no-deps`;
installed module help and dashboard entry-point help passed. The generated
Windows wrapper executables were present but Windows Application Control
blocked directly launching one (`WinError 4551`). The project’s
`.venv-verify` environment was not changed.

The artifact was not tested with runtime dependencies installed in the
temporary venv, and no production deployment was tested. Therefore this is
not a production-readiness claim.

No files under `E:\Programing\Grad\` were accessed. No packages were
installed into `.venv-verify`, no source code or generated metadata was
modified, and no scanners or external targets were invoked.

## Initial state and source manifest

The following prior reports were read before work:

- `docs/PHASE24_FINAL_AUDIT.md`
- `docs/PHASE_PROGRESS.md`
- `docs/POST_PHASE24_OPERATIONAL_VERIFICATION.md`
- `docs/DEPLOYMENT_READINESS_REPORT.md`

The workspace has no Git metadata. `git status --short --branch` returned:

```text
fatal: not a git repository (or any of the parent directories): .git
```

Therefore Git cleanliness cannot be reported. No reset or revert was run.

Inspected source configuration is `pyproject.toml`:

- Build backend: `setuptools.build_meta`, requiring `setuptools>=68`.
- Package finder: `[tool.setuptools.packages.find] include =
  ["treatmind_security_engine*"]`.
- Python modules are arranged as regular packages with `__init__.py`,
  including `agent`, `events`, `policy`, `core`, `registry`, `reporting`,
  `scanners`, and `targets`.
- No non-Python package resources were found under
  `treatmind_security_engine`; no `package-data` rule is currently needed for
  the inspected source layout.
- The source manifest declares these console entry points:

```text
treatmind-recon = treatmind_security_engine.cli:main
treatmind-dashboard = treatmind_security_engine.agent.dashboard:main
treatmind-web-dashboard = treatmind_security_engine.agent.web_dashboard:main
```

The existing `.venv-verify` had build tooling available: setuptools 84.2.1,
build 1.6.1, and wheel 0.48.0. No build isolation or package download was
needed.

## Why wrappers were absent and why old metadata was stale

Read-only probes:

```powershell
Get-ChildItem -Name .venv-verify\Scripts\treatmind* -ErrorAction SilentlyContinue
.\.venv-verify\Scripts\python.exe -m pip show -f treatmind-security-engine
Get-Content -Raw -Encoding utf8 treatmind_security_engine.egg-info/entry_points.txt
Get-Content -Raw -Encoding utf8 treatmind_security_engine.egg-info/SOURCES.txt
```

No `treatmind-*` executable was listed in `.venv-verify\Scripts`. `pip show`
exited 1 with `Package(s) not found: treatmind-security-engine`: the project
distribution was not installed in that environment. The source directory
remained importable when it was the current working directory, which explains
why `python -m treatmind_security_engine...` worked without an installation.

The checked-in generated `entry_points.txt` listed only `treatmind-recon`; its
generated `SOURCES.txt` lacked all `agent/`, `events/`, and `policy/` package
sources. This metadata predates the current source layout and is stale. It is
not the authoritative manifest. `pyproject.toml` already declares the needed
package discovery and all three entry points, so **no source-manifest
correction is needed**. No generated metadata was edited manually.

## Clean temporary build and artifact inspection

To prevent setuptools from touching the project’s stale checked-in metadata,
the build was performed from a temporary staging copy containing only
`pyproject.toml`, `README.md`, and `treatmind_security_engine/**/*.py`. The
copy excluded the project’s `egg-info`, virtual environments, caches, and
build outputs. The staged build generated fresh metadata under the temporary
directory. The temporary directory was removed automatically after inspection.

Build command form, using the existing interpreter and installed backend with
network-disabled build isolation:

```powershell
.\.venv-verify\Scripts\python.exe -m build --no-isolation --outdir <temporary-dist> <temporary-source-copy>
```

Result: exit 0, building both:

- `treatmind_security_engine-0.1.0-py3-none-any.whl` (133,322 bytes in the
  inspected build)
- `treatmind_security_engine-0.1.0.tar.gz` (126,973 bytes in the inspected
  build)

Wheel inspection read the `.dist-info/entry_points.txt` inside the archive.
It contained:

```text
[console_scripts]
treatmind-dashboard = treatmind_security_engine.agent.dashboard:main
treatmind-recon = treatmind_security_engine.cli:main
treatmind-web-dashboard = treatmind_security_engine.agent.web_dashboard:main
```

All **46/46** `.py` files in the staged `treatmind_security_engine` source
were present in the wheel. In particular, the complete `agent` package,
including `dashboard.py`, `dashboard_control.py`, `runtime.py`,
`web_dashboard.py`, planner, provider, evidence, and workflow modules, was
included. No Python module was missing.

The source distribution was opened and inspected. It also contained all
**46/46** current package `.py` modules and a generated `entry_points.txt`
with all three scripts. The stale source-tree `SOURCES.txt` did not constrain
this clean build because the temporary source copy did not include old
`egg-info`.

No explicit package data was omitted: the package layout inspection found no
non-Python resources requiring a package-data declaration.

## Isolated wheel installation and entry-point verification

A new temporary venv was created with the existing Python using
`venv.EnvBuilder(with_pip=True)`. Its pip bootstrap came from the interpreter’s
local `ensurepip` bundle. The wheel was installed only into this temporary
venv with:

```powershell
<temporary-venv>\Scripts\python.exe -m pip install --no-index --no-deps --disable-pip-version-check <temporary-wheel>
```

Result: exit 0. `--no-index --no-deps` prevented network access and dependency
installation. Neither `.venv-verify` nor its packages were modified.

From a working directory outside the source checkout, both installed module
help commands passed:

```powershell
<temporary-venv>\Scripts\python.exe -m treatmind_security_engine.agent.dashboard --help
<temporary-venv>\Scripts\python.exe -m treatmind_security_engine.agent.web_dashboard --help
```

The installed distribution metadata listed all three scripts. The installed
dashboard and web-dashboard entry-point callables were loaded from
`importlib.metadata` and their argparse `--help` paths exited 0. The
`treatmind-recon` entry-point metadata was present but its help path was not
invoked because its CLI imports scanner-related modules and was outside this
dashboard-only check.

The generated files
`<temporary-venv>\Scripts\treatmind-dashboard.exe` and
`<temporary-venv>\Scripts\treatmind-web-dashboard.exe` existed. A direct
attempt to execute a generated wrapper was blocked by Windows Application
Control with `OSError: [WinError 4551] An Application Control policy has
blocked this file`. The policy was not bypassed. Consequently, entry-point
metadata and callables were verified, but the Windows wrapper executable
launch itself remains unverified on this host.

No full dashboard service was started from the dependency-free temporary venv:
the wheel was intentionally installed with no dependencies. The actual
source-module web `main()` startup, authenticated synthetic read, and graceful
shutdown were verified separately in the prior deployment-readiness check.

## Safe regression and dependency checks

Dashboard regression command:

```powershell
.\.venv-verify\Scripts\python.exe -m pytest tests\test_agent_dashboard.py tests\test_agent_web_dashboard.py tests\test_agent_dashboard_control.py -q -p no:cacheprovider
```

Result: **13 passed in 4.68s**, exit 0. The known non-fatal `pyreadline3`
Windows console teardown warning appeared after pytest completion; it is
documented in `docs/DEPLOYMENT_READINESS_REPORT.md`.

Dependency check:

```powershell
.\.venv-verify\Scripts\python.exe -m pip check
```

Result: `No broken requirements found.`

No production scanner test, target connection, package upgrade, dependency
installation, or metadata regeneration was performed.

## Readiness and remaining requirements

**Source manifest:** correct for the inspected package and entry points. No
manifest correction or packaging test change is needed.

**Wheel and sdist:** built and inspected successfully in temporary paths. Both
contain the full package and correct generated entry-point metadata.

**Isolated installation:** wheel installation with no dependencies succeeded
in a temporary venv. Installed module help and installed dashboard entry-point
help succeeded. Direct Windows wrapper launch was blocked by Application
Control, and full application runtime in that no-dependency venv was not
claimed.

**Current `.venv-verify`:** remains without the TreatMind distribution and
console wrappers. Source module commands remain available from the project
root. To get wrappers in that environment later, an authorized normal
installation step would be required; it was intentionally not performed.

**Release blocker:** do not distribute the checked-in stale `egg-info` as if
it described the current project. Before shipping, use the normal build
process from the current source and inspect the produced artifact as done
here. Do not manually edit generated metadata. Installed wrapper execution
should also be checked in a deployment environment where Application Control
permits the generated launchers.

**Not verified:** runtime dashboard operation from an installed artifact with
its full dependency set, direct generated `.exe` launch on a permitted host,
scanner behavior, external providers, production database behavior, and
platforms other than the tested Windows/Python 3.14 environment.

## Conclusion

**PARTIAL** — package source configuration is correct, and clean temporary
artifacts contain the required modules and entry-point metadata. A wheel was
installed and its dashboard module and entry-point help paths were exercised
in a separate venv without network access. The current `.venv-verify` remains
untouched; direct Windows wrapper launch is blocked by host policy, and full
installed runtime operation with dependencies was not tested.
