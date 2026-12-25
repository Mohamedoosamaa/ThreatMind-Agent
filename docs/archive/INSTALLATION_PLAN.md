# TreatMind-Agent Installation Plan

## Current workspace findings

- Workspace: `E:\Programing\TreatMind-Agent`.
- The workspace is empty. No project files, dependency manifests, tests, git repository, or virtual environment are present.
- The `python` command resolves to `C:\Users\<name>\AppData\Local\Microsoft\WindowsApps\python.exe`, which cannot be executed in this environment. A usable Python interpreter and version have not been verified.
- The legacy project was not accessed. No system packages, Python packages, external services, credentials, or network settings were changed.
- Since no stable baseline is present in the workspace, copy the desired stable TreatMind baseline into this workspace before integration work. Do not use the legacy directory as the working source.

## Proposed staged installation

This plan is informational. No installation has been run.

1. **Discover the host**: verify Windows/Kali, a usable Python interpreter and version, venv support, disk space, package managers, external binaries, installed package versions, and compatibility against a central dependency manifest.
2. **Create isolated environment**: create `.venv` inside `TreatMind-Agent`; do not install globally or modify another project.
3. **Install core group**: install only core dependencies, capture output and exact versions, and run import/health checks.
4. **Install Red Team group**: install supported dependencies, then verify required external programs separately from Python wrappers.
5. **Install Blue Team groups independently**: malware, threat intelligence, network, SIEM, forensics, cloud, assessment, and cryptography. Preserve successful groups if another group fails. Record required services, credentials, or input evidence without attempting to configure them.
6. **Install dashboard group**: install supported dashboard dependencies and verify local components.
7. **Verify and report**: run the project test suite once a real baseline and tests exist; generate `docs/INSTALLATION_REPORT.md` and `reports/dependency_status.json` with actual outcomes.

## Planned dependency groups

`core`, `red_team`, `blue_team_malware`, `blue_team_threat_intelligence`, `blue_team_network`, `blue_team_siem`, `blue_team_forensics`, `blue_team_cloud`, `blue_team_assessment`, `blue_team_cryptography`, `dashboard`, `development`, and `testing`.

The requested requirements files and setup scripts should be created only after auditing the copied baseline, so existing dependency structure and public interfaces can be preserved. The installer should read one central manifest and install groups separately and idempotently.

## Execution gate

Before installing, present the detected interpreter/version, exact dependency groups and package changes, compatibility findings, external tools that would remain separate, and any proposed system package changes. Do not apply system-level changes as part of this plan. A usable Python interpreter is currently unavailable, so no package compatibility or installation claims can yet be made.
