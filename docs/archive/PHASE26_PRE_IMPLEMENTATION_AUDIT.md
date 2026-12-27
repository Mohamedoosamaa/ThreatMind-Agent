# Phase 26 pre-implementation audit (findings record)

The Phase 26 audit was delivered in conversation as an audit-only report: no code was changed and no file
was saved. Its overall verdict was **READY WITH CONDITIONS**. This file records its findings table so the
remediation in `PHASE26_REMEDIATION_REPORT.md` can be traced finding by finding. The wording is condensed; the
substance of each finding is unchanged.

| ID | Severity | Finding |
|---|---|---|
| P1-01 | High | Stale `dist/` artifacts and `*.egg-info` were committed and did not match the source tree. |
| P1-02 | High | 41 third-party packages were mandatory dependencies, although the core imports none of them. |
| P1-03 | High | No real AI provider adapter existed; `LLMPlanner` could only be used with an integrator-supplied provider. |
| P1-04 | High | Crash recovery marked in-flight assessments `FAILED`, which hid that their outcome was uncertain. |
| P1-05 | High | Registry timeouts were metadata only; nothing stopped a hung scanner. |
| P1-06 | High | The test suite had no built-in guard against real network access (it relied on test discipline or plugins). |
| P2-01 | Medium | The Ropper/Frida binary test depended on which packages happened to be installed. |
| P2-02 | Medium | No check that the *installed* package (wheel in a clean environment) works; no CI definition. |
| P2-03 | Medium | Provider timeouts spawned threads with no upper bound on how many could pile up. |
| P2-04 | Medium | Provider failures collapsed into one generic `provider_error` reason. |
| P2-05 | Medium | HTTP and DNS tools could never reach `VERIFIED`; the httpx fallback was not tested end to end; PATH cache invalidation was untested. |
| P2-06 | Medium | The SQLite schema had no versioning or migration mechanism. |
| P2-07 | Medium | Hypothesis wrote `.hypothesis/` into the working directory. |
| P3-01 | Low | `treatmind-recon` exit code 2 meant both "incomplete coverage" and argparse usage errors. |
| P3-02 | Low | Package metadata incomplete: license `UNKNOWN`, no long description/readme. |
| P3-03 | Low | Runtime database, WAL/SHM and owner lock files were committed. |
| P3-04 | Low | Dashboard limits (500 assessments, 25 events/evidence) were undocumented. |
| P3-05 | Low | Human approval is never verified (`is_verified_human_approval` is always `False`). |
| P3-06 | Low | The build failed with Debian's setuptools 68 (`install_layout` quirk). |
| P3-07 | Low | The sdist shipped the test suite. |
