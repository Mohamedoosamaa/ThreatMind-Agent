# Platform architecture

How the dashboard, event log, tool catalog and controlled tests fit together, and why they are built this way.

```
Browser (/app/)  --  /api/v1  --  PlatformService
                                    |-- ToolCatalog     installation, configuration, policy, readiness, proof
                                    |-- EventService    one ordered, persistent event log
                                    |-- PlatformStore   targets, findings, controlled tests, queries
                                    |-- health checks and controlled tests
                                    `-- RuntimeDashboardController -> AgentRuntime -> EngineAdapter -.
                                                                          planner       scope + rules |
Command line, treatmind-verify, SecurityEngine, SecurityOrchestrator, create_runtime() ---------------+
                                                                                                      v
                          rules -> answers -> audit record -> control -> tool in its own process -> end record
```

| Part | Files |
|---|---|
| Rules: what an operation will do this time | `policy/operation_risk.py`, reviewed facts in `registry/platform_catalog.py` |
| Approvals, consents, acknowledged requests | `policy/approvals.py` |
| Audit records, checkpoint, backup | `policy/audit.py`, command `treatmind-audit` |
| Controls while a tool runs | `core/kernel_limit.py`, `core/run_guard.py`, `core/name_resolution.py` |
| Where each credential may go | `core/credentials.py` |
| Which variables a tool and its programs see | `core/tool_environment.py` |
| Dashboard token, counters for wrong sign-ins | `agent/sign_in.py`, strength in `agent/token_strength.py` |
| Packages, programs, settings | `registry/dependency_manifest.py` |
| Installer and its report | `dependencies/`, `tools/` |

## Decisions

**The engine decides, not the planner.** A plan is only a proposal. `EngineAdapter` checks scope and policy again before each
step. The new decision observer is told the result afterwards and cannot change it.

**Two registries.** `build_default_tool_registry()` still returns the original 11 tools, so existing integrations behave as
before. `build_platform_tool_registry()` returns all 62 and is used by the dashboard.

**One set of rules at every entry point.** Each supported way to start a tool goes through the same steps. A test sends all 62 operations through
the entry points and compares the answers. Scanner classes, `EngineAdapter`, `PolicyEngine`, the planners and `core.isolation` are internal parts;
a program that calls them directly goes around the rules, and no library can prevent that.

**An operation runs by itself only behind a tested control.** Local, read-only or "only a `GET`" is not enough. Each control tests itself on the running
system, also after a kernel update. If the test fails or does not exist there, the operation asks.

| Control | How | What it does not cover |
|---|---|---|
| Kernel limit | The Linux kernel refuses network sockets to the tool and every program it starts | Reading and writing files |
| Library gate | Each request is checked inside the Python library before it is sent, and each connection by Python itself | Native code |
| Browser gate | The browser cannot reach any host. TreatMind fetches the permitted content for it | Defects in the browser itself |
| Arguments only | TreatMind chooses the arguments. Nothing watches the program | Everything the program does by itself, so these always ask |

**A tool sees its own keys only.** Its process gets a fixed list of variables before the tool starts. That stops inheritance, not a hostile program under the
same user account. The limits are in [Security](../SECURITY.md).

**Sign-in with limits.** The server cannot tell the owner from an attacker, because both are on this machine. So wrong attempts are limited in the same way for every token.
Separate counters keep an attack on one way in from closing the others: new browsers, each browser that signed in before, and programs. Sessions and live streams go on.
Sign-in forms are signed instead of stored, so opening the page often blocks nobody.

**The session cookie is only half of a session.** Browsers send cookies to every port of a host, so other local programs can receive it. The other half is a secret in the storage of the page, which
browsers separate by port. `page-key.js` keeps it, and every request of the console carries it in the header `X-TreatMind-Page`. That is why the console reads the live stream and reports with `fetch`:
`EventSource` and plain links cannot send a header. The server-rendered pages give a browser only `basic.js`, which fetches the page.

**No trust in the form of a token.** `sign_in.validate_token` is the one check for the command, `create_dashboard_server()` and `SignInGuard`. It estimates the entropy, at least
128 bits, and decodes hexadecimal, base32, base58, base64 and base85 first. If several encodings fit, the lowest result counts. UUIDs are recognized by their form alone, never by a plausible time, but not if unknown letters are directly attached; [Security](../SECURITY.md) has a table. Only tokens of 32 to 256 characters are assessed, in less than a second. An estimate says nothing about the origin of a token. The check characters of a generated token are public, so nothing but a hint for typing errors depends on them.

**No record, no run.** Approvals, consents and acknowledged requests are written to a hash-chained log before the tool starts. If that fails, the tool
does not start. The log is tamper-evident, not tamper-proof.

**The planner cannot answer.** Only an entry point for people creates an `Authorization`. The planner, an AI provider and text from a target have no way to
add to it. Dashboard answers belong to the preview that was shown, work once and end after 15 minutes.

**Separate status fields.** One tool can be installed, unconfigured and proven at the same time, so the catalog never merges
these into one value:

| Field | Question it answers |
|---|---|
| `installation_status` | Are its package and programs present? |
| `registration_status` | Is it in the reviewed catalog? |
| `configuration_status` | Are the required settings present? |
| `policy_status` | Is it offered? With the rules in force, always |
| `permission` | Does it run by itself, or does a person have to answer something? |
| `dependency_status` | Package, program, configuration, service, input and proof, with one derived summary |
| `readiness_status` | Could it run now? |
| `operational_status` | Did the real tool pass a controlled run in this setup? |
| `execution_status` | Is it running now? |

`OPERATIONAL` needs a recorded controlled run. If the package, program, scanner code, Python, the release of the operating system or the kernel
series changes afterwards, the status becomes `NOT_VERIFIED`. A new kernel build within the series keeps the proof, and the page says that the system
was updated since.

**One event log, next to the audit history.** Each assessment keeps its own permanent history in `events`. The same
transaction also writes to `event_log`, which holds sign-ins, health changes and tool tests too and gives every event one
global position. Retention removes rows from `event_log` only. Both tables are additions, so the database schema version is
unchanged and older versions can still open the file.

**No secrets in events.** The log refuses payloads with secret-like names or values. Tool output is cleaned and shortened
before it is stored as evidence. Planner events record the decision and a reason code, never a model's reasoning.

**Declined is not failed.** When a tool finds that a file is not its type, such as a PE parser given an ELF file, the step is
`tool.skipped` and the assessment continues. If every tool declines, the assessment fails.

## System health

Each part of the platform is checked every 15 seconds and is either required or optional. How the check of the connection works is in [How an assessment works](ASSESSMENT_PLATFORM.md#connection-check-on-windows).

| Overall status | Meaning |
|---|---|
| Healthy | Every required part works |
| Degraded | A required part is impaired, or an optional part that was set up does not work |
| Failed | A required part does not work |

- **An AI provider is optional.** Without one, the agent plans with its built-in rules and the platform is fully usable. The overall
  status therefore stays healthy, and the summary says "Optional: AI provider not configured".
- A configured AI provider is "Not verified" until it has made a plan since the last start. If it failed for the most recent plan, or
  its settings are wrong, the overall status is degraded.
- A tool that is ready but failed its last controlled test makes the status degraded. If no tool is ready, the status is failed.
- Audit records are a required part. If they cannot be written or their chain is broken, the status is failed. A checkpoint file that cannot be
  written makes it degraded.
- A read-only dashboard does not check the parts that only assessments need, and says that assessments are not configured.

## Event stream

`GET /api/v1/events/stream` needs the same authentication as every other request.

- The event ID is the log position. After a disconnect the browser sends `Last-Event-ID` and receives what it missed.
- `ready`, `heartbeat` (every 15 seconds), `gap`, `console` and `closing` are control messages. `console` says that execution logs have grown; the lines are then read from the log itself. `gap` means that retention removed
  events before the client could read them.
- Streams read from the database by position, so a slow client uses no extra memory. A client that stops reading for 20
  seconds is disconnected. At most 16 streams run at once.
- Filters: `severity`, `component`, `assessment_id`, `tool_id`, `status`, `correlation_id`, `event_type` (`tool.*` selects a
  family), `since`, `until`, `team`.

## API

All paths start with `/api/v1/`. Errors have the form `{"error": "message"}`.

| Method | Path | Purpose |
|---|---|---|
| GET | `overview`, `health`, `agent`, `settings`, `session` | State of the platform |
| GET | `tools`, `tools/{id}` | Catalog and one tool |
| POST | `tools/refresh` | Check installation and configuration again |
| POST | `tools/{id}/verify`, `tools/verify` | Run controlled tests; `approve` and `consents` answer for this run |
| POST | `assessments/preview` | What would run, what asks, who receives what. Contacts nobody |
| GET, POST | `assessments` | List, or start one, with the answers to a preview |
| GET | `assessments/{id}` | Steps, decisions and coverage |
| GET | `assessments/{id}/console?after=N`, `assessments/{id}/console/log` | Execution log after a line number, or as a text file |
| POST | `assessments/{id}/cancel` | Ask it to stop |
| POST | `assessments/{id}/reports` | Create a report |
| GET | `assessments/{id}/reports/{format}` | Download a report |
| POST | `assessments/preview`, `assessments` with `targets` | The same for 1 to 32 targets: `{"name", "objective", "concurrency", "targets": [...]}`; each target carries its own answers |
| GET | `assessment-groups`, `assessment-groups/{id}` | Assessments of several targets, with the state of each one |
| POST, GET | `assessment-groups/{id}/cancel`, `…/console`, `…/reports`, `…/reports/{format}` | As for one assessment, for all targets together |
| GET | `target-types`, `evidence-files` | What an assessment may use |
| GET | `findings`, `evidence`, `reports`, `events`, `events/stats` | Results and history |

## Known limits

- Results of assessments from version 7.1 or earlier are not stored, so new reports of them are not possible.
- The dashboard serves plain HTTP on the local machine only, and sessions end when it restarts.
- One dashboard process per database. Network file systems are not supported.
