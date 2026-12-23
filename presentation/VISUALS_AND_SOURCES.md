# Screenshots and diagrams in the presentation

All screenshots were taken on 23 December 2026 from a package built from `main`, commit `ee5b496`. The dashboard ran on 127.0.0.1 with sample data from the project (`verification/fixtures.py`). No image was generated or drawn to look like a screenshot. Terminal pictures show a real xterm window with commands typed into a real shell; the prompt `treatmind-lab:~/lab$` was set to hide the machine and folder name. Images were only cropped.

## Screenshots, terminal pictures and real reports

| Slide | Kind | Source |
|---|---|---|
| 1 | Screenshot | Dashboard page Overview |
| 7 | Screenshot | Dashboard page of the tool nmap, cropped |
| 8 | Screenshot | Dashboard page AI agent, cropped to the planner panel |
| 10 | Screenshot | Dashboard, preview of a scan of 127.0.0.1, cropped |
| 12 | Terminal | `treatmind-audit verify` on an unchanged and a changed copy of the real log. `tamper.py` is a small script written for this demonstration |
| 12 | Terminal | `treatmind-audit list`, one record with selected fields. The command was put into a small script |
| 13 | Terminal | `treatmind-recon` with a question and the answer yes |
| 13 | Terminal | `treatmind-recon` outside the scope, and without an answer |
| 14 | Screenshot | Dashboard page Overview |
| 14 | Screenshot | Dashboard page Live operations |
| 14 | Screenshot | Dashboard page Findings |
| 14 | Screenshot | Dashboard page System health |
| 15 | Screenshot | Dashboard, assessment of the sample auth.log, cropped |
| 15 | Screenshot | Dashboard, finding "Successful login after repeated failures", cropped |
| 16 | Terminal | `treatmind-recon` with Nmap and Impacket against an SMB server on port 4455 of the lab machine; `show_link.py` is a small script that prints the saved result |
| 17 | Screenshot | Dashboard, execution timeline of the auth.log assessment, cropped |
| 18 | Terminal | `curl` request to `/api/v1/tools/nmap` |
| 19 | Report | HTML report created by the dashboard for auth.log |
| 19 | Report | PDF report created by the dashboard for auth.log, page 1 |
| 20 | Terminal | `python -m pytest` on main: 954 passed, 7 skipped |
| 20 | Terminal | `gh api`, status of the CI jobs of main |
| 21 | Terminal | `treatmind-verify` without approvals, last lines |
| 22 | Terminal | `tools/install_dependencies.py --dry-run`, last lines without the folder path |
| 23 | Screenshot | Dashboard, failed assessment of the sample invoice.pdf, cropped |

## Diagrams and charts

These are drawings, and each diagram is labeled as one in the deck.

| Slide | Content | Drawn from |
|---|---|---|
| 4 | System architecture | import graph of the package: agent/, core/, policy/, engine.py, cli.py, verification/ |
| 6 | Overview of the 62 tools | registry/platform_catalog.py, docs/TOOL_STATUS_REPORT.md |
| 8 | How a plan is made | agent/planner.py, agent/provider_planner.py |
| 9 | Path of a dashboard assessment | agent/dashboard_control.py, agent/runtime.py, agent/engine_adapter.py, core/orchestrator.py, core/isolation.py, policy/audit.py, agent/evidence.py |
| 11 | Chart: tools by control | docs/TOOL_STATUS_REPORT.md |
| 16 | Processing of findings | core/assessment.py |
| 21 | Chart: proven tools by system | docs/TOOL_STATUS_REPORT.md; own runs for "our own runs" |

## Privacy check

- The dashboard token is not visible in any picture and not in the file.
- Addresses: only 127.0.0.1 and the reserved documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24.
- The picture of the CI status shows the repository name with the GitHub user name of its owner.
- The page Settings was left out, because it shows folder paths of the test machine.
