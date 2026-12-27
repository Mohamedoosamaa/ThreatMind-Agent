# Phase 20: Platform and Filesystem Support

The supported persistence deployment is a single TreatMind runtime on the
verified Windows 11 local NTFS host. The repository checks for known remote
filesystems and requires explicit operator confirmation when it cannot
identify the filesystem. SQLite WAL, `synchronous=FULL`, and process ownership
locks are used together. Network/shared filesystems are unsupported.

The source manifest declares Python 3.10 or newer. This host currently reports
Python 3.14.5 and SQLite 3.50.4; the existing suite has been exercised here.
Python 3.12 and Linux have not been independently verified in this workspace.
The local NTFS process-crash tests do not establish power-loss durability.
