# Phase 18: Evidence and Report Provenance

`ReportGenerator.generate()` accepts an optional sequence of typed
`EvidenceReference` values. Each reference must belong to the report's exact
assessment ID. Reports include only the identifier, tool ID, canonical hash,
byte size, and UTC creation time; stored payload bytes are not copied into the
report by this option. Duplicate references are collapsed by evidence ID and
hash. Existing report generation signatures remain compatible because the
new parameter is keyword-only and optional.

Raw scanner output remains subject to the existing report sanitizer. A digest
is provenance metadata and does not establish that a finding is valid or
exploitable.

When the web runtime controller is enabled, it can generate a report after a
completed assessment and expose an authenticated download. The report output
directory is configured by the application; request data cannot choose paths.
The generated report's size and SHA-256 are persisted in its `report.generated`
event and verified when the dashboard serves a download.
