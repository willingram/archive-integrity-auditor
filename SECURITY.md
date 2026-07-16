# Security policy

## Supported version

Security fixes are applied to the latest released version.

## Reporting a vulnerability

Report path-containment bypasses, unexpected network access, parser execution, unsafe archive mutation, or JSON
contract issues privately to the repository maintainers. Include the tool version, platform, minimal synthetic
fixture, command, expected behavior, and observed finding/exit code. Do not include private archives or source
documents.

## Guarantees and limits

The auditor is offline-first and read-only. It treats persisted paths and media as hostile and does not follow an
escaping symlink under any policy. It is not a malware scanner or safe document viewer. Audit suspicious content in
an isolated environment and keep parser dependencies current. Structural parsers are constrained by byte/page limits
and a killable per-file wall-clock timeout; these controls do not replace operating-system memory limits for highly
hostile workloads.
