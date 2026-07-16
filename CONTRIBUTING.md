# Contributing

Use Python 3.11 or newer and `uv sync --extra dev`. Add a synthetic regression fixture for every behavior change,
especially paths, parser failures, report contracts, and producer compatibility. Finding codes are public API; add a
new code rather than changing an existing code's meaning.

Before submitting a change, run the exact validation block in the README. Keep tests offline, avoid private archive
content, and update `DESIGN.md` for consequential compatibility or threat-model decisions.

