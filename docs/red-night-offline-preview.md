# Red Night Offline Preview

This separate Windows preview runs without the Red engine. It opens local SARIF 2.1.0 reports, shows aggregate counts in the dashboard, and exports a redacted JSON summary. It does not discover targets, execute integrations, or match findings to exploits.

1. Open **Red Night Offline Preview** from the Windows Start menu.
2. Use **File → Open SARIF report** and select an existing report (up to 8 MiB).
3. Review SARIF runs, recorded results and the result-level chart. **Review Findings** and **Preview Report** both show the imported counts. A missing result level is reported separately, not inferred.
4. Use **File → Export last SARIF summary** to save the most recent successful import's counts. It cannot overwrite that input file. Use **File → Clear imported summary** to drop the current report from memory.
5. Use **Audit → View session history** to see recent import and export outcomes. History is kept in memory, omits paths and raw evidence, and is cleared when you close the preview.

Imports never write to the input file or follow links referenced by it. Exported JSON contains counts only; it is not a finding-level report and does not verify whether a finding is real.

The Windows preview CI validates the dedicated installer, Start-menu launch, and uninstall on the development branch. This preview is not the full Red Night installer.

## Verified interoperability

The Windows tests include [tool-generated SARIF files](../tests/fixtures/offline_sarif)
from Ruff 0.12.12 and Semgrep OSS 1.163.0. This verifies offline import and
redacted summaries for those outputs, not integration execution or validation
of findings. Rule defaults and missing result levels are not treated as
explicit result levels.
