# Tool-generated SARIF 2.1.0 interoperability fixtures

Both reports were emitted against a harmless local file. To reproduce, copy
`interop_sample.py.txt` to a scratch directory as `interop_sample.py`, and copy
`interop-rule.yml` into that directory.
Linter rules are for an unused import and a demo print statement. No remote
targets, managed scan, or exploit tests were used.

* Ruff 0.12.12: `ruff check --isolated --no-cache --exit-zero --select F401 --output-format sarif interop_sample.py`.
  Only the absolute source URI was replaced with an example URI. The report
  explicitly gives the result level as `error`.
* Semgrep OSS 1.163.0: `semgrep scan --config interop-rule.yml --metrics=off --disable-version-check --sarif interop_sample.py`.
  This output gives the rule a default of `warning`, but does not set a level
  on the result itself. The offline preview's explicit-only summary records
  it as **Not stated**. This is not a claim about the effective SARIF level.

The Windows preview tests open both files through the desktop workflow,
verify exact chart counts, compare the complete redacted export, and confirm
that the input files are unchanged. No analyzers are installed or launched by
the preview or by the Windows tests.
