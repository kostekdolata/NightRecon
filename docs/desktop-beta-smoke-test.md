# Red Night desktop beta smoke test

Run this checklist on a clean Windows test account before handing an installer to beta testers. It covers installation, the desktop UI and local file handling only. Keep the test offline after obtaining the installer. Use synthetic files; don't run scans or connect to targets.

Record the build and installer versions separately, the installer SHA-256, and the Windows version. For upgrade tests, also record the previous build.

| Check | Pass condition |
| --- | --- |
| Clean install and first launch | Installation completes. The app opens from the Start menu without administrator rights or a crash. |
| About/version display | The displayed application version matches the build under test. The installer version is recorded separately. |
| Restart and settings | The app closes cleanly. A changed display preference, if supported, survives relaunch. |
| Empty and unavailable states | An empty workspace and unavailable optional components show a clear status rather than a blank screen or unhandled error. |
| Local report export | If the build supports offline reports, open a synthetic fixture, export to a folder whose path contains spaces, and verify the output opens and contains the expected fixture data only. If unsupported, mark this check N/A and record why. |
| Upgrade and uninstall | A supported upgrade preserves local settings and synthetic data. Uninstall removes launch shortcuts and does not silently delete user-created exports. |

Mark each row Pass, Fail, or N/A. For a failure, record the build version, steps, expected and actual behaviour, and a redacted screenshot or log if useful. A failed required check blocks the beta handoff until fixed and rerun. This checklist does not establish that any specific build has passed.
