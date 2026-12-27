# Control Center browser tests

Run these commands from `tools/agent-control` with Python 3.10+, Node.js 20+, npm and Google Chrome installed. The test runner uses the installed Chrome browser through Playwright. The Control Center itself has no Node.js dependency.

```powershell
npm.cmd ci --ignore-scripts --prefix tests/browser
python -B tests/browser/smoke.py --demo --widths 1440,390 --strict --out demo
python -B tests/browser/smoke.py --widths 375,768,1024,1440 --strict --deep --axe --out verified
python -B tests/browser/smoke.py --widths 320,390,768,1024,1280,1920 --strict --stress --populated --deep --axe --out verified-stress
python -B tests/browser/smoke.py --widths 568,844,932 --strict --deep --axe --out landscape
```

Use `npm` on Linux. Each run starts the Python service on temporary loopback ports, with disposable SQLite databases, random operator credentials and a frozen ledger clock. Chrome uses a fresh context per viewport. The runner blocks requests outside the test service. It never connects to an existing console or starts workers.

Screenshots and `report.json` are written to `tests/browser/reports/<name>/`. Use a fresh output name when comparing revisions. Browser exceptions, failed assertions and unexpected HTTP errors fail the run. Use `--strict` to also fail on layout, focus and accessibility warnings.

- The default run covers empty and populated data, navigation, live refresh, drill-downs, filters, sorting, pagination, forms, the run inspector, audit export and sign-out.
- `--demo` captures the bundled demo on a new test database. `--quick` captures just sign-in and overview with the regular fixtures.
- `--stress` adds long identifiers, twelve pools and a simulated large run total. `--populated` skips the empty fixture.
- `--mutate` tests seven CSRF-protected changes on the last populated viewport. `--deep` extends this to fourteen and also checks confirmations, failed refresh recovery and session expiry. All changes affect disposable data.
- `--axe` runs automated WCAG checks on each measured screen. Review the screenshots and keyboard behavior as well.
- `--ui PATH` serves another copy of the static assets through the same Python HTTP handler, for example a packaged build.
