# Contributing to VERA

## Ground rules

- **VERA never changes what it audits.** No code path writes to a scanned file, ACL, account or setting. Fixes are
  printed for people to run; the next scan verifies them.
- **No new package dependencies** outside the desktop app. Everything else builds offline from the .NET SDK alone.
- **Only VERA sets Verified, VerificationFailed or Reopened.** People can plan, mark remediated, accept or close.
- **Evidence is reproducible.** Anything that changes a finding's score, title or fingerprint needs a test and a
  changelog line.

## Workflow

1. Branch from `main`: `feat/…`, `fix/…`, `docs/…`.
2. Build and test:
   ```bash
   build/build.sh                     # Linux
   .\build\build.ps1                  # Windows, also builds the desktop app
   ```
   The full Linux suite needs root and a seeded lab VM (`sudo bash lab/linux/seed-lab.sh`); never run it on a
   machine you care about.
3. Keep formatting clean: `dotnet format whitespace <project>.csproj`. CI fails on drift from `.editorconfig`.
4. If you changed `src/Vera.Setup/wizard.html` or `demo/site/setup-mock.js`, run `python3 build/make-setup-demo.py`
   and commit the regenerated `demo/site/setup.html`.
5. Add a line under `## [Unreleased]` in `CHANGELOG.md`.
6. Open a pull request. Both CI jobs must pass. Squash-merge.

## Tests

Tests live in `tests/Vera.Tests` and use a small built-in runner, so they need no packages:

```bash
dotnet run --project tests/Vera.Tests -c Release            # all
dotnet run --project tests/Vera.Tests -c Release -- Setup    # names containing "Setup"
```

Integration tests start throwaway servers on `127.0.0.1` and never contact a real service. Set `VERA_SETTINGS=none`
when running tests on a computer where `vera setup` has been used.

## Security issues

Do not open an issue. Follow [SECURITY.md](SECURITY.md).
