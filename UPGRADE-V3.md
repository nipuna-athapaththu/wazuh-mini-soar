# Mini-SOAR v3 upgrade

The v3 implementation is available on the `feature/mini-soar-v3` branch and submitted for review before merging into `main`. The original lab documentation, configuration, scripts and screenshots have been preserved.

## Test on your laptop

Clone the upgrade branch (skip clone if you already have this repository):

```powershell
git clone --branch feature/mini-soar-v3 https://github.com/nipuna-athapaththu/wazuh-mini-soar.git
Set-Location .\wazuh-mini-soar\v3
```

For an existing local clone, first ensure your own uncommitted changes are saved. Then run:

```powershell
git fetch origin
git switch feature/mini-soar-v3
Set-Location .\v3
```

Run the tests and simulation:

```powershell
python -m unittest discover -s tests -v
python -m mini_soar --db demo.db demo
python -m mini_soar --db demo.db serve
```

Open http://127.0.0.1:8765/ and enter the session token printed in your terminal. Approve a pending incident, apply a simulated response, roll it back, and inspect the audit timeline. Stop the server with Ctrl+C and verify the audit chain:

```powershell
python -m mini_soar --db demo.db verify-audit
```

## Migration caution

The original script is preserved for historical context. Its historical automatic-firewall-block workflow can modify firewall rules. Do not run its documented stdin test as a dry run. Follow the [v3 lab runbook](v3/docs/LAB_RUNBOOK.md) and disable the old active-response block before any v3 live integration. The new dashboard is simulation-only. Actual endpoint operation and external Discord integration still require validation in your isolated VM lab.

## Add verified portfolio evidence

- Save new sanitized screenshots under a separate `screenshots/v3/` directory, preserving older screenshots.
- Record the lab date, agent ID mapping (without private credentials), expected and actual results, and the validation status in [v3/docs/VALIDATION.md](v3/docs/VALIDATION.md).
- Include Wazuh alert, dashboard detection, approval, simulated response, and rollback evidence; only claim a real firewall action after testing the live adapter in your authorized lab.
- Review GitHub Actions before merging the pull request. Keep local policy, demo DB, private keys, tokens, webhook URLs, secrets, and sensitive logs out of your commits.
