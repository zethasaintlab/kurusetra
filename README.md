# KURUSETRA — Warrior Field Kit 1.1

Manual Linux toolkit for the Kurusetra Warrior 2026 attack-defense grand final. 58 top-level CLI commands (including eight guardian subcommands) covering competition operations, defense, offline data/protocol analysis, and team coordination. Python 3.10+ stdlib only, with an optional shell launcher. No network dependencies, background jobs, AI runtime, automatic scanning, exploit execution, remote patching, or flag submission.

## Install (on your own laptop)
From the extracted directory:
```sh
bash install.sh               # copies toolkit into ~/kurusetra; refuses overwrite
cd ~/kurusetra
./kw doctor
./kw --help
python3 -m unittest discover -s tests -v
```

If the directory you are using is already ~/kurusetra, skip installation and run ./kw directly. To install elsewhere, pass the destination as the first argument. No sudo is required.

## Key workflows
- **Start:** `./kw services`, `./kw tick`, `./kw rules`, `./kw targets --hosts /etc/hosts`.
- **Defense:** `./kw snapshot FILE`, `./kw audit PATH`, `./kw syntax PATH`, `./kw compare BEFORE AFTER`, `./kw manifest DIRECTORY --out manifest.json`, `./kw verify DIRECTORY manifest.json`.
- **Protocol analysis:** `./kw http --file RESPONSE --body`, `./kw json --file DATA`, `./kw jwt --file TOKEN`, `./kw cookie --file HEADER`.
- **Binary/data analysis:** `./kw identify FILE`, `./kw strings FILE`, `./kw hex FILE`, `./kw entropy --file FILE`, `./kw codec decode base64 --text INPUT`.
- **Team ledger:** `./kw init`, `./kw task OWNER TITLE`, `./kw note defense TEXT`, `./kw flag-add --team TEAM --service peti-warisan --kind user`, `./kw flag-next`, `./kw flag-mark ID accepted`.

Read docs/RULES.md, docs/PLAYBOOK.md, and docs/QUICKREF.md. Use `./kw COMMAND --help` for exact arguments. Example files are synthetic.

## Rate Guardian

Use `./kw guardian --help` and `./kw guardian config --interval 2`. Read docs/GUARDIAN.md for the exact manual permit workflow. The gate does not send requests or control external commands.

## Additional SLA support
- `./kw patch-check BEFORE AFTER`: compare static route decorators and syntax.
- `./kw http-diff BEFORE AFTER`: compare response status, content type, JSON structure and body hash. Use saved responses from your own manual checks.
- `./kw sla-record 1 peti-warisan up` and `./kw sla-summary`: record/review manual observations (not official checker data).

## Limits
- Source review is static and heuristic, not a proof of vulnerabilities or checker compatibility.
- Host discovery parses local text only. Generated curl/nc command cards are not executed.
- Schedule and score utilities use supplied meeting details; verify live state in the official platform.
- The ledger records manual outcomes and rate budget from local entries only; it is not synced across players and does not submit flags.
- Input size is capped at 32 MiB for most offline processing. Hash manifest and snapshots stream larger local files; use narrowly scoped paths.
- SQLite state is private to the operating-system user but not encrypted. Set KW_STATE to override the default ./state directory. Never distribute state files outside your team.
- Review redacted output; the filter cannot detect all secrets.
- The contest's five actual service sources and VPS details were not supplied. No service has been tested or altered.
