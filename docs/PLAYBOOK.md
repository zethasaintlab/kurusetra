# Grand final operator playbook

## Team allocation (three people)
- Player A — defense owner: inspect own source, track five health states, back up, make minimal changes, test, roll back promptly if necessary.
- Player B — attack operator: manually investigate assigned challenge services; record observations and valid flags; focus on a small number of services at a time.
- Player C — second operator + coordination: independently investigate assigned services, track pending flags and manually submit via platform, relieve defense owner when needed.

No tool makes the competition decision by itself. Share the operational ledger only inside your team. If using separate local ledgers, one member should coordinate the 10/minute team-wide limit; the rate limit estimator tracks only submissions entered into its own database.

## Preparation before venue
1. Run `./kw doctor`, `./kw services`, and the offline test suite.
2. Keep the original package on laptop; optionally copy the package to the team VPS **yourself** only if organizers permit.
3. Have your editor, terminal, and SSH login ready; use the organizer's provided environment, not guessed credentials.
4. Review Python source auditing and HTTP/TCP commands on examples. Never test production infrastructure.

## First five minutes
1. Start from the platform/organizer's team terminal. `status-layanan` should report all five running.
2. Read `/etc/hosts` for the actual team names; `kw targets` only parses the local file.
3. Open one own-service console using the organizer's `layanan <service>` command. Inspect the actual paths and take a backup before modifying anything as prescribed by the technical meeting.
4. Obtain permitted local copies of source as needed for offline review. Run `kw syntax`, `kw imports`, `kw routes`, and `kw audit` on the copy.
5. Establish a baseline for known legitimate behavior manually. Record observations and assignments.
6. Confirm score and SLA on the official dashboard; the schedule-based tick utility is not authoritative.

## Defense loop — human-controlled
1. Check services manually at reasonable intervals; prioritize unavailable or malfunctioning services.
2. Review high-signal source findings, then read the actual line and its trust boundary; no heuristic can prove exploitability.
3. Back up before edits. For a local source copy run `kw snapshot server.py --label peti-before`.
4. Apply a minimal, manually reviewed fix to your own service. Preserve routes, response formats, flag placement, port, and legitimate checker behavior. Do not globally disable access.
5. Run static syntax check and compare changed content with baseline, then test legitimate behavior. The toolkit does not restart or apply patches.
6. Follow the organizer's own-service restart instructions; recheck `status-layanan`, test the expected function, and roll back if broken.
7. Log results and assign remaining issues. Avoid speculative changes to working services.

## Manual investigation loop
- Use the supplied local source and permitted observations. `kw command-card` creates one explicit curl or nc command for human review. It never executes.
- Inspect saved response data with `kw http`, `kw json`, `kw cookie`, `kw url` and `kw jwt`. JWT decoding is not signature verification.
- For local binary artifacts, use `kw identify`, `kw hex`, `kw strings`, `kw entropy`, `kw archive`. The archive utility lists, never extracts.
- Use the event-provided manual security tools for testing authorized challenges and respect non-disruption constraints.
- Enter an already obtained flag in `kw flag-add` with team/service/type; never share it beyond the team.
- One member reviews `kw flag-next`, manually pastes flags into the platform, and records each outcome with `kw flag-mark ID accepted|rejected|unknown`.
- Never run unsolicited bulk requests, destructive tests, or platform probes.

## Last ten minutes
- Keep SLA intact; stop risky edits, verify service status, preserve time to restore baseline if required.
- Review pending flag list and actual platform rate constraints. Submit eligible flags manually.
- Export operational notes, not raw secrets; review privately before sharing.
