# Rate Guardian — manual request guide

This is a local admission gate and journal. It does not open a socket, run a command, measure network latency, enforce limits on curl/nc directly, or automatically submit flags. Every operation remains a human decision. Use one common local database on the same machine/account for your team if possible; separate laptops/default state directories have separate budgets. Do not share the SQLite database over an unverified network filesystem.

## First-time configuration
```sh
cd ~/kurusetra
./kw --version
./kw guardian --help
./kw guardian config --interval 2 --cooldown 60
./kw guardian status
```

The interval is between completion of the previous human-reported operation and reservation of the next one (1–10 s, fractional values accepted). Only one active reservation is allowed per database. Two seconds is the conservative default for known ordinary requests, not an organizer-certified server capacity. Start more slowly for unfamiliar or expensive operations; do not stress-test or flood services.

## Presets
```sh
./kw guardian config --interval 1    # only when approved and behavior is known
./kw guardian config --interval 2    # balanced default
./kw guardian config --interval 5    # conservative
./kw guardian config --interval 10   # strict
```

## Manual operation
The hostname below is a fictional example. Substitute the exact event-authorized service name and host.
```sh
./kw guardian reserve peti-warisan example-peti-warisan.ctf
```
The output is a permit ID (one randomly generated hex string). Once granted, manually execute **one** permitted operation; if no permit is granted, do not execute a request. After the operation really ends, record its outcome:
```sh
./kw guardian finish PERMIT_ID ok
```
Use the ID printed by reserve, not the literal text PERMIT_ID. You may also capture it in your shell and use it manually:
```sh
permit=$(./kw guardian reserve peti-warisan example-peti-warisan.ctf)
# Proceed with one allowed manual operation only if this command returned success.
# After it has actually ended:
./kw guardian finish "$permit" ok
```

Do not combine multiple requests into one permit. Do not run commands automatically in a loop. The permit is not a network-enforced limit. A direct curl/nc call bypasses it; this workflow relies on every operator complying.

## Failures and recovery
```sh
./kw guardian finish PERMIT_ID slow
./kw guardian finish PERMIT_ID timeout
./kw guardian finish PERMIT_ID error
./kw guardian finish PERMIT_ID rate-limited --retry-after 120
./kw guardian finish PERMIT_ID unavailable --retry-after 180
./kw guardian finish PERMIT_ID cancelled
```
Choose exactly one outcome for each actual permit. Slow, timeout, error, rate-limited and unavailable all stop new permits and apply the longer of configured cooldown or explicitly supplied Retry-After. Cancelled means no request needed to complete; always release the permit only after the actual operation has ended. Honor longer server/organizer instructions manually if outside the option range.

```sh
./kw guardian stop
./kw guardian status
# After diagnosis, cooldown, and confirmation no external operation is active:
./kw guardian resume
```
Stop prevents new reservations; it does NOT kill an existing external request. If a permit was abandoned (e.g. terminal closed), verify the operation has truly ended first:
```sh
./kw guardian recover --confirm-no-active-request
./kw guardian status
# Wait for cooldown before resuming manually.
./kw guardian resume
```

## Journal
```sh
./kw guardian journal
./kw guardian journal --limit 10
```
Durations measure elapsed reservation-to-finish time including operator delays, not actual request RTT. Nothing is sent to the contest platform. The private guardian.sqlite3 is created in ./state or KW_STATE.

## Important boundaries
- Never operate on infrastructure outside the authorized contest service scope.
- This is advisory local pacing; it cannot protect against an expensive individual operation, independent operators, or commands that bypass the gate.
- Do not resume merely because a countdown ended if a service is still unhealthy. Confirm safety first.
- The existing five-service ledger and flag database are unchanged by this feature.
