# CLI quick reference

All examples operate locally and are manually initiated. Replace sample team names with verified real names in the event. 
```sh
cd ~/kurusetra
./kw doctor
./kw rules
./kw services
./kw tick
./kw score --sla 600 --defense-loss 20 --flags 12
./kw targets --hosts /etc/hosts --exclude your-team
./kw command-card peti-warisan example-peti-warisan.ctf
./kw syntax examples/service.py
./kw permissions examples --all
./kw patch-check examples/service.py examples/service_fixed.py
./kw audit examples/service.py
./kw routes examples/service.py
./kw imports examples/service.py
./kw search examples 'subprocess' -i
./kw manifest examples --out baseline.json
./kw verify examples baseline.json
./kw snapshot examples/service.py --label initial
./kw snapshots
./kw compare examples/service.py examples/service_fixed.py
./kw logs examples/sample.log
./kw http --file examples/http.txt --body
./kw http-diff examples/http.txt examples/http.txt
./kw jwt --file examples/jwt.txt
./kw json --file examples/data.json --pointer /service
./kw form decode --text 'name=abc&role=user'
./kw cookie --text 'session=example; theme=dark'
./kw url --text 'http://example.invalid/path?a=1'
./kw codec decode base64 --text 'aGVsbG8='
./kw codec encode hex --text 'hello'
./kw hash --text 'hello'
./kw xor --text 'hello' --key x --hex
./kw entropy --file examples/data.json
./kw freq --file examples/data.json
./kw hex examples/data.json --length 128
./kw strings examples/data.json
./kw identify examples/data.json
./kw rotate 13 --text 'hello'
./kw morse encode --text 'SOS'
./kw time 1797992100
./kw number 0x1234
./kw modmath inverse 3 11
./kw init
./kw sla-record 1 peti-warisan up
./kw sla-summary
./kw task defense 'Review source and preserve SLA'
./kw note defense 'Baseline captured; legitimate responses verified manually'
./kw tasks
./kw flag-add --team example --service peti-warisan --kind user
./kw flag-next
./kw flag-mark 1 accepted
./kw flag-stats
./kw export session-notes.md
```

Do not put sensitive flag values or session tokens into shell history: prefer hidden flag prompts and local private files with `--file`. The ledger is private to the local account, not an encrypted vault. Do not sync its state to public or shared locations.

## Rate Guardian (v1.1)

```sh
./kw guardian --help
./kw guardian config --interval 2
./kw guardian status
./kw guardian journal
```
See docs/GUARDIAN.md for reserve, finish, stop, resume, and recover.
