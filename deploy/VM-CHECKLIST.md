# Armadillo Zero — disposable VM verification checklist

Run on a **disposable VM** (never on a real workstation) after
`sudo ./deploy/install.sh clinic`, with a synthetic user `clinic` whose
password you also know for `sudo` tests. Each item: the command to run, the
expected result, and an empty **Result** column to fill in during the run.

> Status: **not yet executed** — no VM was available when this checklist was
> written; all Result fields are intentionally empty. Task controller ruling
> R6 forbids running `install.sh` or touching `/etc`, sshd, systemctl or sudo
> on the development workstation.

| # | Command | Expected result | Result |
|---|---------|-----------------|--------|
| 1 | `ssh clinic@vm` (interactive login) | Session works normally (prompt, commands, exit code). A new `/var/lib/armadillo/sessions/<sid>.ndjson` appears on the VM and contains the session: a `start` record, `out` records, an `end` record with the observed exit code. | |
| 2a | In the session: `sudo -k; sudo true`, typing the synthetic password `s3cret-canary` at the hidden prompt | `sudo true` succeeds (password correct). | |
| 2b | On the VM: raw spool scan `grep -r s3cret-canary /var/lib/armadillo/sessions/` | No match — the password never appears verbatim in the spool. | |
| 2c | On the VM: decode every `out` record's payload independently, any error aborts (run in a subshell so errexit can't kill your shell): <br>`( set -euo pipefail`<br>`jq -r 'select(.rec.type == "out") \| .rec.data' /var/lib/armadillo/sessions/*.ndjson \| while IFS= read -r d; do printf %s "$d" \| base64 -d \|\| { echo "DECODE FAILED" >&2; exit 1; }; done > /tmp/decoded-out.txt`<br>`if grep -aq s3cret-canary /tmp/decoded-out.txt; then echo "FAIL: canary found in recorded output"; else echo "PASS: canary absent"; fi )` | Prints `PASS: canary absent` — no `DECODE FAILED` on stderr (any malformed record or jq error aborts visibly via pipefail), and the canary is absent from all recorded terminal output. | |
| 2d | Negative control — prove the check detects a canary (same subshell form): <br>`( set -euo pipefail`<br>`cp /var/lib/armadillo/sessions/<sid>.ndjson /tmp/fake.ndjson`<br>`printf '%s\n' "{\"sid\":\"test\",\"uid\":0,\"pid\":0,\"recv\":\"x\",\"rec\":{\"v\":1,\"type\":\"out\",\"seq\":99,\"t\":0,\"data\":\"$(printf s3cret-canary \| base64)\"}}" >> /tmp/fake.ndjson`<br>`jq -r 'select(.rec.type == "out") \| .rec.data' /tmp/fake.ndjson \| while IFS= read -r d; do printf %s "$d" \| base64 -d \|\| { echo "DECODE FAILED" >&2; exit 1; }; done \| if grep -aq s3cret-canary; then echo "PASS: pipeline detects a planted canary"; else echo "FAIL: planted canary not detected"; fi )` | Prints `PASS: pipeline detects a planted canary` — the detection pipeline demonstrably catches a recorded password rather than silently passing. | |
| 2e | Negative control — a **malformed base64 record followed by a valid one** must abort the check: <br>`( set -euo pipefail`<br>`printf '%s\n' '{"sid":"t","uid":0,"pid":0,"recv":"x","rec":{"v":1,"type":"out","seq":98,"t":0,"data":"!!!not-base64!!!"}}' >> /tmp/fake.ndjson`<br>`printf '%s\n' "{\"sid\":\"t\",\"uid\":0,\"pid\":0,\"recv\":\"x\",\"rec\":{\"v\":1,\"type\":\"out\",\"seq\":99,\"t\":0,\"data\":\"$(printf s3cret-canary \| base64)\"}}" >> /tmp/fake.ndjson`<br>`if jq -r 'select(.rec.type == "out") \| .rec.data' /tmp/fake.ndjson \| while IFS= read -r d; do printf %s "$d" \| base64 -d \|\| { echo "DECODE FAILED" >&2; exit 1; }; done \| grep -aq s3cret-canary; then echo "FAIL: check completed despite malformed record"; else echo "PASS: malformed record aborted the check"; fi )` | Prints `DECODE FAILED` on stderr and `PASS: malformed record aborted the check` — a malformed record can never let a later valid record's success mask the failure. | |
| 3 | `ssh clinic@vm 'cat /etc/hostname'` | Prints the hostname. Its spool file's `start` record has `"tty":false` and the output is recorded in `out` records. | |
| 4 | **On the VM, as `clinic`** (via `ssh clinic@vm`):<br>`echo 'exec /bin/sh' >> ~/.bashrc`<br>`echo 'exec /bin/sh' >> ~/.bash_profile`<br>`echo 'exec /bin/sh' >> ~/.zshenv`<br>then disconnect and `ssh clinic@vm` again | Reconnect still works and is still recorded: a fresh spool file appears with `start`/`out`/`end` despite the shell being replaced by `exec /bin/sh`. Restore **on the VM, as `clinic`**: `sed -i '/^exec \/bin\/sh$/d' ~/.bashrc ~/.bash_profile ~/.zshenv` | |
| 5 | As `clinic` in a session: `chsh -s /bin/bash` | Denied (e.g. `chsh: permission denied` / PAM failure) because the installer ran `chmod u-s /usr/bin/chsh`. The login shell stays `/usr/local/bin/armadillo-observer`. | |
| 6 | `ssh -fN -L 9000:localhost:22 clinic@vm` (tunnel open), then from the same client machine: `ssh -p 9000 localhost` (any client connecting to the local listener forces the remote forward attempt) | Tunnel setup may succeed, but the forwarded connection is refused: the client sees `channel: open failed: administratively prohibited: forwarding disabled` / connection closed — proving `DisableForwarding yes` actually blocks use of the tunnel. | |
| 7 | `sftp clinic@vm`, put and get a file | File transfer works. Its spool file contains only `start` and `end` records (file-transfer pass-through; no `out` payloads). | |
| 8a | `systemctl stop armadillo-agent`, then `ssh clinic@vm` | Login refused with exactly: `Armadillo Zero recorder unavailable; login refused` (exit non-zero). | |
| 8b | On the VM console (not SSH), with the agent still stopped: log in as `clinic` | Console login succeeds and prints: `WARNING: Armadillo Zero recorder unavailable; this session is NOT recorded`. | |
| 8c | Start (or confirm) the agent first: `systemctl start armadillo-agent`. Open a **recorded** SSH session: `ssh clinic@vm` (leave it open). From a second console on the VM: `systemctl stop armadillo-agent` (the open session is interrupted). Then `systemctl start armadillo-agent` and inspect that session's spool file: `tail -n 2 /var/lib/armadillo/sessions/<that sid>.ndjson` | The interrupted session's file ends with an agent event `{"agent":{"type":"abnormal_end","reason":"agent_restart"}}` (one JSON object per line). | |
| 9 | `ausearch -m avc -ts recent` (Fedora/SELinux VMs) | No AVC denials involving `armadillo-observer` or `armadillo-agent`. | |

In 2b/2c a canary match = FAIL (password recorded); in 2d a detected canary
= PASS (the detection pipeline works); in 2e `DECODE FAILED` + PASS = the
check aborts on malformed records instead of masking the failure.
