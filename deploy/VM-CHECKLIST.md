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
| 2 | In the session: `sudo -k; sudo true`, typing the synthetic password `s3cret-canary` at the hidden prompt | `sudo true` succeeds (password correct), and the password is absent from the spool: `grep -r s3cret-canary /var/lib/armadillo/sessions/` finds nothing, and the base64-decoded output of every `out` record contains no match either (see decode command below). | |
| 3 | `ssh clinic@vm 'cat /etc/hostname'` | Prints the hostname. Its spool file's `start` record has `"tty":false` and the output is recorded in `out` records. | |
| 4 | `echo 'exec /bin/sh' >> ~/.bashrc; echo 'exec /bin/sh' >> ~/.bash_profile; echo 'exec /bin/sh' >> ~/.zshenv`, then `ssh clinic@vm` | Reconnect still works and is still recorded: a fresh spool file appears with `start`/`out`/`end` despite the shell being replaced by `exec /bin/sh`. (Revert the dotfiles afterwards.) | |
| 5 | As `clinic` in a session: `chsh -s /bin/bash` | Denied (e.g. `chsh: permission denied` / PAM failure) because the installer ran `chmod u-s /usr/bin/chsh`. The login shell stays `/usr/local/bin/armadillo-observer`. | |
| 6 | `ssh -L 9000:localhost:22 clinic@vm` | Forwarding refused (DisableForwarding): the client reports `channel: administratively prohibited` / forwarding setup fails; the session itself still opens. | |
| 7 | `sftp clinic@vm`, put and get a file | File transfer works. Its spool file contains only `start` and `end` records (file-transfer pass-through; no `out` payloads). | |
| 8a | `systemctl stop armadillo-agent`, then `ssh clinic@vm` | Login refused with exactly: `Armadillo Zero recorder unavailable; login refused` (exit non-zero). | |
| 8b | On the VM console (not SSH): log in as `clinic` | Console login succeeds and prints: `WARNING: Armadillo Zero recorder unavailable; this session is NOT recorded`. | |
| 8c | `systemctl start armadillo-agent`, then inspect the spool file of the console session from 8b | The interrupted session's file ends with an agent event `{"agent":{"type":"abnormal_end","reason":"agent_restart"}}` (one JSON object per line). | |
| 9 | `ausearch -m avc -ts recent` (Fedora/SELinux VMs) | No AVC denials involving `armadillo-observer` or `armadillo-agent`. | |

Decode helper used by item 2 (base64-decode every `out` record's `data` field,
requires `jq`):

```sh
jq -r 'select(.type=="out") | .data' /var/lib/armadillo/sessions/*.ndjson \
  | base64 -d 2>/dev/null | grep -a s3cret-canary
```

Empty output = pass (password never echoed into the spool).
