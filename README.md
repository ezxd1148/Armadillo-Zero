# Armadillo Zero

Armadillo Zero is a login-shell **observer** for Linux: it wraps your shell,
records everything the terminal shows, and streams the session to a local
agent that validates and spools it as structured NDJSON. Zero as in
**zero-trust** — the shell is no longer the trust boundary; the observer is.

- `armadillo-observer` — the login shell (`/usr/local/bin/armadillo-observer`).
  It runs the real shell (e.g. `/bin/bash`) inside a PTY, records terminal
  output (never raw stdin), and forwards records over a Unix socket.
- `armadillo-agent` — a system service running as the unprivileged `armadillo`
  user. It validates each session's record stream (JSON objects with
  `"v":1`, sequential `seq`, valid base64 payloads), wraps every record in a
  spool envelope stamped with `SO_PEERCRED` credentials, and writes one
  0600 file per session to `/var/lib/armadillo/sessions/<sid>.ndjson`.
- Records never contain terminal *input*. The only path from stdin is into
  the PTY master. Hidden prompts (like `sudo`'s) are therefore not recorded;
  anything that echoes, is.

## Install

Build (Zig 0.17.1), then run the installer as root on a real machine:

```sh
(cd agent && zig build -Doptimize=ReleaseSafe)
sudo ./deploy/install.sh <user>...
```

The installer creates the `armadillo` system user, installs the binaries and
`/etc/armadillo/observer.conf`, registers the observer as a login shell for
the named users, locks `chsh` to root (PAM in `/etc/pam.d/chsh`, plus
dropping its setuid bit), restricts sshd for them
(no user RC, no forwarding), validates and reloads sshd, and enables the
agent service. It is idempotent and refuses to manage `root`.

For manual verification steps on a disposable VM, see
[deploy/VM-CHECKLIST.md](deploy/VM-CHECKLIST.md).

`observer.conf` keys: `socket`, `shell` and `sftp_server` (absolute paths).
Only a command whose first word is exactly `sftp_server`, or a plain
`scp -t|-f …`, with no shell syntax, is treated as a file transfer: it is
exec'd directly (no shell) and its contents are not recorded. On
Debian/Ubuntu set `sftp_server = /usr/lib/openssh/sftp-server`.

Tests: `cd agent && zig build test && zig build test -Doptimize=ReleaseSafe`.
Run both: deployed binaries are ReleaseSafe, and some memory bugs only show up
there (a libc termios overrun passed every Debug test). The integration tests put Unix sockets
under `agent/.it/`, and a socket path must fit in 108 bytes, so check the
repository out at a short enough path (deep checkouts fail with
`NameTooLong`).

## Honest limitations

1. A root attacker can stop the observer or agent. The spool shows an
   `abnormal_end`; the later hash chain pins the time. Activity after that
   is not recorded.
2. Only the terminal is observed. Reverse shells over the network and file
   transfer contents aren't captured.
3. Secrets typed where they echo (e.g. `mysql -pPASSWORD`) are recorded;
   only hidden prompts are safe.
4. Full-screen programs (`vim`, `top`) are recorded as raw screen output:
   replayable, but noisy for a text summary. Known issue: in the 2026-12-08 VM
   run `vim` worked through the observer but `top` showed a blank screen (not
   yet investigated).
5. If the agent is down, any observer start **without `SSH_CONNECTION`**
   runs unrecorded (with a warning) so the admin is never locked out: console
   logins, but also `su -`, `sudo -i`, `machinectl shell`, and cron jobs
   when `SHELL` is set. SSH logins are refused instead. Root logins are
   never observed.
6. The spool is plaintext on the host until the later pipeline encrypts it.
   It never leaves the machine in this form.
7. A password typed *before* the hidden prompt appears (typing ahead during
   lag) can be echoed by the terminal and so recorded. Only input typed
   while the prompt is up is guaranteed safe.
8. If sshd is configured with `Subsystem sftp internal-sftp`, sftp sessions
   run inside sshd and never reach the observer. The installer only warns
   about this; switch to the external `sftp-server` yourself.
9. The observer runs as the observed user, so that user can kill it (the
   session ends; the spool shows `abnormal_end`) or `SIGSTOP` it (the
   session freezes until it is continued).
10. Jobs started through cron, `at` or `systemd --user` never pass through
    the observer; only the command that set them up is recorded.
11. A `-c` command line (`ssh host 'cmd'`) is recorded verbatim in
    `start.cmd`, including any secret passed as an argument.
12. `start.user` and `start.src` are claims made by the observer. Only the
    agent's `uid`/`pid` stamps (from `SO_PEERCRED`) are authoritative.
13. sshd must not let users set the observer's environment: keep
    `PermitUserEnvironment no` and no `AcceptEnv LD_*`, or a user could
    `LD_PRELOAD` into the (dynamically linked) observer.
14. The outer terminal is locked (TIOCEXCL) for the session, so non-root
    `write`/`talk` to an observed user's terminal fails.
15. Any local account can connect to the agent socket. One uid may hold at
    most `max(4, max_conns/8)` sessions and a connection must send `start`
    within 5 s, but several local accounts together can still use up the
    global cap and make SSH logins of observed users be refused.
16. If the agent finds a spool file it cannot recover at startup, it exits
    (fail closed) and systemd's restart limit eventually stops it: every
    observed SSH login is then refused until an admin moves the file out of
    `/var/lib/armadillo/sessions` and restarts `armadillo-agent`.
17. When spool free space falls below the threshold, new sessions are
    refused and running sessions are ended (`abnormal_end` reason
    `disk_full`).

## Credits

Built with the Zig standard library, glibc, and OpenSSH.

AI tools used: Claude Code (Claude Opus 5.5 and subagents), OpenAI Codex
(reviews), opencode.

## License

See [LICENSE](LICENSE).
