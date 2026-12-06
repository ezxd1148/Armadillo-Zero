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
the named users, removes the setuid bit from `chsh`, restricts sshd for them
(no user RC, no forwarding), validates and reloads sshd, and enables the
agent service. It is idempotent and refuses to manage `root`.

For manual verification steps on a disposable VM, see
[deploy/VM-CHECKLIST.md](deploy/VM-CHECKLIST.md).

## Honest limitations

1. A root attacker can stop the observer or agent. The spool shows an
   `abnormal_end`; the later hash chain pins the time. Activity after that
   is not recorded.
2. Only the terminal is observed. Reverse shells over the network and file
   transfer contents aren't captured.
3. Secrets typed where they echo (e.g. `mysql -pPASSWORD`) are recorded;
   only hidden prompts are safe.
4. Full-screen programs (`vim`, `top`) are recorded as raw screen output:
   replayable, but noisy for a text summary.
5. If the agent is down, local console logins are allowed unrecorded so
   the admin is never locked out. Root logins are never observed.
6. The spool is plaintext on the host until the later pipeline encrypts it.
   It never leaves the machine in this form.
7. A password typed *before* the hidden prompt appears (typing ahead during
   lag) can be echoed by the terminal and so recorded. Only input typed
   while the prompt is up is guaranteed safe.
8. If sshd is configured with `Subsystem sftp internal-sftp`, sftp sessions
   run inside sshd and never reach the observer. The install script should
   use the external `sftp-server` instead.

## Credits

Built with the Zig standard library, glibc, and OpenSSH.

AI tools used: Claude Code (Claude Opus 5.5 and subagents), OpenAI Codex
(reviews), opencode.

## License

See [LICENSE](LICENSE).
