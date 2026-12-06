# Armadillo Zero — PTY Observer Design

Date: 2026-12-06
Status: draft, awaiting approval

## Intent

Armadillo Zero's loop is capture → encrypt → IPFS → Polkadot → dashboard
(see `sentinel_ai_coding_agent_instructions.md`; read "Sentinel" as
Armadillo Zero). This document covers the **capture** step only.

`auth.log` tells a clinic admin *that* someone logged in at 02:14. It does
not tell them *what that person did*. The observer closes that gap: it sits
between every SSH login and the real shell, records what the terminal
showed, and hands those records to the Armadillo agent, where the user who
logged in cannot reach them. The later pipeline (out of scope here) seals
and anchors them, so even if an intruder wipes the box, the admin can still
replay the session.

It is an **observer, not a honeypot**: users get their real shell, unchanged.

Context: SafeSpace Hacks submission (`docs/safespace_hacks_rubric_targets.md`).
Judges weight safety benefit, working functionality, trust/privacy, and
clarity equally; complexity earns nothing.

## Goals

- Every login by an observed user (SSH or local console) runs through the
  observer, and the user can't arrange to skip it on later logins.
- Record **terminal output only**, with timing, so a session can be replayed.
- Never record raw keystrokes. Passwords typed at no-echo prompts (`sudo`,
  `ssh`, `passwd`) must never appear in any record.
- Records leave the user's reach immediately: they go over a local socket to
  an agent process running as a separate system user.
- The user notices nothing: no visible latency, resizing works, exit codes
  pass through.
- A session that ends abnormally (observer killed, agent gone) is
  distinguishable from a clean logout.

## Non-goals (this round)

- Encryption, batching, Merkle trees, IPFS, Polkadot, dashboard, AI summary.
  The observer stops at a local spool the later pipeline will read.
- Observing root. Root is the break-glass account and is out of scope
  (see limitation 1).
- Recording file-transfer content (sftp/scp).
- Network activity that bypasses the terminal (reverse shells, tunnels).

## Anti-goals (failure even if it works)

- Capturing passwords or anything typed at a hidden prompt.
- Being a fake shell or altering what the user's shell does.
- Letting the observed user edit or delete their own recording.
- Making the terminal feel slow or broken (resize, full-screen apps, Ctrl-C).

## Constraints

- Language: **Zig 0.17.1**, pinned in `build.zig.zon` (`minimum_zig_version`).
  This supersedes the Nim choice in the original spec for the whole agent;
  `std.crypto` covers the later pipeline's AEAD and SHA-256 needs.
- Linux only, x86_64. Demo runs on a local VM with synthetic users and a
  staged attack; no real credentials or logs.
- Links libc (for `forkpty`, termios). No third-party Zig dependencies.

## Approaches considered

| | Approach | Trade-off |
|---|---|---|
| **A (picked)** | Own Zig program on the login path, forwarding output to the agent over a Unix socket | Our code, fits the agent, full control of record format and of where records land. Most work: PTY relay, raw mode, resize. |
| B | Red Hat `tlog` writing to journald, agent reads the journal | Almost no code, mature, output-only by default. Not our work, dashboard must parse tlog's format, weak story for a project named after the shell. Kept as fallback if time runs out. |
| C | Wrap `script(1)` in a shell script | Fastest, but writes to a file the observed user owns and can delete. Rejected. |

What to record — picked **output only** over "commands only" (misses what
the attacker saw and anything inside `vim`/`mysql`) and "full keystrokes"
(captures passwords at hidden prompts).

Login path — picked **observer as the login shell** over sshd
`ForceCommand`. sshd runs `ForceCommand` through the user's own shell
(`$SHELL -c ...`), so `~/.zshenv`, `~/.bashrc` (distro-dependent) or
`~/.ssh/rc` can `exec` a bare shell before the observer starts. An intruder
could set that up once and every later login would go unrecorded with no
trace.

Language — picked **Zig** over Nim: direct C interop for the PTY work,
crypto in std, single static binary. Nim's stability and terser HTTP code
weren't worth a third-party crypto dependency.

## Design

### Components

Two executables from one Zig project at `agent/`:

1. **`armadillo-observer`** — runs once per SSH session, as the logged-in user.
2. **`armadillo-agent`** — long-running service as system user `armadillo`.
   This round it only receives, validates, and spools. The later pipeline
   grows inside it.

```
ssh / console ──► sshd / login ──login shell──► armadillo-observer (uid=user)
                                        │  forkpty
                                        ├──► user's real shell (in PTY)
                                        │
                                        └─ output records ──► /run/armadillo/observer.sock
                                                                   │
                                                     armadillo-agent (uid=armadillo)
                                                                   │
                                              /var/lib/armadillo/sessions/<sid>.ndjson (0600)
```

### Getting on the login path

The observer is the observed user's **login shell** in `/etc/passwd`.
sshd and `login` exec it directly, so no user-owned file runs before it.
The install script (in `deploy/`):

- Adds `/usr/local/bin/armadillo-observer` to `/etc/shells` and sets it as
  the shell for each observed user (named at install time; root never).
- Stops observed users changing their shell: `chsh` restricted to root
  (PAM `pam_rootok` only, or drop chsh's setuid bit).
- Writes root-owned `/etc/armadillo/observer.conf` (0644): the agent socket
  path and the real shell to run (default `/bin/bash`). There are no flags
  or environment overrides, so a user can't redirect either.
- Adds an sshd snippet for observed users:

```
Match User <observed users>
    PermitUserRC no
    DisableForwarding yes
```

- `PermitUserRC no` stops `~/.ssh/rc` running before the shell.
- `DisableForwarding` blocks `-L/-R/-D` tunnels, which would otherwise carry
  traffic the observer can't see.

Invocation forms the observer must handle: `argv[0]` starting with `-`
(interactive login), and `-c <command>` (`ssh host cmd`, and subsystems
that sshd runs through the shell, such as `sftp-server`).

### Observer behaviour

On start:
1. `prctl(PR_SET_DUMPABLE, 0)` so the observed user (same uid) cannot
   `ptrace` the observer or read its memory.
2. Read `/etc/armadillo/observer.conf`, connect to the agent socket with
   `SOCK_CLOEXEC` (so the shell never inherits it). **If that fails:**
   - SSH login (`SSH_CONNECTION` set): refuse with a one-line message
     ("Armadillo Zero recorder unavailable; login refused") and exit
     non-zero. Unrecorded remote sessions defeat the point.
   - Local console login: let the user in unrecorded, with a warning
     banner, so the admin can always fix a dead agent at the machine.
3. Send a `start` record: session metadata (see Records).

Interactive session (stdin is a TTY):
1. `forkpty`; child execs the real shell from the config as a login shell
   (`argv[0] = "-bash"` style), or `shell -c <command>` if invoked with `-c`.
2. Parent puts its own stdin into raw mode and runs a `poll` loop:
   - stdin → PTY master. **Never recorded.**
   - PTY master → stdout, and a copy into the output buffer.
   - `SIGWINCH` → copy window size to the master (`TIOCSWINSZ`) and emit a
     `resize` record.
3. Output is coalesced: flush a record every 50 ms or 4 KiB, whichever first.
4. On child exit: drain the master, restore termios, send `end` with exit
   code / signal, exit with the child's status.

Non-interactive command (stdin not a TTY, e.g. `ssh host 'cat /etc/passwd'`):
run `shell -c <command>` with pipes; record stdout and stderr as output. If
the command is a file-transfer server (`sftp-server`, `scp -t/-f`), pass it
through but record only `start`/`end` metadata, not content.

Agent slow or gone:
- **Connected but slow:** records queue in a bounded buffer (1 MiB). When
  it's full, the observer stops reading the PTY master until there's room.
  The shell blocks on write and output pauses briefly; the session is
  never killed for being slow.
- **Connection lost mid-session:** end the session with a one-line message.
  No reconnect or resume: the protocol stays one-way and one connection is
  one session. The agent's side records the cut (see `abnormal_end`).

### Records

Newline-delimited JSON, one object per line, version field for later
changes. Output bytes are base64 (terminal output isn't valid UTF-8 in
general).

```json
{"v":1,"type":"start","seq":0,"t":0,"wall":"2026-12-06T02:14:07Z","user":"clinic","tty":true,"cmd":null,"src":"10.0.2.2:51544","cols":120,"rows":32}
{"v":1,"type":"out","seq":1,"t":412,"data":"Y2xpbmljQGhvc3Q6fiQg"}
{"v":1,"type":"resize","seq":2,"t":1830,"cols":100,"rows":30}
{"v":1,"type":"end","seq":57,"t":93120,"exit":0,"signal":null}
```

- `t` is milliseconds since session start (monotonic clock).
- `seq` increments per record so the agent can spot drops.
- Fields map directly onto asciicast v2 (`[t, "o", data]`, `[t, "r", "WxH"]`)
  so the future dashboard can replay with asciinema-player.

### Agent (receiver) behaviour

- Listens on `/run/armadillo/observer.sock` (`SOCK_STREAM`), directory created
  by systemd `RuntimeDirectory=armadillo`. Socket mode 0666 so any user's
  observer can connect.
- **Trusts nothing the observer claims about identity.** On accept it reads
  `SO_PEERCRED` and stamps the real `uid`, `pid`, and its own receive time
  onto every record. It assigns the session ID itself (random 128-bit), one
  per connection; a client cannot pick or reuse one.
- Validates each line: max 64 KiB, valid JSON, known `type`, `seq`
  increasing. Invalid input is counted and noted in the spool as an `error`
  record, then the connection is dropped.
- Appends to `/var/lib/armadillo/sessions/<sid>.ndjson`, owned by
  `armadillo`, mode 0600, directory 0700.
- Connection closed without an `end` record → append an `abnormal_end`
  record. This is the evidence trail when an observer is killed.
- On startup, any spool file whose last record is neither `end` nor
  `abnormal_end` (sessions open when the agent died) gets an `abnormal_end`
  with reason `agent_restart`.
- Durability: `fsync` the spool file at most once per second while data is
  arriving, and immediately after writing `end` or `abnormal_end`.
- Limits on the world-connectable socket: cap concurrent connections
  (e.g. 64) and stop accepting new sessions when the spool disk is under a
  free-space threshold. Both thresholds are builder's choice.
- This spool is the handoff contract with the later pipeline.

### Testing

Zig unit tests (`zig build test`):
- Record encoding round-trips; coalescing respects 50 ms / 4 KiB.
- Agent rejects oversize lines, bad JSON, non-increasing `seq`; stamps
  peer uid; writes `abnormal_end` on unclean close.

Integration tests (observer against a test agent on a temp socket via
`--socket`):
- **Password never recorded:** run a child that disables echo and reads a
  secret (`read -s`), wait until the prompt appears in the output, then
  feed `s3cr3t-canary` on stdin and assert the canary appears in no record.
  This is the core privacy guarantee; it must pass. (Waiting for the
  prompt is deliberate; see limitation 7.)
- Echoed command text *does* appear in output records.
- Resize produces a `resize` record and the child sees the new size.
- Exit code passes through.
- Agent unreachable at start → SSH login refused, non-zero exit; console
  login (no `SSH_CONNECTION`) allowed with warning.
- Killing the observer → agent spool ends with `abnormal_end`.
- Agent killed and restarted → open sessions get `abnormal_end`
  (`agent_restart`); their observers end the sessions.
- Slow agent (test agent that sleeps between reads) + large output → output
  pauses, session survives, no records lost.
- `~/.bashrc` / `~/.zshenv` containing `exec /bin/sh` → session is still
  recorded (they only run inside the observed shell).

### Honest limitations (for README / Devpost)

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

## Build order (MVP first)

Work runs unattended overnight, so each milestone must end with passing
tests before the next starts.

**M1 — MVP (the demo loop's capture step):**
- Observer: interactive login only, config file, `PR_SET_DUMPABLE`,
  `forkpty` relay, raw mode, resize, output-only records, exit code
  pass-through, refuse SSH login if agent unreachable.
- Agent: socket, `SO_PEERCRED` stamping, own session IDs, validation,
  spool files, `abnormal_end` on unclean close.
- Tests: password canary, echoed command recorded, resize, exit code,
  refused login, killed observer → `abnormal_end`.

**M2 — robustness:** `-c` / non-interactive commands, file-transfer
pass-through, slow-agent backpressure, connection lost → session ends,
`agent_restart` marking, fsync policy, connection and disk limits, console
fail-open.

**M3 — deployment:** `deploy/` install script (login shell, `/etc/shells`,
chsh lock, sshd snippet, external `sftp-server`), systemd unit, rc-file
evasion test on a VM, README limitations.

**Fallback trigger:** if M1's relay can't pass its tests after the root
cause has been properly debugged, stop and switch to approach B (`tlog`),
with a small adapter that writes the same spool format so the later
pipeline doesn't change.

## Left to the builder

- Internal module layout under `agent/src/`, build steps, static vs dynamic
  libc linking.
- Exact termios flags, `poll` vs `epoll`, signal handling mechanism
  (`signalfd` or self-pipe).
- systemd unit and install script details in `deploy/`.
- Wording of user-facing messages.
- Updating the repo layout in `sentinel_ai_coding_agent_instructions.md`
  (`agent-nim/` → `agent/`).
