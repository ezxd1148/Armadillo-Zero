# PTY Observer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Zig login-shell observer that relays every session of an observed user through a PTY, records terminal output only, and streams it to a separate-uid agent that spools it out of the user's reach.

**Architecture:** One Zig project at `agent/` builds two executables. `armadillo-observer` (runs as the user, is their login shell) forks the real shell in a PTY, relays bytes, and sends NDJSON records over a Unix socket. `armadillo-agent` (runs as `armadillo`) accepts connections, stamps peer credentials, validates, and appends envelopes to per-session spool files. Both are single-threaded `poll` loops over raw fds.

**Tech Stack:** Zig 0.17.1, libc (glibc), Linux x86_64. No third-party Zig packages.

**Spec:** `docs/superpowers/specs/2026-12-06-pty-observer-design.md`

## Global Constraints

- Zig **0.17.1** exactly; `build.zig.zon` sets `.minimum_zig_version = "0.17.1"`. Binary: `/home/ezxd1148/Projects/Zig/build/zig-x86_64-linux-0.17.1/zig` (not on bash's PATH; prefix commands with `PATH=/home/ezxd1148/Projects/Zig/build/zig-x86_64-linux-0.17.1:$PATH` or run via `fish -c`).
- Zig's std changes between releases. Check signatures in `/home/ezxd1148/Projects/Zig/build/zig-x86_64-linux-0.17.1/lib/std/` instead of from memory. Known for 0.17: `main` may take `init: std.process.Init` (gives `gpa`, `io`, `environ_map`, args); writers are `*std.Io.Writer`; `forkpty` is not in `std.c`.
- Sockets, fork/exec, termios, PTY: raw fds via `std.posix` / `std.c` / local `extern "c"` declarations, driven by `std.posix.poll`. Do not use `std.Io.net` (we need `SO_PEERCRED`, `SOCK_CLOEXEC`, non-blocking fds inside one poll loop).
- Link libc. No third-party dependencies.
- Style: `zig fmt`, `camelCase` functions, `PascalCase` types.
- Handshake (the one agent → observer message): after the agent creates the spool file for a new connection it writes `ok\n`. The observer waits ≤ 2 s for it before spawning the shell; no `ok` (timeout, EOF, error) = recorder unavailable. Nothing else ever flows agent → observer. (Plan-level addition to the spec: without it, an agent that accepts and immediately closes looks available.)
- Records never contain stdin bytes. The only path from stdin is stdin → PTY master.
- Exact copy (user-visible):
  - Refused login: `Armadillo Zero recorder unavailable; login refused`
  - Mid-session cut: `Armadillo Zero recorder disconnected; ending session`
  - Console fail-open banner: `WARNING: Armadillo Zero recorder unavailable; this session is NOT recorded`
- Defaults: config `/etc/armadillo/observer.conf`, socket `/run/armadillo/observer.sock`, spool `/var/lib/armadillo/sessions`, shell `/bin/bash`. Coalesce: 50 ms / 4096 B. Observer queue cap: 1 MiB. Agent max line: 64 KiB. Agent max connections: 64.
- Observer record format (one JSON object per line, keys in this order):
  ```
  {"v":1,"type":"start","seq":0,"t":0,"wall":"2026-12-06T02:14:07Z","user":"clinic","tty":true,"cmd":null,"src":"10.0.2.2:51544","cols":120,"rows":32}
  {"v":1,"type":"out","seq":1,"t":412,"data":"<base64 standard, padded>"}
  {"v":1,"type":"resize","seq":2,"t":1830,"cols":100,"rows":30}
  {"v":1,"type":"end","seq":57,"t":93120,"exit":0,"signal":null}
  ```
- Agent spool envelope (one per line, `rec` is the observer line verbatim; agent events use `agent`):
  ```
  {"sid":"<32 lowercase hex>","uid":1000,"pid":4242,"recv":"2026-12-06T02:14:07.123Z","rec":{...}}
  {"sid":"...","uid":1000,"pid":4242,"recv":"...","agent":{"type":"error","detail":"<text>"}}
  {"sid":"...","uid":1000,"pid":4242,"recv":"...","agent":{"type":"abnormal_end","reason":"disconnect|invalid|agent_restart"}}
  ```
  Spool file `<spool>/<sid>.ndjson`, mode 0600; spool dir 0700.
- Exit status passthrough: child `exit(n)` → observer exits `n`, `end` has `"exit":n,"signal":null`; child killed by signal `s` → observer exits `128+s`, `end` has `"exit":null,"signal":s`. Refused login exits `1`.

## Review Focus

1. Ctrl-C inside the session must interrupt the foreground program, not end the session or the observer. → Task 6 `ctrl_c_reaches_foreground_program`.
2. The SSH connection drops (outer terminal hangs up): the shell must be hung up, an `end` record written, no orphan shell left. → Task 7 `hangup_ends_session_cleanly`.
3. Binary / non-UTF-8 output (`cat` of a binary) must round-trip byte-exact through base64 records. → Task 6 `binary_output_round_trips`.
4. Socket reads that split a line, or carry several lines, must be framed correctly by the agent. → Task 4 `feed_handles_split_and_batched_lines`.
5. A large burst at normal speed (`seq 1 200000`) must lose nothing and keep every `out` record's raw data ≤ 4096 B. → Task 6 `large_output_not_lost`.

---

## M1 — MVP

### Task 1: Project scaffold and record encoding

**Files:**
- Create: `agent/build.zig`, `agent/build.zig.zon`, `agent/src/record.zig`, `agent/.gitignore` (`.zig-cache/`, `zig-out/`, `.it/`)

**Interfaces:**
- Produces (`src/record.zig`):
  - `pub const Start = struct { wall: []const u8, user: []const u8, tty: bool, cmd: ?[]const u8, src: ?[]const u8, cols: u16, rows: u16 };`
  - `pub fn writeStart(w: *std.Io.Writer, s: Start) std.Io.Writer.Error!void` (seq 0, t 0)
  - `pub fn writeOut(w: *std.Io.Writer, seq: u64, t: u64, data: []const u8) std.Io.Writer.Error!void`
  - `pub fn writeResize(w: *std.Io.Writer, seq: u64, t: u64, cols: u16, rows: u16) std.Io.Writer.Error!void`
  - `pub fn writeEnd(w: *std.Io.Writer, seq: u64, t: u64, exit: ?u8, signal: ?u8) std.Io.Writer.Error!void`
  - `pub fn isoWall(buf: *[24]u8, unix_ms: i64, with_ms: bool) []const u8` → `2026-12-06T02:14:07Z` or `...07.123Z`
- Produces (`build.zig`): executables `armadillo-observer` (root `src/observer/main.zig`), `armadillo-agent` (root `src/agent/main.zig`); step `test` running unit tests of every module plus `tests/integration.zig`; option `-Dtest-filter=<str>`; build option `config_path` (default `/etc/armadillo/observer.conf`) exposed to the observer as `@import("build_options").config_path`. For integration tests, `test` also builds `observer-it` with `config_path = <abs agent dir>/.it/observer.conf` and passes `it_observer`, `it_agent`, `it_dir` (absolute paths) to `tests/integration.zig` via build options. Stub `main`s that exit 0 are fine in this task.

- [ ] **Step 1: Write failing tests in `src/record.zig`**
  - `start_matches_spec_example`: `writeStart` with the values from the Global Constraints example produces that line exactly, plus `\n`.
  - `out_is_base64`: `writeOut(w, 1, 412, "clinic@host:~$ ")` == `{"v":1,"type":"out","seq":1,"t":412,"data":"Y2xpbmljQGhvc3Q6fiQg"}\n`.
  - `resize_and_end_exact`: resize and end lines equal the spec example lines; `writeEnd(w, 3, 9, null, 9)` gives `"exit":null,"signal":9`.
  - `strings_are_json_escaped`: user `a"b\c` and cmd `x\ny` parse back with `std.json` to the same strings.
  - `iso_wall`: `isoWall(&b, 1796523247123, false)` == `2026-12-06T02:14:07Z` and with `true` == `2026-12-06T02:14:07.123Z`.
- [ ] **Step 2: Run** `cd agent && zig build test` → FAIL (undefined).
- [ ] **Step 3: Implement** the scaffold and `record.zig`; use `std.json` string escaping for string fields and `std.base64.standard.Encoder`.
- [ ] **Step 4: Run** `zig build test` → PASS; `zig build` produces both binaries in `zig-out/bin/`.
- [ ] **Step 5: Commit** `feat(agent): scaffold Zig project and record encoding`

### Task 2: Observer output queue (coalescing + bounded)

**Files:**
- Create: `agent/src/observer/outbuf.zig`

**Interfaces:**
- Consumes: `record.writeOut`, `writeResize`, `writeEnd`, `writeStart`.
- Produces:
  ```zig
  pub const OutBuf = struct {
      pub const flush_bytes = 4096;
      pub const flush_ms = 50;
      pub const cap = 1 << 20;
      pub fn init(gpa: std.mem.Allocator) OutBuf;
      pub fn deinit(self: *OutBuf) void;
      pub fn addStart(self: *OutBuf, s: record.Start) !void;          // seq 0
      pub fn addOutput(self: *OutBuf, data: []const u8, now_ms: u64) !void; // emits an out record each time 4096 raw bytes accumulate
      pub fn tick(self: *OutBuf, now_ms: u64) !void;                  // emits pending if held ≥ 50 ms
      pub fn addResize(self: *OutBuf, cols: u16, rows: u16, now_ms: u64) !void; // flushes pending first
      pub fn addEnd(self: *OutBuf, exit: ?u8, signal: ?u8, now_ms: u64) !void;  // flushes pending first
      pub fn hasRoom(self: *const OutBuf) bool;     // queued + worst-case one out record ≤ cap
      pub fn nextDeadlineMs(self: *const OutBuf) ?u64; // when tick must run, for poll timeout
      pub fn queued(self: *const OutBuf) []const u8; // encoded bytes awaiting socket write
      pub fn consume(self: *OutBuf, n: usize) void;
  };
  ```
  `t` in records = the `now_ms` at which the pending chunk *started* accumulating.

- [ ] **Step 1: Write failing tests**
  - `coalesces_small_writes`: three `addOutput` of 10 B at t=0,10,20 → `queued()` empty; `tick(49)` → still empty; `tick(50)` → exactly one out record, seq 1, t 0, 30 B decoded.
  - `splits_at_4096`: `addOutput` of 10000 B → two out records queued (4096 + 4096), 1808 B pending; seqs 1,2.
  - `resize_flushes_pending_first`: output then `addResize` → out (seq 1) precedes resize (seq 2).
  - `has_room_tracks_cap`: after queueing ≥ `cap - 6000` bytes, `hasRoom()` is false; after `consume` of everything, true.
  - `deadline`: nothing pending → null; pending since t=7 → 57.
- [ ] **Step 2: Run** `zig build test -Dtest-filter=outbuf` → FAIL.
- [ ] **Step 3: Implement** `OutBuf` (two `std.ArrayList(u8)`: raw pending, encoded queue; writer over the queue via `std.Io.Writer.Allocating` or equivalent).
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(observer): coalescing bounded output queue`

### Task 3: Observer config, arguments, session metadata

**Files:**
- Create: `agent/src/observer/config.zig`, `agent/src/observer/meta.zig`

**Interfaces:**
- Produces (`config.zig`):
  - `pub const Config = struct { socket: []const u8 = "/run/armadillo/observer.sock", shell: []const u8 = "/bin/bash" };`
  - `pub fn parse(arena: std.mem.Allocator, text: []const u8) error{ UnknownKey, BadLine, ShellNotAbsolute, SocketNotAbsolute }!Config` — lines `key = value`, blank lines and `#` comments ignored, keys `socket`, `shell`.
  - `pub fn load(arena: std.mem.Allocator, path: []const u8) !Config` — missing file → defaults; other errors propagate.
- Produces (`meta.zig`):
  - `pub const Invocation = union(enum) { login, command: []const u8 };`
  - `pub fn parseArgs(args: []const []const u8) error{BadArgs}!Invocation` — `argv[0]` starting with `-` → `.login`; `[_, "-c", cmd]` → `.command`; no extra args → `.login`; anything else → `BadArgs`.
  - `pub fn srcFromSshConnection(buf: []u8, env: ?[]const u8) ?[]const u8` — `"10.0.2.2 51544 10.0.2.15 22"` → `10.0.2.2:51544`; IPv6 `"fe80::1 51544 ..."` → `[fe80::1]:51544`; null/malformed → null.
  - `pub fn isFileTransfer(cmd: []const u8) bool` — first word's basename is `sftp-server`, or first word's basename is `scp` and args contain `-t` or `-f`. (Used in Task 8.)

- [ ] **Step 1: Write failing tests** covering each bullet above: defaults on empty text, `shell=/bin/zsh` override, `foo=1` → `UnknownKey`, `shell=bash` → `ShellNotAbsolute`, comments ignored; `parseArgs` for `{"-armadillo-observer"}`, `{"armadillo-observer"}`, `{"x","-c","ls -l"}`, `{"x","-x"}`; both `srcFromSshConnection` forms and null; `isFileTransfer("/usr/libexec/openssh/sftp-server")` true, `"scp -t /tmp"` true, `"scp foo"` false, `"ls"` false.
- [ ] **Step 2: Run** `zig build test -Dtest-filter=config` and `-Dtest-filter=meta` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(observer): config, invocation and metadata parsing`

### Task 4: Agent per-connection session validator

**Files:**
- Create: `agent/src/agent/session.zig`

**Interfaces:**
- Consumes: `record.isoWall`.
- Produces:
  ```zig
  pub const Reason = enum { disconnect, invalid, agent_restart };
  pub const max_line = 64 * 1024;
  pub const Session = struct {
      ended: bool,
      pub fn init(gpa: std.mem.Allocator, sid: [32]u8, uid: u32, pid: i32) Session;
      pub fn deinit(self: *Session) void;
      /// Buffers partial lines. Each complete line: validate, then write one envelope to `out`.
      /// On the first invalid line writes an `error` envelope and returns error.Invalid.
      pub fn feed(self: *Session, bytes: []const u8, out: *std.Io.Writer, recv: []const u8) (error{Invalid} || std.Io.Writer.Error || std.mem.Allocator.Error)!void;
      /// Writes `abnormal_end` with `reason` unless an `end` record was seen.
      pub fn close(self: *Session, out: *std.Io.Writer, recv: []const u8, reason: Reason) std.Io.Writer.Error!void;
  };
  pub fn writeAgentEvent(out: *std.Io.Writer, sid: []const u8, uid: u32, pid: i32, recv: []const u8, kind: []const u8, field: ?struct { []const u8, []const u8 }) std.Io.Writer.Error!void;
  ```
  Validation: line ≤ `max_line`; parses as a JSON object with `"v":1`; `type` ∈ {start,out,resize,end}; first line must be `start` with seq 0; each later `seq` == previous + 1; nothing after `end`; `out.data` is valid base64.

- [ ] **Step 1: Write failing tests**
  - `envelope_wraps_record_verbatim`: feeding a valid start line writes `{"sid":"<sid>","uid":1000,"pid":42,"recv":"<recv>","rec":<line>}\n`.
  - `feed_handles_split_and_batched_lines`: the same 3-record session fed as (a) one buffer, (b) byte by byte, (c) split mid-line in two chunks → identical spool output.
  - `rejects_seq_gap`, `rejects_unknown_type`, `rejects_record_before_start`, `rejects_after_end`, `rejects_oversize_line` (64 KiB + 1 with no newline yet → Invalid without waiting for `\n`), `rejects_bad_base64`: each returns `error.Invalid` and writes an `error` envelope.
  - `close_writes_abnormal_end_unless_ended`: close after start → `abnormal_end` with given reason; close after end → writes nothing.
- [ ] **Step 2: Run** `zig build test -Dtest-filter=session` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(agent): session validator and spool envelopes`

### Task 5: Agent server

**Files:**
- Create: `agent/src/agent/server.zig`, `agent/src/agent/main.zig` (replace stub), `agent/tests/harness.zig`, `agent/tests/integration.zig`

**Interfaces:**
- Consumes: `session.Session`, `session.Reason`, `record.isoWall`.
- Produces (`server.zig`):
  - `pub const Options = struct { socket_path: []const u8, spool_dir: []const u8, max_conns: u16 = 64, min_free_bytes: u64 = 64 * 1024 * 1024 };`
  - `pub fn run(gpa: std.mem.Allocator, opts: Options) !noreturn`
- CLI: `armadillo-agent [--socket PATH] [--spool DIR] [--min-free BYTES]`, defaults from Global Constraints.
- Behaviour: create spool dir 0700 if missing; unlink stale socket; `socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK)`, bind, `chmod 0666`, listen. On accept: `getsockopt(SO_PEERCRED)` → uid/pid; sid = 16 bytes `getrandom` → lowercase hex; open `<spool>/<sid>.ndjson` with `O_CREAT|O_EXCL|O_APPEND|O_CLOEXEC`, mode 0600; write `ok\n` to the client. Read → `Session.feed` → write to file. EOF → `close(.disconnect)`; `error.Invalid` → `close(.invalid)` and drop connection. Errors on one connection never stop the loop (log to stderr).
- Produces (`tests/harness.zig`), used by all later integration tests:
  ```zig
  pub const Agent = struct {
      pub fn start(gpa: Allocator, name: []const u8, extra_args: []const []const u8) !Agent; // --socket <it_dir>/<name>.sock --spool <it_dir>/<name>-spool; waits ≤2 s for socket
      pub fn socketPath(self: *const Agent) []const u8;
      pub fn kill(self: *Agent, sig: u8) void;
      pub fn stop(self: *Agent) void;                 // SIGTERM + wait + remove files
      pub fn spoolLines(self: *Agent, gpa: Allocator) ![]std.json.Value; // all envelopes, all files, file order by mtime
  };
  pub fn connectRaw(path: []const u8) !std.posix.fd_t;
  pub fn decodedOutput(gpa: Allocator, lines: []const std.json.Value) ![]u8; // concat of base64-decoded rec.data for type out
  ```
  `tests/integration.zig` reads `it_observer`, `it_agent`, `it_dir` from build options and creates `it_dir` if missing. Tests run serially.

- [ ] **Step 1: Write failing integration tests** in `tests/integration.zig`:
  - `agent_stamps_peer_uid_and_assigns_sid`: raw client reads `ok\n`, sends a valid start line, then closes → one spool file; envelope `uid` == `getuid()`, `pid` == test pid, `sid` is 32 hex chars and equals the filename; last line is `abnormal_end` reason `disconnect`.
  - `agent_drops_invalid_connection`: send `{"v":1,"type":"out","seq":5,...}` first → spool has `error` then `abnormal_end` reason `invalid`; agent still accepts a new connection afterwards.
  - `spool_permissions`: spool dir mode 0700, file mode 0600, socket mode 0666.
- [ ] **Step 2: Run** `zig build test -Dtest-filter=agent_` → FAIL.
- [ ] **Step 3: Implement** server, CLI, harness.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(agent): unix socket server with peer-cred stamping`

### Task 6: Observer PTY relay (interactive login)

**Files:**
- Create: `agent/src/observer/pty.zig`, `agent/src/observer/relay.zig`
- Modify: `agent/src/observer/main.zig` (replace stub), `agent/tests/harness.zig`, `agent/tests/integration.zig`

**Interfaces:**
- Consumes: `Config.load`, `meta.parseArgs`, `meta.srcFromSshConnection`, `OutBuf`, `record.Start`, `record.isoWall`.
- Produces (`pty.zig`):
  - `extern "c" fn forkpty(amaster: *c_int, name: ?[*]u8, termp: ?*const std.posix.termios, winp: ?*const std.posix.winsize) std.posix.pid_t;`
  - `pub fn spawn(argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8, ws: ?std.posix.winsize) !struct { pid: std.posix.pid_t, master: std.posix.fd_t }`
  - `pub fn getWinsize(fd: std.posix.fd_t) ?std.posix.winsize`, `pub fn setWinsize(fd: std.posix.fd_t, ws: std.posix.winsize) void`
  - `pub fn makeRaw(fd: std.posix.fd_t) !std.posix.termios` (returns previous), `pub fn restore(fd: std.posix.fd_t, t: std.posix.termios) void`
- Produces (`relay.zig`):
  - `pub const ExitStatus = struct { exit: ?u8, signal: ?u8, pub fn code(self) u8 };` (`code` = exit or 128+signal)
  - `pub fn run(master: fd_t, child: pid_t, sock: fd_t, out: *OutBuf, t0_ms: u64) !ExitStatus` — poll stdin/master/sock(POLLOUT when queued)/signal fd; stdin → master; master → stdout + `out.addOutput`; `tick` on deadline; on child exit drain master, `addEnd`, flush queue (blocking, ≤2 s), return.
- `main.zig` flow, in order: `prctl(PR_SET_DUMPABLE, 0)`; `Config.load(config_path)`; connect socket with `SOCK_CLOEXEC` and wait for the `ok\n` handshake (failure → Task 7); queue `start` (user via `getpwuid(getuid())`, `tty` = `isatty(0)`, `cmd` null for login, `src` from `SSH_CONNECTION`, cols/rows from stdin winsize or 80×24); spawn shell with `argv[0] = "-" ++ basename(shell)`; raw mode on stdin; `relay.run`; restore termios; exit `status.code()`. Environment passes through unchanged except `SHELL` set to the real shell.
- Harness additions:
  ```zig
  pub fn writeConfig(socket_path: []const u8, shell: []const u8) !void; // writes <it_dir>/observer.conf
  pub const Observer = struct {
      pub fn start(gpa: Allocator, args: []const []const u8, env: []const [2][]const u8, ws: std.posix.winsize) !Observer; // forkpty + exec it_observer; argv[0] defaults to "-armadillo-observer"
      pub fn send(self: *Observer, bytes: []const u8) !void;
      pub fn expect(self: *Observer, needle: []const u8, timeout_ms: u32) !void; // reads master until seen, else error.Timeout with the transcript on stderr
      pub fn resize(self: *Observer, cols: u16, rows: u16) !void; // TIOCSWINSZ on master (kernel sends SIGWINCH)
      pub fn wait(self: *Observer, timeout_ms: u32) !u8;          // exit code (128+sig for signals)
      pub fn kill(self: *Observer, sig: u8) void;
      pub fn hangup(self: *Observer) void;                       // close master
  };
  ```
  Shell for tests: `/bin/bash`, env `PS1=az$ `, `HOME=<it_dir>/home` (empty dir), `TERM=xterm`.

- [ ] **Step 1: Write failing integration tests**
  - `echoed_command_recorded`: send `echo hello-az\r`, expect `hello-az`, send `exit 0\r`; `wait` == 0; spool: start (`tty` true, `cmd` null), decoded output contains `echo hello-az` and `hello-az`; last envelope rec type `end`, `exit` 0.
  - `password_canary_never_recorded`: send `read -s -p 'pw: ' x; echo got-${#x}\r`, `expect("pw: ")`, send `s3cr3t-canary\r`, `expect("got-13")`, `exit`; neither raw spool bytes nor decoded output contain `s3cr3t-canary`.
  - `exit_code_passthrough`: `exit 7\r` → `wait` == 7, end `exit` 7.
  - `ctrl_c_reaches_foreground_program`: `sleep 100\r`, wait 200 ms, send `\x03`, then `echo after-int\r`, expect `after-int`, `exit`; `wait` == 0.
  - `binary_output_round_trips`: `printf '\xff\xfe\x01AZ\x80'\r`, `exit`; decoded output contains bytes `ff fe 01 41 5a 80`.
  - `large_output_not_lost`: `seq 1 200000\r`, expect `200000`, `exit`; decoded output contains `\r\n199999\r\n200000\r\n`, count of `\r\n` ≥ 200000; every out record decodes to ≤ 4096 B; seqs contiguous.
- [ ] **Step 2: Run** `zig build test` → the new tests FAIL.
- [ ] **Step 3: Implement** `pty.zig`, `relay.zig`, `main.zig`, harness additions. Signal handling (signalfd or self-pipe) is the builder's choice; SIGCHLD and SIGWINCH must wake the poll.
- [ ] **Step 4: Run** → PASS. Then manual smoke check: `zig build`, run `zig-out/bin/armadillo-agent --socket /tmp/az.sock --spool /tmp/az-spool` in one terminal and the observer built with `-Dconfig_path=` pointing to a config with that socket in another; use `vim` and `top` and resize the window. Expect normal behaviour.
- [ ] **Step 5: Commit** `feat(observer): PTY relay recording output only`

### Task 7: Refusal, resize, hangup, killed observer

**Files:**
- Modify: `agent/src/observer/main.zig`, `agent/src/observer/relay.zig`, `agent/tests/integration.zig`

**Interfaces:**
- Consumes: Task 6.
- Produces: no new public API. Behaviour:
  - Connect or handshake fails and `SSH_CONNECTION` is set → write `Armadillo Zero recorder unavailable; login refused\n` to stderr, exit 1, no shell spawned. (Without `SSH_CONNECTION`: Task 11; until then, same as SSH.)
  - SIGWINCH → `getWinsize(stdin)` → `setWinsize(master)` + `addResize`.
  - stdin EOF/EIO or SIGHUP → `kill(-child_pgid, SIGHUP)`, wait for child, `addEnd` with the child's real status, flush, exit.

- [ ] **Step 1: Write failing integration tests**
  - `refuses_ssh_login_when_agent_down`: config points at a socket with no listener; env `SSH_CONNECTION=10.0.2.2 51544 10.0.2.15 22`; expect the refusal text; `wait` == 1.
  - `resize_recorded_and_seen_by_child`: start at 80×24, `resize(100, 30)`, send `stty size\r`, expect `30 100`; spool has resize rec `cols` 100 `rows` 30.
  - `hangup_ends_session_cleanly`: start, `echo pid-$$\r` (capture shell pid from output), `hangup()`; within 2 s the shell pid no longer exists (`kill(pid, 0)` fails), spool ends with rec type `end` and `signal` 1.
  - `killed_observer_leaves_abnormal_end`: start, `kill(SIGKILL)`; spool ends with agent `abnormal_end` reason `disconnect`.
  - `rc_file_exec_still_recorded`: `<it_dir>/home/.bash_profile` contains `exec /bin/sh`; start; send `echo inside-sh\r`, expect it, `exit`; decoded output contains `inside-sh`.
  - `src_recorded_from_ssh_connection`: with `SSH_CONNECTION` set and agent up → start rec `src` == `10.0.2.2:51544`.
- [ ] **Step 2: Run** `zig build test` → the new tests FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `zig build test` (whole suite) → PASS.
- [ ] **Step 5: Commit** `feat(observer): refuse unrecorded SSH logins, handle resize and hangup`

**M1 checkpoint:** full `zig build test` green. If Task 6/7 relay tests cannot be made to pass after root-cause debugging (superpowers:systematic-debugging), stop and report; the fallback is approach B (`tlog`) per the spec, decided by the human.

---

## M2 — Robustness

### Task 8: `-c` commands and non-TTY sessions

**Files:**
- Modify: `agent/src/observer/main.zig`, `agent/src/observer/relay.zig`, `agent/tests/integration.zig`, `agent/tests/harness.zig`

**Interfaces:**
- Consumes: `meta.parseArgs`, `meta.isFileTransfer`.
- Produces:
  - `relay.runPiped(child: pid_t, child_stdin: fd_t, child_stdout: fd_t, child_stderr: fd_t, sock: fd_t, out: ?*OutBuf, t0_ms: u64) !ExitStatus` — `out == null` means record nothing (file transfer); stdout/stderr bytes go to our stdout/stderr and, when recording, into `out`.
  - `.command` with stdin a TTY → PTY relay with `argv = {shell, "-c", cmd}`; stdin not a TTY (any invocation) → `runPiped`. Start record `cmd` = the command (null for login), `tty` = `isatty(0)`.
  - Harness: `pub fn runPiped(gpa, args, env, stdin_bytes: []const u8) !struct { code: u8, stdout: []u8, stderr: []u8 }` (no PTY).

- [ ] **Step 1: Write failing integration tests**
  - `command_without_tty_recorded`: `runPiped({"armadillo-observer","-c","printf hi; printf err >&2; exit 3"})` → code 3, stdout `hi`, stderr `err`; start rec `tty` false, `cmd` == the command; decoded output contains `hi` and `err`.
  - `command_with_tty_recorded`: `Observer.start({"x","-c","echo tty-cmd"})` → expect `tty-cmd`, `wait` 0, start rec `tty` true.
  - `file_transfer_not_recorded`: script `<it_dir>/bin/sftp-server` printing `SECRETFILE`; `runPiped({"x","-c","<it_dir>/bin/sftp-server"})` → stdout `SECRETFILE`; spool has start and end only, no out records, raw spool does not contain `SECRETFILE` or its base64.
  - `non_tty_login_recorded`: `runPiped({"-armadillo-observer"}, stdin "echo piped\n")` → stdout `piped`, recorded.
- [ ] **Step 2: Run** `zig build test` → the new tests FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `zig build test` → PASS.
- [ ] **Step 5: Commit** `feat(observer): record -c and non-TTY sessions, pass through file transfer`

### Task 9: Backpressure and mid-session disconnect

**Files:**
- Modify: `agent/src/observer/relay.zig`, `agent/tests/harness.zig`, `agent/tests/integration.zig`

**Interfaces:**
- Produces:
  - Relay stops polling the master/child-output fds for reading while `!out.hasRoom()`; resumes when there is room.
  - Socket write error (EPIPE/ECONNRESET) or socket hangup mid-session → write `Armadillo Zero recorder disconnected; ending session\n` to stderr, `kill(-child_pgid, SIGHUP)`, wait, exit 1.
  - Observer ignores SIGPIPE (use `MSG_NOSIGNAL` or SIG_IGN).
  - Harness: `pub const FakeAgent = struct { pub fn start(gpa, path, mode: enum { slow, close_after_first_line }) !FakeAgent; pub fn bytesReceived(self) usize; pub fn stop(self) void; }` — runs in a thread; `slow` reads 64 KiB then sleeps 20 ms, repeat.

- [ ] **Step 1: Write failing integration tests**
  - `slow_agent_pauses_not_kills`: FakeAgent `slow`; send `head -c 3000000 /dev/zero | base64 -w 76; echo done-az\r`, expect `done-az` within 30 s, `exit`, `wait` 0; FakeAgent received all lines; the decoded `out` total ≥ 4,000,000 B.
  - `agent_disconnect_ends_session`: FakeAgent `close_after_first_line`; send `sleep 1; echo x\r` → expect the disconnect text; `wait` == 1; shell pid gone.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `zig build test` → PASS.
- [ ] **Step 5: Commit** `feat(observer): backpressure on slow agent, end session on disconnect`

### Task 10: Agent restart marking, durability, limits

**Files:**
- Modify: `agent/src/agent/server.zig`, `agent/tests/integration.zig`

**Interfaces:**
- Produces:
  - On startup, before listening: for every `<spool>/*.ndjson` whose last line is not an envelope of rec type `end` or agent type `abnormal_end`, append `abnormal_end` reason `agent_restart` (sid/uid/pid copied from that file's last envelope) and fsync.
  - `fsync` each spool file at most once per second while it receives data, and immediately after an `end` or `abnormal_end`.
  - At `max_conns` open sessions, or when `statvfs(spool_dir)` free bytes < `min_free_bytes`: accept and immediately close new connections without sending `ok`, create no spool file, log to stderr.

- [ ] **Step 1: Write failing integration tests**
  - `restart_marks_open_sessions`: agent up, observer session started (echo something), `agent.kill(SIGKILL)`; observer ends with the disconnect text; restart agent on the same spool → that session's file ends with `abnormal_end` reason `agent_restart`; a file that already ended with `end` is unchanged.
  - `connection_cap`: start agent with `--max-conns 2` (add the flag), open 3 raw connections each sending start → only 2 spool files; third socket reads EOF.
  - `disk_threshold_refuses`: agent with `--min-free 18446744073709551615`; observer with `SSH_CONNECTION` set → refusal text, exit 1 (no `ok` handshake), no spool file.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `zig build test` → PASS.
- [ ] **Step 5: Commit** `feat(agent): mark interrupted sessions, fsync policy, connection and disk limits`

### Task 11: Console fail-open

**Files:**
- Modify: `agent/src/observer/main.zig`, `agent/tests/integration.zig`

**Interfaces:**
- Produces: connect failure and `SSH_CONNECTION` unset → write the banner (Global Constraints) + `\n` to stderr, then exec the real shell directly (login form, same argv[0] rule), no relay.

- [ ] **Step 1: Write failing integration test** `console_login_allowed_when_agent_down`: no listener, no `SSH_CONNECTION`; expect the banner; send `echo console-ok; exit 4\r`, expect `console-ok`; `wait` == 4.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `zig build test` → PASS.
- [ ] **Step 5: Commit** `feat(observer): fail open on local console when agent is down`

---

## M3 — Deployment

### Task 12: Install, service, sshd snippet, VM verification, README

**Files:**
- Create: `deploy/install.sh`, `deploy/armadillo-agent.service`, `deploy/observer.conf`, `deploy/VM-CHECKLIST.md`
- Modify: `README.md`

**Interfaces:**
- `deploy/install.sh <user>...` (run as root, `set -euo pipefail`, idempotent):
  1. Refuse if any user is `root` or doesn't exist.
  2. `useradd --system --no-create-home --shell /sbin/nologin armadillo` if missing.
  3. Install `agent/zig-out/bin/armadillo-{observer,agent}` to `/usr/local/bin/` (0755 root); `deploy/observer.conf` to `/etc/armadillo/observer.conf` (0644 root).
  4. Append `/usr/local/bin/armadillo-observer` to `/etc/shells` if absent; `usermod -s` it for each user.
  5. `chmod u-s /usr/bin/chsh`.
  6. Write `/etc/ssh/sshd_config.d/50-armadillo-zero.conf`: `Match User <comma-joined users>` / `PermitUserRC no` / `DisableForwarding yes`.
  7. If `sshd -T` reports `subsystem sftp internal-sftp`, print a warning telling the admin to switch to the external `sftp-server` path (do not edit the main config).
  8. `sshd -t` then `systemctl reload sshd`; install and `systemctl enable --now armadillo-agent`.
- `armadillo-agent.service`: `User=armadillo`, `RuntimeDirectory=armadillo`, `RuntimeDirectoryMode=0755`, `StateDirectory=armadillo`, `StateDirectoryMode=0700`, `ExecStart=/usr/local/bin/armadillo-agent --socket /run/armadillo/observer.sock --spool /var/lib/armadillo/sessions`, `Restart=always`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`.
- `observer.conf`: `socket = /run/armadillo/observer.sock`, `shell = /bin/bash`, with comments.

- [ ] **Step 1: Static checks:** `bash -n deploy/install.sh` and `shellcheck deploy/install.sh` (if installed) → clean; `systemd-analyze verify deploy/armadillo-agent.service` → no errors.
- [ ] **Step 2: Write `deploy/VM-CHECKLIST.md`**: each item a command plus expected result, on a disposable VM with a synthetic user `clinic`:
  - `ssh clinic@vm` → session works; spool file appears and contains it.
  - Hidden prompt (`sudo -k; sudo true`, synthetic password) → password absent from spool (`grep -r` on the spool and on its base64-decoded output).
  - `ssh clinic@vm 'cat /etc/hostname'` → recorded, `tty` false.
  - `~/.zshenv` / `~/.bashrc` / `~/.bash_profile` with `exec /bin/sh`, then reconnect → still recorded.
  - `chsh -s /bin/bash` as `clinic` → denied.
  - `ssh -L 9000:localhost:22 clinic@vm` → forwarding refused.
  - `sftp clinic@vm` → works; spool has start/end only.
  - `systemctl stop armadillo-agent`; `ssh clinic@vm` → refusal text; console login → banner; restart agent → interrupted session file ends with `agent_restart`.
  - `ausearch -m avc -ts recent` (Fedora/SELinux) → no denials involving the observer or agent.
- [ ] **Step 3: Run the checklist on a VM** and record pass/fail per item in the checklist file. If no VM is available, leave the results column empty and say so in the handoff.
- [ ] **Step 4: README:** what the observer is, install command, the 8 honest limitations verbatim from the spec, credits (Zig std, glibc, OpenSSH; AI tools used).
- [ ] **Step 5: Commit** `feat(deploy): install script, systemd unit, VM checklist, README`
