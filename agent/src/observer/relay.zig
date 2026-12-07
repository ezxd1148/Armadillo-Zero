const std = @import("std");
const OutBuf = @import("outbuf.zig").OutBuf;
const pty = @import("pty.zig");

const posix = std.posix;
const c = std.c;
const linux = std.os.linux;

pub const ExitStatus = struct {
    exit: ?u8,
    signal: ?u8,

    pub fn code(self: ExitStatus) u8 {
        return self.exit orelse 128 +% (self.signal orelse 0);
    }

    fn fromWait(st: c_int) ExitStatus {
        const s: u32 = @bitCast(st);
        if (c.W.IFEXITED(s)) return .{ .exit = c.W.EXITSTATUS(s), .signal = null };
        return .{ .exit = null, .signal = @intCast(@backingInt(c.W.TERMSIG(s))) };
    }
};

/// Signals that wake the relay. Block them before spawning the child so none is lost.
pub fn signalMask() posix.sigset_t {
    var s = posix.sigemptyset();
    posix.sigaddset(&s, .CHLD);
    posix.sigaddset(&s, .WINCH);
    posix.sigaddset(&s, .HUP);
    posix.sigaddset(&s, .TERM);
    posix.sigaddset(&s, .PIPE); // blocked so writes to a closed pipe fail with EPIPE instead
    return s;
}

/// For the caller's error path: SIGHUP to the shell's process group, SIGKILL after
/// `kill_after_ms`, then reap. Nothing is recorded, so the status is not returned.
pub fn hangupAndReap(child: posix.pid_t) void {
    // Already reaped by the relay (its pid may be reused): signal nothing.
    while (true) switch (pollChild(child)) {
        .reaped => return,
        .retry => {},
        .alive => break,
    };
    _ = c.kill(-child, .HUP);
    const deadline = monoMs() + kill_after_ms;
    while (true) {
        if (pollChild(child) == .reaped) return;
        if (monoMs() >= deadline) {
            _ = c.kill(-child, .KILL);
            _ = c.waitpid(child, null, 0);
            return;
        }
        _ = c.poll(undefined, 0, 10);
    }
}

const WaitResult = enum { reaped, alive, retry };

/// `waitpid(child, WNOHANG)`, classified; an unexpected error is logged.
fn pollChild(child: posix.pid_t) WaitResult {
    const r = c.waitpid(child, null, c.W.NOHANG);
    const e: posix.E = if (r < 0) posix.errno(r) else .SUCCESS;
    const w = classifyWait(r, e);
    if (w == .alive and r < 0) {
        const msg = "armadillo-observer: waitpid failed; hanging up the shell\r\n";
        _ = c.write(2, msg, msg.len);
    }
    return w;
}

fn classifyWait(rc: posix.pid_t, err: posix.E) WaitResult {
    if (rc > 0) return .reaped;
    if (rc == 0) return .alive;
    return switch (err) {
        .INTR => .retry,
        .CHILD => .reaped, // already reaped by the relay
        else => .alive, // unknown: hang up and escalate rather than leave the shell running
    };
}

pub fn monoMs() u64 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / 1_000_000;
}

/// After the child exits, the master is drained until it is quiet this long (or hangs up).
const quiet_ms = 100;
/// Hard cap on that drain: a background job holding the PTY must not keep the session open.
const drain_cap_ms = 2000;
/// A shell that ignores SIGHUP gets SIGKILL this long after it.
const kill_after_ms = 2000;
/// Final blocking flush of the record queue to the agent.
const flush_cap_ms = 2000;

/// Relays stdin -> master and master -> stdout + `out` until the child exits, then
/// drains the master, queues `end` and flushes it (<= 2 s). stdin bytes only ever go to the
/// master. Any error, including a recorder hangup or failed flush after the child exited
/// (the session record is then incomplete), leaves the child for the caller to reap.
pub fn run(master: posix.fd_t, child: posix.pid_t, sock: posix.fd_t, out: *OutBuf, t0_ms: u64) !ExitStatus {
    return relay(.{ .pty = master, .input = master, .srcs = .{ master, -1 } }, child, sock, out, t0_ms);
}

/// `run` without a PTY: stdin -> `child_stdin` (closed when our stdin ends), `child_stdout`
/// -> our stdout and `child_stderr` -> our stderr, both also into `out`. `out == null`
/// records nothing (file transfer): no records, not even `end`; a recorder hangup is still an
/// error. The child must lead its own process group (hangup signals `-child`).
pub fn runPiped(child: posix.pid_t, child_stdin: posix.fd_t, child_stdout: posix.fd_t, child_stderr: posix.fd_t, sock: posix.fd_t, out: ?*OutBuf, t0_ms: u64) !ExitStatus {
    return relay(.{ .pty = null, .input = child_stdin, .srcs = .{ child_stdout, child_stderr } }, child, sock, out, t0_ms);
}

const Fds = struct {
    /// PTY mode: stdin EOF hangs up the child and SIGWINCH resizes this master.
    pty: ?posix.fd_t,
    /// Where stdin bytes go.
    input: posix.fd_t,
    /// Child output; `srcs[i]` is copied to our fd `1 + i` (-1: unused).
    srcs: [2]posix.fd_t,
};

fn hasRoom(out: ?*OutBuf) bool {
    return if (out) |o| o.hasRoom() else true;
}

fn relay(io: Fds, child: posix.pid_t, sock: posix.fd_t, out: ?*OutBuf, t0_ms: u64) !ExitStatus {
    const mask = signalMask();
    const sfd = c.signalfd(-1, &mask, linux.SFD.CLOEXEC | linux.SFD.NONBLOCK);
    if (sfd < 0) return error.SignalfdFailed;
    defer _ = c.close(sfd);

    var pend: [4096]u8 = undefined; // stdin bytes not yet written to `input`
    var pend_off: usize = 0;
    var pend_len: usize = 0;
    var stdin_open = true;
    var input = io.input;
    var src_open = [2]bool{ io.srcs[0] >= 0, io.srcs[1] >= 0 };
    var status: ?ExitStatus = null;
    var hup = false; // outer hangup, SIGHUP or SIGTERM: hang up the shell
    var kill_at: ?u64 = null; // SIGKILL deadline once the shell has been sent SIGHUP
    var exited_at: u64 = 0;
    var last_read: u64 = 0;
    var buf: [OutBuf.flush_bytes]u8 = undefined;

    while (true) {
        var now = monoMs() -| t0_ms;
        // Not reading the master for lack of queue room is backpressure, not quiet.
        if (status != null and !hasRoom(out)) last_read = now;
        if (status == null) if (kill_at) |k| if (now >= k) {
            _ = c.kill(-child, .KILL); // it ignored SIGHUP
            kill_at = now + kill_after_ms; // stays set so SIGHUP is never re-sent
        };
        if (status != null and (!(src_open[0] or src_open[1]) or now >= last_read + quiet_ms or now >= exited_at + drain_cap_ms)) break;

        const room = hasRoom(out);
        const queued = if (out) |o| o.queued().len > 0 else false;
        var fds = [6]c.pollfd{
            .{ .fd = if (stdin_open and pend_len == 0 and status == null) 0 else -1, .events = c.POLL.IN, .revents = 0 },
            .{ .fd = if (pend_len > 0) input else -1, .events = c.POLL.OUT, .revents = 0 },
            .{ .fd = if (src_open[0] and room) io.srcs[0] else -1, .events = c.POLL.IN, .revents = 0 },
            .{ .fd = if (src_open[1] and room) io.srcs[1] else -1, .events = c.POLL.IN, .revents = 0 },
            // Always polled for input, even idle or in file transfer, so a hangup is seen at once.
            .{ .fd = sock, .events = c.POLL.IN | @as(i16, if (queued) c.POLL.OUT else 0), .revents = 0 },
            .{ .fd = sfd, .events = c.POLL.IN, .revents = 0 },
        };
        var timeout: i64 = -1;
        if (out) |o| if (o.nextDeadlineMs()) |d| {
            timeout = @intCast(d -| now);
        };
        if (status != null) {
            const q: i64 = @intCast((last_read + quiet_ms) -| now);
            timeout = if (timeout < 0) q else @min(timeout, q);
        } else if (kill_at) |k| {
            const q: i64 = @intCast(k -| now);
            timeout = if (timeout < 0) q else @min(timeout, q);
        }
        if (c.poll(&fds, fds.len, @intCast(timeout)) < 0) {
            if (posix.errno(-1) == .INTR) continue;
            return error.PollFailed;
        }
        now = monoMs() -| t0_ms;

        if (fds[5].revents != 0) {
            var si: linux.signalfd_siginfo = undefined;
            while (c.read(sfd, @ptrCast(&si), @sizeOf(linux.signalfd_siginfo)) > 0) {
                if (si.signo == @backingInt(posix.SIG.WINCH)) if (io.pty) |master| if (pty.getWinsize(0)) |ws| {
                    pty.setWinsize(master, ws);
                    if (out) |o| try o.addResize(ws.col, ws.row, now);
                };
                if (si.signo == @backingInt(posix.SIG.HUP) or si.signo == @backingInt(posix.SIG.TERM)) hup = true;
            }
            if (status == null) {
                var st: c_int = 0;
                const r = c.waitpid(child, &st, c.W.NOHANG);
                if (r == child) {
                    status = .fromWait(st);
                    exited_at = now;
                    last_read = now;
                } else if (r < 0 and posix.errno(r) != .INTR) return error.WaitFailed;
            }
        }

        if (fds[0].revents != 0) {
            const n = c.read(0, &pend, pend.len);
            if (n > 0) {
                pend_off = 0;
                pend_len = @intCast(n);
            } else if (n == 0 or posix.errno(n) != .INTR and posix.errno(n) != .AGAIN) {
                stdin_open = false; // EOF/EIO: on a PTY the outer terminal hung up
                if (io.pty != null) hup = true;
            }
        }

        if (fds[1].revents != 0) {
            const n = c.write(input, pend[pend_off..].ptr, pend_len - pend_off);
            if (n > 0) {
                pend_off += @intCast(n);
                if (pend_off == pend_len) pend_len = 0;
            } else if (posix.errno(n) != .AGAIN and posix.errno(n) != .INTR) {
                pend_len = 0; // child side gone: typed bytes are dropped, never recorded
            }
        }
        // Piped: pass our stdin's EOF on to the child once everything read has been written.
        if (io.pty == null and !stdin_open and pend_len == 0 and input >= 0) {
            _ = c.close(input);
            input = -1;
        }

        for (0..2) |i| if (fds[2 + i].revents != 0 and hasRoom(out)) {
            const n = c.read(io.srcs[i], &buf, buf.len);
            if (n > 0) {
                const data = buf[0..@intCast(n)];
                writeAll(@intCast(1 + i), data);
                if (out) |o| try o.addOutput(data, now);
                last_read = now;
            } else if (n == 0 or posix.errno(n) != .AGAIN and posix.errno(n) != .INTR) {
                src_open[i] = false; // EOF, or EIO once every PTY slave fd is closed
            }
        };

        if (fds[4].revents & (c.POLL.IN | c.POLL.HUP | c.POLL.ERR) != 0) {
            // The agent never sends after `ok`: stray bytes are dropped, EOF or an error is a hangup.
            var junk: [64]u8 = undefined;
            const n = c.recv(sock, &junk, junk.len, linux.MSG.DONTWAIT);
            if (n == 0 or n < 0 and posix.errno(n) != .AGAIN and posix.errno(n) != .INTR) return error.RecorderDisconnected;
        }
        if (queued and fds[4].revents & c.POLL.OUT != 0) {
            const o = out.?;
            const q = o.queued();
            const n = c.send(sock, q.ptr, q.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL);
            if (n > 0) {
                o.consume(@intCast(n));
            } else if (posix.errno(n) != .AGAIN and posix.errno(n) != .INTR) return error.RecorderDisconnected;
        }

        // Non-blocking: the loop keeps draining the master until SIGCHLD reports the exit.
        if (hup and status == null and kill_at == null) {
            _ = c.kill(-child, .HUP);
            kill_at = now + kill_after_ms;
        }

        if (out) |o| try o.tick(now);
    }

    const st = status.?;
    if (out) |o| {
        try o.addEnd(st.exit, st.signal, monoMs() -| t0_ms);
        if (!flush(sock, o)) return error.RecorderDisconnected;
    }
    return st;
}

/// Sends the queue, waiting at most `flush_cap_ms`; gives up on any socket error.
/// True if everything queued was sent.
pub fn flush(sock: posix.fd_t, out: *OutBuf) bool {
    const deadline = monoMs() + flush_cap_ms;
    while (out.queued().len > 0) {
        const now = monoMs();
        if (now >= deadline) return false;
        var pfd = [1]c.pollfd{.{ .fd = sock, .events = c.POLL.OUT, .revents = 0 }};
        if (c.poll(&pfd, 1, @intCast(deadline - now)) <= 0) continue;
        const q = out.queued();
        const n = c.send(sock, q.ptr, q.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL);
        if (n > 0) {
            out.consume(@intCast(n));
        } else if (posix.errno(n) != .AGAIN and posix.errno(n) != .INTR) return false;
    }
    return true;
}

/// Best effort: the user's terminal going away must not stop the recording.
fn writeAll(fd: posix.fd_t, data: []const u8) void {
    var off: usize = 0;
    while (off < data.len) {
        const n = c.write(fd, data[off..].ptr, data.len - off);
        if (n > 0) {
            off += @intCast(n);
        } else switch (posix.errno(n)) {
            .INTR => {},
            .AGAIN => {
                var pfd = [1]c.pollfd{.{ .fd = fd, .events = c.POLL.OUT, .revents = 0 }};
                _ = c.poll(&pfd, 1, 1000);
            },
            else => return,
        }
    }
}

test "relay: exit status code" {
    try std.testing.expectEqual(@as(u8, 7), (ExitStatus{ .exit = 7, .signal = null }).code());
    try std.testing.expectEqual(@as(u8, 137), (ExitStatus{ .exit = null, .signal = 9 }).code());
}

test "relay: classifyWait covers every waitpid outcome" {
    try std.testing.expectEqual(WaitResult.reaped, classifyWait(42, .SUCCESS));
    try std.testing.expectEqual(WaitResult.alive, classifyWait(0, .SUCCESS));
    try std.testing.expectEqual(WaitResult.retry, classifyWait(-1, .INTR));
    try std.testing.expectEqual(WaitResult.reaped, classifyWait(-1, .CHILD));
    try std.testing.expectEqual(WaitResult.alive, classifyWait(-1, .INVAL));
}
