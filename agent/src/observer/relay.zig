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
    return s;
}

/// For the caller's error path: SIGHUP to the shell's process group, SIGKILL after
/// `kill_after_ms`, then reap. Nothing is recorded, so the status is not returned.
pub fn hangupAndReap(child: posix.pid_t) void {
    _ = c.kill(-child, .HUP);
    const deadline = monoMs() + kill_after_ms;
    while (true) {
        const r = c.waitpid(child, null, c.W.NOHANG);
        if (r == child or (r < 0 and posix.errno(r) != .INTR)) return;
        if (monoMs() >= deadline) {
            _ = c.kill(-child, .KILL);
            _ = c.waitpid(child, null, 0);
            return;
        }
        _ = c.poll(undefined, 0, 10);
    }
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
/// drains the master, queues `end` and flushes (best effort, <= 2 s). stdin bytes only
/// ever go to the master. Errors only while the child is alive (the caller reaps it).
pub fn run(master: posix.fd_t, child: posix.pid_t, sock: posix.fd_t, out: *OutBuf, t0_ms: u64) !ExitStatus {
    const mask = signalMask();
    const sfd = c.signalfd(-1, &mask, linux.SFD.CLOEXEC | linux.SFD.NONBLOCK);
    if (sfd < 0) return error.SignalfdFailed;
    defer _ = c.close(sfd);

    var pend: [4096]u8 = undefined; // stdin bytes not yet written to the master
    var pend_off: usize = 0;
    var pend_len: usize = 0;
    var stdin_open = true;
    var master_open = true;
    var status: ?ExitStatus = null;
    var hup = false; // outer hangup, SIGHUP or SIGTERM: hang up the shell
    var kill_at: ?u64 = null; // SIGKILL deadline once the shell has been sent SIGHUP
    var exited_at: u64 = 0;
    var last_read: u64 = 0;
    var buf: [OutBuf.flush_bytes]u8 = undefined;

    while (true) {
        var now = monoMs() -| t0_ms;
        // Not reading the master for lack of queue room is backpressure, not quiet.
        if (status != null and !out.hasRoom()) last_read = now;
        if (status == null) if (kill_at) |k| if (now >= k) {
            _ = c.kill(-child, .KILL); // it ignored SIGHUP
            kill_at = now + kill_after_ms; // stays set so SIGHUP is never re-sent
        };
        if (status != null and (!master_open or now >= last_read + quiet_ms or now >= exited_at + drain_cap_ms)) break;

        const want_master = master_open and (out.hasRoom() or pend_len > 0);
        var fds = [4]c.pollfd{
            .{ .fd = if (stdin_open and pend_len == 0 and status == null) 0 else -1, .events = c.POLL.IN, .revents = 0 },
            .{ .fd = if (want_master) master else -1, .events = @as(i16, if (out.hasRoom()) c.POLL.IN else 0) | @as(i16, if (pend_len > 0) c.POLL.OUT else 0), .revents = 0 },
            .{ .fd = if (out.queued().len > 0) sock else -1, .events = c.POLL.OUT, .revents = 0 },
            .{ .fd = sfd, .events = c.POLL.IN, .revents = 0 },
        };
        var timeout: i64 = -1;
        if (out.nextDeadlineMs()) |d| timeout = @intCast(d -| now);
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

        if (fds[3].revents != 0) {
            var si: linux.signalfd_siginfo = undefined;
            while (c.read(sfd, @ptrCast(&si), @sizeOf(linux.signalfd_siginfo)) > 0) {
                if (si.signo == @backingInt(posix.SIG.WINCH)) if (pty.getWinsize(0)) |ws| {
                    pty.setWinsize(master, ws);
                    try out.addResize(ws.col, ws.row, now);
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
                stdin_open = false; // outer terminal hung up (EOF/EIO)
                hup = true;
            }
        }

        if (fds[1].revents & c.POLL.OUT != 0 or (pend_len > 0 and fds[1].revents & (c.POLL.HUP | c.POLL.ERR) != 0)) {
            const n = c.write(master, pend[pend_off..].ptr, pend_len - pend_off);
            if (n > 0) {
                pend_off += @intCast(n);
                if (pend_off == pend_len) pend_len = 0;
            } else if (posix.errno(n) != .AGAIN and posix.errno(n) != .INTR) {
                pend_len = 0; // master gone: typed bytes are dropped, never recorded
            }
        }

        if (fds[1].revents & (c.POLL.IN | c.POLL.HUP | c.POLL.ERR) != 0 and out.hasRoom()) {
            const n = c.read(master, &buf, buf.len);
            if (n > 0) {
                const data = buf[0..@intCast(n)];
                writeStdout(data);
                try out.addOutput(data, now);
                last_read = now;
            } else if (n == 0 or posix.errno(n) != .AGAIN and posix.errno(n) != .INTR) {
                master_open = false; // EIO: every slave fd is closed
            }
        }

        if (fds[2].revents != 0) {
            const q = out.queued();
            const n = c.send(sock, q.ptr, q.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL);
            if (n > 0) {
                out.consume(@intCast(n));
            } else if (posix.errno(n) != .AGAIN and posix.errno(n) != .INTR) {
                if (status == null) return error.RecorderDisconnected;
                break;
            }
        }

        // Non-blocking: the loop keeps draining the master until SIGCHLD reports the exit.
        if (hup and status == null and kill_at == null) {
            _ = c.kill(-child, .HUP);
            kill_at = now + kill_after_ms;
        }

        try out.tick(now);
    }

    const st = status.?;
    try out.addEnd(st.exit, st.signal, monoMs() -| t0_ms);
    flush(sock, out);
    return st;
}

/// Sends the queue, waiting at most `flush_cap_ms`; gives up on any socket error.
fn flush(sock: posix.fd_t, out: *OutBuf) void {
    const deadline = monoMs() + flush_cap_ms;
    while (out.queued().len > 0) {
        const now = monoMs();
        if (now >= deadline) return;
        var pfd = [1]c.pollfd{.{ .fd = sock, .events = c.POLL.OUT, .revents = 0 }};
        if (c.poll(&pfd, 1, @intCast(deadline - now)) <= 0) continue;
        const q = out.queued();
        const n = c.send(sock, q.ptr, q.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL);
        if (n > 0) {
            out.consume(@intCast(n));
        } else if (posix.errno(n) != .AGAIN and posix.errno(n) != .INTR) return;
    }
}

/// Best effort: the user's terminal going away must not stop the recording.
fn writeStdout(data: []const u8) void {
    var off: usize = 0;
    while (off < data.len) {
        const n = c.write(1, data[off..].ptr, data.len - off);
        if (n > 0) {
            off += @intCast(n);
        } else switch (posix.errno(n)) {
            .INTR => {},
            .AGAIN => {
                var pfd = [1]c.pollfd{.{ .fd = 1, .events = c.POLL.OUT, .revents = 0 }};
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
