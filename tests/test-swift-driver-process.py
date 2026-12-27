#!/usr/bin/env python3
"""Offline behavioral tests for DriverProcess pipe lifecycle in T2UWiFiMenu.swift.

Compiles the DriverProcess class in isolation (no AppKit) and runs real child
processes: split/trailing output lines flushed on EOF, EAGAIN/short-write stdin
drain, stopGracefully ordering, and synchronous termination.
Never launches the app, touches USB, or opens network interfaces.
"""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "T2UWiFiMenu.swift"

HARNESS = r'''
func expect(_ cond: Bool, _ msg: String) {
    if !cond {
        FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
        exit(1)
    }
}

func pump(timeout: TimeInterval = 6.0, _ cond: () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if cond() { return true }
        RunLoop.main.run(until: Date().addingTimeInterval(0.01))
    }
    return cond()
}

func waitNoPump(timeout: TimeInterval = 4.0, _ cond: () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if cond() { return true }
        usleep(1000)
    }
    return cond()
}

// 1. Split lines + trailing unterminated line flushed on EOF (stdout and stderr),
//    exit delivered last.
do {
    var lines: [String] = []
    var errLines: [String] = []
    var exited = false
    var exitCode: Int32 = -1
    let p = DriverProcess()
    let ok = p.start(
        executable: "/bin/sh",
        args: ["-c", "printf 'first\\nsec' 1>&2; printf 'first\\nsec'; sleep 0.2; printf 'ond\\nlast' 1>&2; printf 'ond\\nlast'; sleep 0.1; exit 7"],
        onStdoutLine: { lines.append($0) },
        onStderrLine: { errLines.append($0) },
        onExit: { code in exitCode = code; exited = true }
    )
    expect(ok, "line split: start failed")
    expect(pump { exited }, "line split: no exit")
    expect(exitCode == 7, "line split: exit code \(exitCode)")
    expect(lines == ["first", "second", "last"], "line split: lines \(lines)")
    expect(errLines == ["first", "second", "last"], "line split: stderr lines \(errLines)")
    expect(!p.isRunning, "line split: still running")
}

// 2. Stdin backpressure: payload far exceeds the pipe buffer and the child reads
//    slowly, forcing EAGAIN + write-source resumption; every byte must arrive and
//    closeStdin must drain buffered bytes before closing the pipe.
do {
    let script = "import sys,time; sys.stdout.write('ready\\n'); sys.stdout.flush(); time.sleep(0.3); d=sys.stdin.buffer.read(); sys.stdout.write('len=%d\\n' % len(d)); sys.stdout.flush()"
    var lines: [String] = []
    var exited = false
    var exitCode: Int32 = -1
    let p = DriverProcess()
    let ok = p.start(
        executable: "/usr/bin/python3",
        args: ["-u", "-c", script],
        withStdinPipe: true,
        onStdoutLine: { lines.append($0) },
        onStderrLine: { _ in },
        onExit: { code in exitCode = code; exited = true }
    )
    expect(ok, "stdin: start failed")
    expect(pump { lines.contains("ready") }, "stdin: no ready \(lines)")
    let body = String(repeating: "x", count: 512 * 1024) + "END"
    p.writeStdinLine(body)
    p.writeStdinLine("tail")
    p.closeStdin()
    expect(pump { exited }, "stdin: no exit")
    expect(exitCode == 0, "stdin: exit code \(exitCode)")
    let expected = body.utf8.count + 1 + "tail".utf8.count + 1
    expect(lines.contains("len=\(expected)"), "stdin: got \(lines) expected len=\(expected)")
}

// 3. stopGracefully ends the child via SIGINT; onExit arrives and state clears.
do {
    var exited = false
    var exitCode: Int32 = -1
    let p = DriverProcess()
    let ok = p.start(
        executable: "/bin/sleep",
        args: ["30"],
        withStdinPipe: true,
        onStdoutLine: { _ in },
        onStderrLine: { _ in },
        onExit: { code in exitCode = code; exited = true }
    )
    expect(ok, "stop: start failed")
    p.writeStdinLine("hello")
    let t0 = Date()
    p.stopGracefully()
    expect(pump(timeout: 3.0) { exited }, "stop: no exit")
    expect(Date().timeIntervalSince(t0) < 2.5, "stop: took too long")
    expect(exitCode == 128 + 2, "stop: exit code \(exitCode)")
    expect(!p.isRunning, "stop: still running")
}

// 4. terminateSynchronously kills the child and reports not running; trailing
//    output is already queued before onExit becomes runnable.
do {
    var order: [String] = []
    let p = DriverProcess()
    let ok = p.start(
        executable: "/bin/sh",
        args: ["-c", "printf 'bye-no-newline'; printf 'ready\\n' 1>&2; sleep 30"],
        withStdinPipe: true,
        onStdoutLine: { order.append("line:" + $0) },
        onStderrLine: { order.append("err:" + $0) },
        onExit: { _ in order.append("exit") }
    )
    expect(ok, "term: start failed")
    expect(pump(timeout: 2.0) { order.contains("err:ready") }, "term: child not ready \(order)")
    p.terminateSynchronously(timeoutMs: 500)
    expect(!p.isRunning, "term: still running")
    expect(pump(timeout: 2.0) { order.contains("exit") }, "term: no exit callback")
    expect(order == ["err:ready", "line:bye-no-newline", "exit"], "term: trailing output/exit ordering \(order)")
}

// 5. A rejected concurrent start must not disturb the running child.
do {
    var exited = false
    let p = DriverProcess()
    let ok = p.start(
        executable: "/bin/sleep",
        args: ["30"],
        onStdoutLine: { _ in },
        onStderrLine: { _ in },
        onExit: { _ in exited = true }
    )
    expect(ok, "busy: start failed")
    let second = p.start(
        executable: "/bin/sleep",
        args: ["30"],
        onStdoutLine: { _ in },
        onStderrLine: { _ in },
        onExit: { _ in }
    )
    expect(!second, "busy: second start unexpectedly succeeded")
    expect(p.isRunning, "busy: first child stopped")
    p.stopGracefully()
    expect(pump(timeout: 3.0) { exited }, "busy: first child did not exit")
}

// 6. Restart after exit but before the main-queue onExit callback: teardown must be
//    joined and old output/callback preserved, new process unaffected.
do {
    var lines1: [String] = []
    var lines2: [String] = []
    var exits: [Int32] = []
    let p = DriverProcess()
    expect(p.start(
        executable: "/bin/sh",
        args: ["-c", "printf 'one\\n'"],
        onStdoutLine: { lines1.append($0) },
        onStderrLine: { _ in },
        onExit: { exits.append($0) }
    ), "restart: first start failed")
    expect(waitNoPump { !p.isRunning }, "restart: first child did not exit")
    expect(p.start(
        executable: "/bin/sh",
        args: ["-c", "printf 'two\\n'; exit 4"],
        onStdoutLine: { lines2.append($0) },
        onStderrLine: { _ in },
        onExit: { exits.append($0) }
    ), "restart: second start failed")
    expect(pump { lines2.contains("two") && exits.count == 2 }, "restart: second completion missing \(lines2) \(exits)")
    expect(lines1 == ["one"], "restart: old stdout lost: \(lines1)")
    expect(exits.sorted() == [0, 4], "restart: exit codes \(exits)")
    expect(!p.isRunning, "restart: still running")
}

// 7. Old stopGracefully escalation must not fire at a later child started on the
//    same instance after the first child exited.
do {
    var exitCount = 0
    let p = DriverProcess()
    expect(p.start(
        executable: "/bin/sleep",
        args: ["30"],
        onStdoutLine: { _ in },
        onStderrLine: { _ in },
        onExit: { _ in exitCount += 1 }
    ), "escalation: first start failed")
    p.stopGracefully()
    expect(pump(timeout: 3.0) { exitCount == 1 }, "escalation: first stop failed")
    expect(p.start(
        executable: "/bin/sleep",
        args: ["30"],
        onStdoutLine: { _ in },
        onStderrLine: { _ in },
        onExit: { _ in exitCount += 1 }
    ), "escalation: second start failed")
    _ = pump(timeout: 4.3) { false }
    expect(p.isRunning && exitCount == 1, "escalation: stale SIGTERM killed new child (exitCount=\(exitCount))")
    p.stopGracefully()
    expect(pump(timeout: 3.0) { exitCount == 2 }, "escalation: second stop failed")
}

// 8. Oversized or newline-containing passphrases are rejected without blocking.
do {
    let p = DriverProcess()
    let big = String(repeating: "a", count: 70 * 1024)
    let t0 = Date()
    expect(!p.start(
        executable: "/bin/sh",
        args: ["-c", "exit 0"],
        passphrase: big,
        onStdoutLine: { _ in },
        onStderrLine: { _ in },
        onExit: { _ in }
    ), "passphrase: >64KB unexpectedly succeeded")
    expect(Date().timeIntervalSince(t0) < 0.5, "passphrase: >64KB blocked")
    expect(!p.start(
        executable: "/bin/sh",
        args: ["-c", "exit 0"],
        passphrase: String(repeating: "b", count: 256),
        onStdoutLine: { _ in },
        onStderrLine: { _ in },
        onExit: { _ in }
    ), "passphrase: 256B unexpectedly succeeded")
    expect(!p.start(
        executable: "/bin/sh",
        args: ["-c", "exit 0"],
        passphrase: "line1\nline2",
        onStdoutLine: { _ in },
        onStderrLine: { _ in },
        onExit: { _ in }
    ), "passphrase: newline unexpectedly succeeded")
}

// 9. Valid passphrase succeeds via non-blocking --passphrase-fd pipe.
do {
    let helperURL = URL(fileURLWithPath: NSTemporaryDirectory())
        .appendingPathComponent("t2u-pass-reader-\(UUID().uuidString).py")
    let helperSrc = "#!/usr/bin/python3\nimport os, sys\nassert sys.argv[1] == '--passphrase-fd'\nprint(os.read(int(sys.argv[2]), 512).decode().strip())\n"
    try! helperSrc.write(to: helperURL, atomically: true, encoding: .utf8)
    _ = chmod(helperURL.path, 0o755)
    defer { try? FileManager.default.removeItem(at: helperURL) }
    var lines: [String] = []
    var exited = false
    var exitCode: Int32 = -1
    let p = DriverProcess()
    let ok = p.start(
        executable: helperURL.path,
        args: [],
        passphrase: "correct-horse-battery",
        onStdoutLine: { lines.append($0) },
        onStderrLine: { _ in },
        onExit: { code in exitCode = code; exited = true }
    )
    expect(ok, "passphrase: valid start failed")
    expect(pump { exited }, "passphrase: no exit")
    expect(exitCode == 0 && lines == ["correct-horse-battery"], "passphrase: got \(lines) exit \(exitCode)")
}

// 10. Stdin buffer cap (1 MiB) prevents unbounded growth against a stalled reader.
do {
    let script = "import sys,time; sys.stdout.write('ready\\n'); sys.stdout.flush(); time.sleep(0.4); d=sys.stdin.buffer.read(); sys.stdout.write('len=%d\\n' % len(d)); sys.stdout.flush()"
    var lines: [String] = []
    var exited = false
    let p = DriverProcess()
    expect(p.start(
        executable: "/usr/bin/python3",
        args: ["-u", "-c", script],
        withStdinPipe: true,
        onStdoutLine: { lines.append($0) },
        onStderrLine: { _ in },
        onExit: { _ in exited = true }
    ), "stdin cap: start failed")
    expect(pump { lines.contains("ready") }, "stdin cap: no ready")
    let chunk = String(repeating: "z", count: 500_000)
    p.writeStdinLine(chunk)
    p.writeStdinLine(chunk)
    p.writeStdinLine(chunk)
    p.closeStdin()
    expect(pump { exited }, "stdin cap: no exit")
    let lenLine = lines.first(where: { $0.hasPrefix("len=") }) ?? ""
    let count = Int(lenLine.dropFirst(4)) ?? -1
    expect(count >= 500_000 && count < 1_500_000, "stdin cap: expected bounded read, got \(count)")
}

// 11. Invalid UTF-8 bytes are decoded lossily instead of dropping whole lines.
do {
    var lines: [String] = []
    var exited = false
    let p = DriverProcess()
    expect(p.start(
        executable: "/usr/bin/python3",
        args: ["-c", "import sys; sys.stdout.buffer.write(b'ok\\xffbad\\nend\\xff')"],
        onStdoutLine: { lines.append($0) },
        onStderrLine: { _ in },
        onExit: { _ in exited = true }
    ), "utf8: start failed")
    expect(pump { exited }, "utf8: no exit")
    expect(lines.count == 2 && lines[0].hasPrefix("ok") && lines[0].hasSuffix("bad") && lines[1].hasPrefix("end"), "utf8: got \(lines)")
}

// 12. stopSynchronously sends SIGINT and escalates to SIGTERM if SIGINT is ignored.
do {
    var lines: [String] = []
    var exited = false
    var exitCode: Int32 = -1
    let p = DriverProcess()
    expect(p.start(
        executable: "/bin/sh",
        args: ["-c", "trap '' INT; printf 'ready\\n'; sleep 30"],
        onStdoutLine: { lines.append($0) },
        onStderrLine: { _ in },
        onExit: { code in exitCode = code; exited = true }
    ), "sync stop: start failed")
    expect(pump(timeout: 2.0) { lines.contains("ready") }, "sync stop: child not ready")
    p.stopSynchronously(timeoutSeconds: 0.25)
    expect(!p.isRunning, "sync stop: still running")
    expect(pump(timeout: 2.0) { exited }, "sync stop: no exit callback")
    expect(exitCode == 128 + 15, "sync stop: expected SIGTERM (143), got \(exitCode)")
}

// 13. deinit terminates a still-running child when DriverProcess is released.
do {
    var childPid: pid_t = 0
    do {
        let p = DriverProcess()
        expect(p.start(
            executable: "/bin/sleep",
            args: ["30"],
            onStdoutLine: { _ in },
            onStderrLine: { _ in },
            onExit: { _ in }
        ), "deinit: start failed")
        childPid = p.pid
        expect(childPid > 0, "deinit: missing pid")
    }
    expect(waitNoPump(timeout: 2.0) { kill(childPid, 0) != 0 }, "deinit: child pid \(childPid) still alive")
}

print("PASS: swift driver process pipes")
'''


def driver_class_source(text):
    start = text.index("final class DriverProcess {")
    end = text.index("// MARK: - USB Hotplug Watcher (IOKit)")
    return text[start:end]


class TestSwiftDriverProcess(unittest.TestCase):
    def test_driver_process_pipes(self):
        snippet = driver_class_source(SRC.read_text())
        harness = (
            "import Darwin\nimport Foundation\nimport Dispatch\n"
            + snippet
            + HARNESS
        )
        with tempfile.TemporaryDirectory(prefix="t2u-driver-test-") as td:
            src_file = pathlib.Path(td) / "driver.swift"
            bin_file = pathlib.Path(td) / "driver"
            src_file.write_text(harness)
            subprocess.run(
                ["swiftc", "-warnings-as-errors", str(src_file), "-o", str(bin_file)],
                check=True,
            )
            res = subprocess.run([str(bin_file)], capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("PASS: swift driver process pipes", res.stdout)

    def test_keychain_cache_and_ssid_guards_present(self):
        text = SRC.read_text()
        self.assertIn("KeychainStore.hasSavedSecret(ssid: net.ssid)", text)
        self.assertNotIn("KeychainStore.load(ssid: net.ssid) != nil ? \" ★\"", text)
        self.assertIn("static func refreshPresence(completion:", text)
        self.assertIn("kSecReturnAttributes as String: true", text)
        self.assertIn("updatePresence(ssid: ssid, present: true)", text)
        self.assertIn("updatePresence(ssid: ssid, present: false)", text)
        self.assertIn("keychainPresenceTimer = Timer.scheduledTimer", text)
        # Menu construction must not call synchronously into the Keychain.
        menu_start = text.index("private func rebuildMenu()")
        menu_end = text.index("// MARK: - Actions")
        menu = text[menu_start:menu_end]
        self.assertNotIn("KeychainStore.load", menu)
        self.assertNotIn("SecItemCopyMatching", menu)
        # SSID '-' guards: saved profile, scanned/other join, hotspot, IBSS.
        self.assertGreaterEqual(text.count("guard !profile.ssid.hasPrefix(\"-\")"), 1)
        self.assertGreaterEqual(text.count("guard !ssid.hasPrefix(\"-\")"), 3)
        # ShareBroker cleanup must stay non-blocking for waitpid.
        cleanup = text[text.index("func cleanup() {"):text.index("// MARK: - Subprocess Runner")]
        self.assertIn("DispatchQueue.global(qos: .utility).async", cleanup)
        self.assertNotIn("waitpid(pid, &status, 0)", cleanup)
        # DriverProcess safety guards: non-blocking passphrase pipe, size cap, stdin cap, deinit, sync stop.
        driver = driver_class_source(text)
        self.assertIn("maxPassphraseUTF8Bytes = 255", driver)
        self.assertIn("maxStdinBufferBytes = 1_048_576", driver)
        self.assertIn("fcntl(secPipe[1], F_SETFL, secFlags | O_NONBLOCK)", driver)
        self.assertIn("deinit {", driver)
        self.assertIn("func stopSynchronously(", driver)
        self.assertIn("String(decoding:", driver)


if __name__ == "__main__":
    unittest.main()
