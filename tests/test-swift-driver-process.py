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


if __name__ == "__main__":
    unittest.main()
