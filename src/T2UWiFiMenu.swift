// Native macOS menu bar controller for TP-Link Archer T2U Plus (RTL8811AU).
// Build via `make app` -> `build/T2U Wi-Fi.app`.
// Install via `scripts/install-macos.sh` -> `/Applications/T2U Wi-Fi.app` +
// root-owned passwordless helpers + Login/USB-hotplug LaunchAgent.
// Zero third-party dependencies: AppKit + IOKit + Security + XPC + posix_spawn.

import AppKit
import Darwin
import Foundation
import IOKit
import IOKit.usb
import Security
import XPC

private let kT2UVendorID: Int = 0x2357
private let kT2UProductID: Int = 0x0120
private let kKeychainService = "t2u-wifi"
private let kBundleID = "com.rtl8821au.t2uwifi"
private let kInstalledHelperDir = "/Library/Application Support/T2UWiFi"
private let kInstalledTunnelHelper = "/Library/Application Support/T2UWiFi/t2u-tunnel"
private let kInstalledShareLauncher = "/Library/Application Support/T2UWiFi/t2u-share-launcher"

// MARK: - Pure PHY/Rate Helpers (tested offline by tests/test-swift-parse.py)

func decodeRateLabel(code: Int, sgi: Bool) -> String {
    if code < 0 { return "Starting" }
    let base: String
    switch code {
    case 0...3:
        let mbps = ["1", "2", "5.5", "11"][code]
        base = "\(mbps) Mb/s"
    case 4...11:
        let mbps = [6, 9, 12, 18, 24, 36, 48, 54][code - 4]
        base = "\(mbps) Mb/s"
    case 12...19:
        base = "MCS\(code - 12)"
    case 44...53:
        base = "VHT MCS\(code - 44)"
    default:
        base = "Rate \(code)"
    }
    return (sgi && code >= 12) ? base + " SGI" : base
}

func rssiDbmFromRaw(_ raw: Int) -> Int? {
    // t2u reports rssiAverage>>10 = 100 + signalDbm (1..96), or -1 when invalid.
    guard raw >= 1 && raw <= 96 else { return nil }
    return raw - 100
}

func formatSignalDbm(_ dbm: Int) -> String {
    return dbm < 0 ? "−\(abs(dbm))" : "\(dbm)"
}

func staPmfArgs(preferRequired: Bool, isOpen: Bool, isWpa3: Bool) -> [String] {
    guard preferRequired, !isOpen, !isWpa3 else { return [] }
    return ["--pmf", "required"]
}

func apPmfArgs(selection: String, isOpen: Bool, isWpa3: Bool) -> [String] {
    guard !isOpen, !isWpa3, selection == "optional" || selection == "required" else { return [] }
    return ["--pmf", selection]
}

// MARK: - Secure Keychain Storage

enum KeychainStore {
    static func load(ssid: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: kKeychainService,
            kSecAttrAccount as String: ssid,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func save(ssid: String, secret: String) -> Bool {
        guard let data = secret.data(using: .utf8) else { return false }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: kKeychainService,
            kSecAttrAccount as String: ssid,
        ]
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        if SecItemUpdate(query as CFDictionary, attrs as CFDictionary) == errSecSuccess { return true }
        var addQuery = query
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
    }

    static func delete(ssid: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: kKeychainService,
            kSecAttrAccount as String: ssid,
        ]
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}

// MARK: - Persisted User Preferences & Saved Network Profile

struct SavedNetwork: Codable, Equatable {
    let ssid: String
    let channel: Int
    let security: String
    let bssid: String?
}

enum Prefs {
    private static let d = UserDefaults.standard

    static var autoConnect: Bool {
        get { d.object(forKey: "autoConnect") == nil ? true : d.bool(forKey: "autoConnect") }
        set { d.set(newValue, forKey: "autoConnect") }
    }
    static var defaultRoute: Bool {
        get { d.bool(forKey: "defaultRoute") }
        set { d.set(newValue, forKey: "defaultRoute") }
    }
    static var autoDns: Bool {
        get { d.object(forKey: "autoDns") == nil ? true : d.bool(forKey: "autoDns") }
        set { d.set(newValue, forKey: "autoDns") }
    }
    static var hwCrypto: Bool {
        get { d.object(forKey: "hwCrypto") == nil ? true : d.bool(forKey: "hwCrypto") }
        set { d.set(newValue, forKey: "hwCrypto") }
    }
    static var randomMac: Bool {
        get { d.bool(forKey: "randomMac") }
        set { d.set(newValue, forKey: "randomMac") }
    }
    static var preferPmf: Bool {
        get { d.bool(forKey: "preferPmf") }
        set { d.set(newValue, forKey: "preferPmf") }
    }
    static var lastNetwork: SavedNetwork? {
        get {
            guard let data = d.data(forKey: "lastNetwork") else { return nil }
            return try? JSONDecoder().decode(SavedNetwork.self, from: data)
        }
        set {
            if let v = newValue, let data = try? JSONEncoder().encode(v) {
                d.set(data, forKey: "lastNetwork")
            } else {
                d.removeObject(forKey: "lastNetwork")
            }
        }
    }
}

// MARK: - Passwordless Root Helper Check & vmnet NAT Share Broker Session

func installedHelpersReady() -> Bool {
    var dirSt = stat()
    var tunSt = stat()
    var shrSt = stat()
    guard stat(kInstalledHelperDir, &dirSt) == 0,
          (dirSt.st_mode & S_IFMT) == S_IFDIR, dirSt.st_uid == 0, (dirSt.st_mode & 0o022) == 0,
          lstat(kInstalledTunnelHelper, &tunSt) == 0,
          (tunSt.st_mode & S_IFMT) == S_IFREG, tunSt.st_uid == 0, (tunSt.st_mode & 0o022) == 0,
          access(kInstalledTunnelHelper, X_OK) == 0,
          lstat(kInstalledShareLauncher, &shrSt) == 0,
          (shrSt.st_mode & S_IFMT) == S_IFREG, shrSt.st_uid == 0, (shrSt.st_mode & 0o022) == 0,
          access(kInstalledShareLauncher, X_OK) == 0
    else { return false }
    return true
}

/// Manages a passwordless root `t2u-share-launcher` process and hands the authenticated
/// root control socket FD to `t2u ap-share-test`.
final class ShareBrokerSession {
    private var tempDir: String?
    private var sockPath: String?
    private var helperPid: pid_t = 0
    private(set) var controlFd: Int32 = -1

    deinit { cleanup() }

    func start() -> Result<Int32, Error> {
        var tmpl = Array("/tmp/t2u-share.XXXXXX".utf8CString)
        guard let dirPtr = mkdtemp(&tmpl) else {
            return .failure(NSError(domain: "T2UShare", code: 1, userInfo: [NSLocalizedDescriptionKey: "mkdtemp failed"]))
        }
        let dir = String(cString: dirPtr)
        let path = dir + "/control"
        tempDir = dir
        sockPath = path

        let listener = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listener >= 0 else {
            cleanup()
            return .failure(NSError(domain: "T2UShare", code: 2, userInfo: [NSLocalizedDescriptionKey: "socket() failed"]))
        }
        defer { close(listener) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count < maxLen else {
            cleanup()
            return .failure(NSError(domain: "T2UShare", code: 3, userInfo: [NSLocalizedDescriptionKey: "socket path too long"]))
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for i in 0..<pathBytes.count { raw[i] = pathBytes[i] }
            raw[pathBytes.count] = 0
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let prevUmask = umask(0o077)
        let bindRc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(listener, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        umask(prevUmask)
        guard bindRc == 0, listen(listener, 1) == 0 else {
            cleanup()
            return .failure(NSError(domain: "T2UShare", code: 4, userInfo: [NSLocalizedDescriptionKey: "bind/listen failed"]))
        }

        // Spawn passwordless root launcher: /usr/bin/sudo -n /Library/Application Support/T2UWiFi/t2u-share-launcher <path>
        let argvStrings = ["/usr/bin/sudo", "-n", kInstalledShareLauncher, path]
        let cArgs = argvStrings.map { strdup($0) } + [nil]
        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))
        var pid: pid_t = 0
        let spawnRc = posix_spawn(&pid, "/usr/bin/sudo", &actions, &attr, cArgs, environ)
        for p in cArgs where p != nil { free(p) }
        posix_spawn_file_actions_destroy(&actions)
        posix_spawnattr_destroy(&attr)
        guard spawnRc == 0 else {
            cleanup()
            return .failure(NSError(domain: "T2UShare", code: 5, userInfo: [NSLocalizedDescriptionKey: "posix_spawn sudo failed"]))
        }
        helperPid = pid

        // Poll listener up to 10s for root helper connection
        var peerFd: Int32 = -1
        for _ in 0..<200 {
            var pfd = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
            let pr = poll(&pfd, 1, 50)
            if pr > 0 && (pfd.revents & Int16(POLLIN)) != 0 {
                peerFd = accept(listener, nil, nil)
                break
            }
            var status: Int32 = 0
            if waitpid(pid, &status, WNOHANG) == pid {
                helperPid = 0
                break
            }
        }
        guard peerFd >= 0 else {
            cleanup()
            return .failure(NSError(domain: "T2UShare", code: 6, userInfo: [
                NSLocalizedDescriptionKey: "Root sharing helper did not connect. Re-run scripts/install-macos.sh to configure passwordless helpers."
            ]))
        }

        // Verify peer is root and consume the '4' (protocol v4/v5) greeting byte
        var euid: uid_t = 99999
        var egid: gid_t = 99999
        var tv = timeval(tv_sec: 5, tv_usec: 0)
        _ = setsockopt(peerFd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var greeting: UInt8 = 0
        let n = Darwin.read(peerFd, &greeting, 1)
        guard getpeereid(peerFd, &euid, &egid) == 0, euid == 0, n == 1, greeting == 0x34 else {
            close(peerFd)
            cleanup()
            return .failure(NSError(domain: "T2UShare", code: 7, userInfo: [NSLocalizedDescriptionKey: "Invalid sharing helper handshake"]))
        }
        controlFd = peerFd
        return .success(peerFd)
    }

    func closeControlInParent() {
        if controlFd >= 0 {
            close(controlFd)
            controlFd = -1
        }
    }

    func cleanup() {
        closeControlInParent()
        if helperPid > 0 {
            let pid = helperPid
            helperPid = 0
            DispatchQueue.global(qos: .utility).async {
                // Give helper 3s to exit naturally after control socket closes, then SIGTERM
                for _ in 0..<30 {
                    var status: Int32 = 0
                    if waitpid(pid, &status, WNOHANG) == pid { return }
                    usleep(100_000)
                }
                kill(pid, SIGTERM)
                var status: Int32 = 0
                _ = waitpid(pid, &status, 0)
            }
        }
        if let p = sockPath { unlink(p); sockPath = nil }
        if let d = tempDir { rmdir(d); tempDir = nil }
    }
}

// MARK: - Subprocess Runner with Explicit FD Inheritance (posix_spawn)

final class DriverProcess {
    private(set) var pid: pid_t = 0
    private var stdoutSource: DispatchSourceRead?
    private var stderrSource: DispatchSourceRead?
    private var stdoutBuf = Data()
    private var stderrBuf = Data()
    private var running = false
    private let lock = NSLock()

    var isRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return running
    }

    func start(
        executable: String,
        args: [String],
        passphrase: String? = nil,
        extraInheritFd: Int32? = nil,
        onStdoutLine: @escaping (String) -> Void,
        onStderrLine: @escaping (String) -> Void,
        onExit: @escaping (Int32) -> Void
    ) -> Bool {
        var outPipe: [Int32] = [-1, -1]
        var errPipe: [Int32] = [-1, -1]
        guard pipe(&outPipe) == 0 else { return false }
        guard pipe(&errPipe) == 0 else {
            close(outPipe[0]); close(outPipe[1])
            return false
        }

        var secPipe: [Int32] = [-1, -1]
        var fullArgs = [executable] + args
        if let secret = passphrase {
            guard pipe(&secPipe) == 0 else {
                close(outPipe[0]); close(outPipe[1])
                close(errPipe[0]); close(errPipe[1])
                return false
            }
            var payload = Array((secret + "\n").utf8)
            payload.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    _ = Darwin.write(secPipe[1], base, raw.count)
                }
            }
            for i in payload.indices { payload[i] = 0 }
            close(secPipe[1])
            secPipe[1] = -1
            fullArgs.insert("--passphrase-fd", at: 1)
            fullArgs.insert(String(secPipe[0]), at: 2)
        }

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&actions, errPipe[1], STDERR_FILENO)
        if secPipe[0] >= 0 {
            posix_spawn_file_actions_addinherit_np(&actions, secPipe[0])
        }
        if let extraFd = extraInheritFd, extraFd >= 3 {
            posix_spawn_file_actions_addinherit_np(&actions, extraFd)
        }

        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)
        let flags: Int16 = Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)
        posix_spawnattr_setflags(&attr, flags)

        let cArgs = fullArgs.map { strdup($0) } + [nil]
        defer {
            for ptr in cArgs where ptr != nil { free(ptr) }
            posix_spawn_file_actions_destroy(&actions)
            posix_spawnattr_destroy(&attr)
        }

        var childPid: pid_t = 0
        let rc = posix_spawn(&childPid, executable, &actions, &attr, cArgs, environ)
        close(outPipe[1])
        close(errPipe[1])
        if secPipe[0] >= 0 { close(secPipe[0]) }

        guard rc == 0 else {
            close(outPipe[0])
            close(errPipe[0])
            return false
        }

        lock.lock()
        pid = childPid
        running = true
        lock.unlock()

        _ = fcntl(outPipe[0], F_SETFL, O_NONBLOCK)
        _ = fcntl(errPipe[0], F_SETFL, O_NONBLOCK)

        let queue = DispatchQueue(label: "com.rtl8821au.t2u.io")
        let outSrc = DispatchSource.makeReadSource(fileDescriptor: outPipe[0], queue: queue)
        outSrc.setEventHandler { [weak self] in
            self?.drainFD(outPipe[0], isStdout: true, handler: onStdoutLine)
        }
        outSrc.setCancelHandler { close(outPipe[0]) }
        stdoutSource = outSrc
        outSrc.resume()

        let errSrc = DispatchSource.makeReadSource(fileDescriptor: errPipe[0], queue: queue)
        errSrc.setEventHandler { [weak self] in
            self?.drainFD(errPipe[0], isStdout: false, handler: onStderrLine)
        }
        errSrc.setCancelHandler { close(errPipe[0]) }
        stderrSource = errSrc
        errSrc.resume()

        DispatchQueue.global(qos: .utility).async { [weak self] in
            var status: Int32 = 0
            while waitpid(childPid, &status, 0) < 0 && errno == EINTR {}
            let exitCode: Int32 = (status & 0x7f) == 0 ? ((status >> 8) & 0xff) : (128 + (status & 0x7f))
            queue.async {
                self?.stdoutSource?.cancel()
                self?.stderrSource?.cancel()
                self?.stdoutSource = nil
                self?.stderrSource = nil
                self?.lock.lock()
                self?.running = false
                self?.pid = 0
                self?.lock.unlock()
                DispatchQueue.main.async { onExit(exitCode) }
            }
        }
        return true
    }

    private func drainFD(_ fd: Int32, isStdout: Bool, handler: @escaping (String) -> Void) {
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &chunk, chunk.count)
            if n > 0 {
                if isStdout {
                    stdoutBuf.append(contentsOf: chunk[0..<n])
                    emitLines(&stdoutBuf, handler: handler)
                } else {
                    stderrBuf.append(contentsOf: chunk[0..<n])
                    emitLines(&stderrBuf, handler: handler)
                }
            } else {
                break
            }
        }
    }

    private func emitLines(_ buf: inout Data, handler: @escaping (String) -> Void) {
        while let nl = buf.firstIndex(of: 0x0a) {
            let lineData = buf.subdata(in: buf.startIndex..<nl)
            buf.removeSubrange(buf.startIndex...nl)
            if let line = String(data: lineData, encoding: .utf8) {
                DispatchQueue.main.async { handler(line) }
            }
        }
    }

    func stopGracefully() {
        lock.lock()
        let target = pid
        let active = running
        lock.unlock()
        guard active, target > 0 else { return }
        kill(target, SIGINT)
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 4.0) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let stillSame = self.running && self.pid == target
            self.lock.unlock()
            if stillSame { kill(target, SIGTERM) }
        }
    }
}

// MARK: - USB Hotplug Watcher (IOKit)

final class UsbWatcher {
    private var notifyPort: IONotificationPortRef?
    private var addedIter: io_iterator_t = 0
    private var removedIter: io_iterator_t = 0
    private let onChange: (Bool) -> Void

    init(onChange: @escaping (Bool) -> Void) {
        self.onChange = onChange
        start()
    }

    deinit {
        if addedIter != 0 { IOObjectRelease(addedIter) }
        if removedIter != 0 { IOObjectRelease(removedIter) }
        if let port = notifyPort { IONotificationPortDestroy(port) }
    }

    func checkConnectedNow() -> Bool {
        guard let matching = makeMatchingDict() else { return false }
        var iter: io_iterator_t = 0
        guard IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iter) == KERN_SUCCESS else {
            return false
        }
        defer { IOObjectRelease(iter) }
        let service = IOIteratorNext(iter)
        if service != 0 {
            IOObjectRelease(service)
            return true
        }
        return false
    }

    private func makeMatchingDict() -> CFMutableDictionary? {
        guard let dict = IOServiceMatching(kIOUSBDeviceClassName) as NSMutableDictionary? else {
            return nil
        }
        dict[kUSBVendorID] = NSNumber(value: kT2UVendorID)
        dict[kUSBProductID] = NSNumber(value: kT2UProductID)
        return dict as CFMutableDictionary
    }

    private func start() {
        guard let port = IONotificationPortCreate(kIOMainPortDefault) else { return }
        notifyPort = port
        CFRunLoopAddSource(CFRunLoopGetMain(), IONotificationPortGetRunLoopSource(port).takeUnretainedValue(), .defaultMode)

        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        let callback: IOServiceMatchingCallback = { refcon, iterator in
            guard let refcon else { return }
            let watcher = Unmanaged<UsbWatcher>.fromOpaque(refcon).takeUnretainedValue()
            while true {
                let svc = IOIteratorNext(iterator)
                if svc == 0 { break }
                IOObjectRelease(svc)
            }
            watcher.onChange(watcher.checkConnectedNow())
        }

        if let matchAdd = makeMatchingDict() {
            IOServiceAddMatchingNotification(port, kIOFirstMatchNotification, matchAdd, callback, selfPtr, &addedIter)
            while true {
                let svc = IOIteratorNext(addedIter)
                if svc == 0 { break }
                IOObjectRelease(svc)
            }
        }
        if let matchRem = makeMatchingDict() {
            IOServiceAddMatchingNotification(port, kIOTerminatedNotification, matchRem, callback, selfPtr, &removedIter)
            while true {
                let svc = IOIteratorNext(removedIter)
                if svc == 0 { break }
                IOObjectRelease(svc)
            }
        }
        onChange(checkConnectedNow())
    }
}

// MARK: - Domain Models

struct ScannedNetwork {
    let ssid: String
    let bssid: String
    let channel: Int
    let rssi: Int
    let security: String
}

enum AdapterMode {
    case idle
    case scanning
    case connected(ssid: String, channel: Int)
    case hotspot(ssid: String, channel: Int, width: String, shared: Bool)
    case monitor(channel: String, width: String)
    case ibss(ssid: String, channel: Int)
    case p2p(label: String)
}

// MARK: - Activity Log Window

final class LogWindowController: NSWindowController {
    private let textView = NSTextView()

    init() {
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 740, height: 440),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        win.title = "T2U Wi-Fi Activity Log"
        win.isReleasedWhenClosed = false
        super.init(window: win)

        let scroll = NSScrollView(frame: win.contentView!.bounds)
        scroll.autoresizingMask = [.width, .height]
        scroll.hasVerticalScroller = true

        textView.isEditable = false
        textView.isSelectable = true
        textView.font = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
        textView.autoresizingMask = [.width]
        scroll.documentView = textView
        win.contentView?.addSubview(scroll)
    }

    required init?(coder: NSCoder) { fatalError("unused") }

    func append(_ line: String) {
        let stamp = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        let entry = "[\(stamp)] \(line)\n"
        textView.textStorage?.append(NSAttributedString(
            string: entry,
            attributes: [
                .font: NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular),
                .foregroundColor: NSColor.labelColor,
            ]
        ))
        textView.scrollToEndOfDocument(nil)
    }
}

// MARK: - Main App Delegate

@MainActor
final class T2UAppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private var usbWatcher: UsbWatcher?
    private let logWindow = LogWindowController()
    private var activeProcess: DriverProcess?
    private var shareBroker: ShareBrokerSession?

    private var adapterPresent = false
    private var userStoppedSession = false
    private var mode: AdapterMode = .idle
    private var networks: [ScannedNetwork] = []
    private var p2pPeers: [String] = []

    // Live telemetry from NDJSON
    private var liveIfName = ""
    private var liveIpv4 = ""
    private var liveRssi: Int?
    private var liveRate = ""
    private var liveWidth: Int?
    private var liveIgi: Int?
    private var liveFa: Int?
    private var liveThermal: Int?
    private var liveNeighborBssids: Set<String> = []
    private var lastBtmInfo = ""
    private var apClients = 0
    private weak var hotspotPmfPopup: NSPopUpButton?

    // Resource resolution: prefer bundled Resources inside T2U Wi-Fi.app, fall back to repo checkout.
    private lazy var repoRoot: URL = {
        if let env = ProcessInfo.processInfo.environment["T2U_REPO_ROOT"], !env.isEmpty {
            return URL(fileURLWithPath: env)
        }
        let bundleDir = Bundle.main.bundleURL
        let candidate = bundleDir.deletingLastPathComponent().deletingLastPathComponent()
        if FileManager.default.fileExists(atPath: candidate.appendingPathComponent("build/t2u").path) {
            return candidate
        }
        return URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
    }()

    private var driverBin: String {
        if let res = Bundle.main.resourceURL?.appendingPathComponent("t2u").path,
           FileManager.default.isExecutableFile(atPath: res) {
            return res
        }
        return repoRoot.appendingPathComponent("build/t2u").path
    }

    private var firmwarePath: String {
        if let res = Bundle.main.resourceURL?.appendingPathComponent("rtw8821a_fw.bin").path,
           FileManager.default.fileExists(atPath: res) {
            return res
        }
        return repoRoot.appendingPathComponent("references/rtw88/firmware/rtw8821a_fw.bin").path
    }

    private var extcapPath: String {
        if let res = Bundle.main.resourceURL?.appendingPathComponent("t2u-extcap.py").path,
           FileManager.default.fileExists(atPath: res) {
            return res
        }
        return repoRoot.appendingPathComponent("scripts/t2u-extcap.py").path
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Consume launchd com.apple.iokit.matching USB attach events cleanly so launchd
        // auto-starts the app on plug-in without respawning in a loop.
        xpc_set_event_stream_handler("com.apple.iokit.matching", DispatchQueue.main) { [weak self] _ in
            self?.logWindow.append("launchd USB attach trigger received (2357:0120)")
        }

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        updateStatusIcon()
        rebuildMenu()

        usbWatcher = UsbWatcher { [weak self] present in
            Task { @MainActor in
                guard let self else { return }
                let wasPresent = self.adapterPresent
                self.adapterPresent = present
                if wasPresent != present {
                    self.logWindow.append(present ? "USB adapter attached (2357:0120)" : "USB adapter detached")
                    if !present {
                        self.userStoppedSession = false
                        self.activeProcess?.stopGracefully()
                        self.shareBroker?.cleanup()
                        self.shareBroker = nil
                        self.resetLiveState()
                    } else {
                        self.userStoppedSession = false
                        self.scheduleAutoConnectIfEligible()
                    }
                }
                self.updateStatusIcon()
                self.rebuildMenu()
            }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        activeProcess?.stopGracefully()
        shareBroker?.cleanup()
        shareBroker = nil
    }

    private func scheduleAutoConnectIfEligible() {
        guard Prefs.autoConnect,
              let saved = Prefs.lastNetwork,
              activeProcess?.isRunning != true,
              !userStoppedSession else { return }
        let isOpen = saved.security.lowercased() == "open"
        let secret = isOpen ? nil : KeychainStore.load(ssid: saved.ssid)
        guard isOpen || secret != nil else { return }

        logWindow.append("Auto-connecting to saved network “\(saved.ssid)” (ch \(saved.channel)) in 0.8s…")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { [weak self] in
            guard let self, self.adapterPresent, self.activeProcess?.isRunning != true,
                  !self.userStoppedSession, Prefs.autoConnect else { return }
            self.connectToNetwork(
                ssid: saved.ssid,
                channel: saved.channel,
                security: saved.security,
                bssid: saved.bssid,
                explicitPassphrase: secret,
                interactive: false
            )
        }
    }

    private func resetLiveState() {
        mode = .idle
        liveIfName = ""
        liveIpv4 = ""
        liveRssi = nil
        liveRate = ""
        liveWidth = nil
        liveIgi = nil
        liveFa = nil
        liveThermal = nil
        liveNeighborBssids.removeAll()
        lastBtmInfo = ""
        apClients = 0
    }

    private func updateStatusIcon() {
        let symbolName: String
        if !adapterPresent {
            symbolName = "wifi.slash"
        } else {
            switch mode {
            case .idle: symbolName = "wifi"
            case .scanning, .ibss, .p2p: symbolName = "antenna.radiowaves.left.and.right"
            case .connected: symbolName = "wifi"
            case .hotspot: symbolName = "personalhotspot"
            case .monitor: symbolName = "waveform.path.ecg"
            }
        }
        if let btn = statusItem.button {
            let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: "T2U Wi-Fi")
            img?.isTemplate = true
            btn.image = img
            btn.title = ""
            switch mode {
            case .connected(_, _): btn.title = liveRssi != nil ? " \(formatSignalDbm(liveRssi!))dBm" : " STA"
            case .hotspot(_, _, let w, let shared): btn.title = shared ? " NAT \(w)" : " AP \(w)"
            case .monitor(let ch, _): btn.title = " MON \(ch)"
            default: break
            }
            let detail = liveStatusSummary()
            btn.toolTip = detail.isEmpty ? "T2U Wi-Fi" : detail
        }
    }

    // MARK: - Menu Construction

    private func rebuildMenu() {
        let menu = NSMenu()
        menu.autoenablesItems = false

        let hwTitle = adapterPresent
            ? "TP-Link T2U Plus (RTL8811AU) — Ready"
            : "TP-Link T2U Plus — Plug In Adapter"
        let header = NSMenuItem(title: hwTitle, action: nil, keyEquivalent: "")
        header.isEnabled = false
        menu.addItem(header)

        let permLine = installedHelpersReady()
            ? "Permissions: Full (Passwordless utun + vmnet NAT)"
            : "Permissions: Standard (Password prompt for utun/NAT)"
        let permItem = NSMenuItem(title: permLine, action: nil, keyEquivalent: "")
        permItem.isEnabled = false
        menu.addItem(permItem)

        let detail = liveStatusSummary()
        if !detail.isEmpty {
            let info = NSMenuItem(title: detail, action: nil, keyEquivalent: "")
            info.isEnabled = false
            menu.addItem(info)
        }
        if !liveNeighborBssids.isEmpty || !lastBtmInfo.isEmpty {
            var kvrParts: [String] = []
            if !liveNeighborBssids.isEmpty { kvrParts.append("11k neighbors: \(liveNeighborBssids.count)") }
            if !lastBtmInfo.isEmpty { kvrParts.append("11v BTM \(lastBtmInfo)") }
            let kvrItem = NSMenuItem(title: kvrParts.joined(separator: " • "), action: nil, keyEquivalent: "")
            kvrItem.isEnabled = false
            menu.addItem(kvrItem)
        }

        if activeProcess?.isRunning == true {
            let stopItem = NSMenuItem(title: "Stop Active Session", action: #selector(actionStop), keyEquivalent: ".")
            stopItem.target = self
            menu.addItem(stopItem)
        }

        menu.addItem(.separator())

        // Quick-connect saved network when idle
        if let saved = Prefs.lastNetwork, adapterPresent, activeProcess?.isRunning != true {
            let quick = NSMenuItem(
                title: "Connect to “\(saved.ssid)” (ch \(saved.channel))",
                action: #selector(actionReconnectSaved),
                keyEquivalent: "k"
            )
            quick.target = self
            menu.addItem(quick)
        }

        // Station / Scan
        let scanItem = NSMenuItem(title: "Scan Wi-Fi Networks", action: #selector(actionScan), keyEquivalent: "r")
        scanItem.target = self
        scanItem.isEnabled = adapterPresent && (activeProcess?.isRunning != true)
        menu.addItem(scanItem)

        if !networks.isEmpty {
            for net in networks.prefix(15) {
                let band = net.channel <= 14 ? "2.4G" : "5G"
                let saved = KeychainStore.load(ssid: net.ssid) != nil ? " ★" : ""
                let title = "\(net.ssid)\(saved)  [\(net.security) • \(band) ch \(net.channel) • \(net.rssi) dBm]"
                let item = NSMenuItem(title: title, action: #selector(actionJoinScanned(_:)), keyEquivalent: "")
                item.target = self
                item.representedObject = net
                item.isEnabled = adapterPresent && (activeProcess?.isRunning != true)
                menu.addItem(item)
            }
        }

        let joinOther = NSMenuItem(title: "Join Other Network…", action: #selector(actionJoinOther), keyEquivalent: "j")
        joinOther.target = self
        joinOther.isEnabled = adapterPresent && (activeProcess?.isRunning != true)
        menu.addItem(joinOther)

        // Connection Options Submenu
        let optItem = NSMenuItem(title: "Connection Options", action: nil, keyEquivalent: "")
        let optMenu = NSMenu()
        let autoTitle = Prefs.lastNetwork != nil
            ? "Auto-Connect on Plug-in (“\(Prefs.lastNetwork!.ssid)”)"
            : "Auto-Connect on Plug-in"
        optMenu.addItem(makeToggle(autoTitle, state: Prefs.autoConnect, action: #selector(toggleAutoConnect)))
        optMenu.addItem(.separator())
        optMenu.addItem(makeToggle("Set as Default Route", state: Prefs.defaultRoute, action: #selector(toggleDefaultRoute)))
        optMenu.addItem(makeToggle("Auto-Configure macOS DNS", state: Prefs.autoDns, action: #selector(toggleAutoDns)))
        optMenu.addItem(makeToggle("Hardware AES Crypto Offload", state: Prefs.hwCrypto, action: #selector(toggleHwCrypto)))
        optMenu.addItem(makeToggle("Randomize MAC Address", state: Prefs.randomMac, action: #selector(toggleRandomMac)))
        optMenu.addItem(makeToggle("Prefer PMF (802.11w)", state: Prefs.preferPmf, action: #selector(togglePreferPmf)))
        optMenu.addItem(.separator())
        if Prefs.lastNetwork != nil {
            let clearAuto = NSMenuItem(title: "Clear Auto-Connect Network", action: #selector(actionClearAutoConnect), keyEquivalent: "")
            clearAuto.target = self
            optMenu.addItem(clearAuto)
        }
        let forget = NSMenuItem(title: "Forget Saved Keychain Password…", action: #selector(actionForgetPassword), keyEquivalent: "")
        forget.target = self
        optMenu.addItem(forget)
        optItem.submenu = optMenu
        menu.addItem(optItem)

        menu.addItem(.separator())

        // Hotspot Submenu
        let apItem = NSMenuItem(title: "Hotspot / Access Point", action: nil, keyEquivalent: "")
        let apMenu = NSMenu()
        apMenu.autoenablesItems = false
        let startShare = NSMenuItem(title: "Start Internet-Sharing Hotspot (vmnet NAT)…", action: #selector(actionStartSharedHotspot), keyEquivalent: "s")
        startShare.target = self
        startShare.isEnabled = adapterPresent && (activeProcess?.isRunning != true)
        apMenu.addItem(startShare)
        let startAp = NSMenuItem(title: "Start Local Hotspot (20 / 40 / 80 MHz)…", action: #selector(actionStartLocalHotspot), keyEquivalent: "h")
        startAp.target = self
        startAp.isEnabled = adapterPresent && (activeProcess?.isRunning != true)
        apMenu.addItem(startAp)
        apItem.submenu = apMenu
        menu.addItem(apItem)

        // Monitor & Wireshark Submenu
        let monItem = NSMenuItem(title: "Monitor Mode & Wireshark", action: nil, keyEquivalent: "")
        let monMenu = NSMenu()
        monMenu.autoenablesItems = false
        let startMon = NSMenuItem(title: "Start Radiotap PCAP Capture…", action: #selector(actionStartMonitor), keyEquivalent: "m")
        startMon.target = self
        startMon.isEnabled = adapterPresent && (activeProcess?.isRunning != true)
        monMenu.addItem(startMon)
        let openWs = NSMenuItem(title: "Open Wireshark / Extcap Setup", action: #selector(actionWireshark), keyEquivalent: "")
        openWs.target = self
        monMenu.addItem(openWs)
        let openCaps = NSMenuItem(title: "Open Captures Folder (Downloads)", action: #selector(actionOpenCapturesFolder), keyEquivalent: "")
        openCaps.target = self
        monMenu.addItem(openCaps)
        monItem.submenu = monMenu
        menu.addItem(monItem)

        // IBSS & P2P Submenu
        let p2pItem = NSMenuItem(title: "Ad-Hoc (IBSS) & Wi-Fi Direct", action: nil, keyEquivalent: "")
        let p2pMenu = NSMenu()
        p2pMenu.autoenablesItems = false
        let p2pScan = NSMenuItem(title: "Scan Wi-Fi Direct (P2P) Peers", action: #selector(actionP2pScan), keyEquivalent: "")
        p2pScan.target = self
        p2pScan.isEnabled = adapterPresent && (activeProcess?.isRunning != true)
        p2pMenu.addItem(p2pScan)
        let p2pGo = NSMenuItem(title: "Start Wi-Fi Direct Group Owner…", action: #selector(actionP2pGo), keyEquivalent: "")
        p2pGo.target = self
        p2pGo.isEnabled = adapterPresent && (activeProcess?.isRunning != true)
        p2pMenu.addItem(p2pGo)
        let ibss = NSMenuItem(title: "Start / Join Ad-Hoc IBSS…", action: #selector(actionIbss), keyEquivalent: "")
        ibss.target = self
        ibss.isEnabled = adapterPresent && (activeProcess?.isRunning != true)
        p2pMenu.addItem(ibss)
        if !p2pPeers.isEmpty {
            p2pMenu.addItem(.separator())
            for peer in p2pPeers.prefix(8) {
                let pi = NSMenuItem(title: "Peer: \(peer)", action: nil, keyEquivalent: "")
                pi.isEnabled = false
                p2pMenu.addItem(pi)
            }
        }
        p2pItem.submenu = p2pMenu
        menu.addItem(p2pItem)

        menu.addItem(.separator())

        let powerOff = NSMenuItem(title: "Power Off Adapter", action: #selector(actionPowerOff), keyEquivalent: "")
        powerOff.target = self
        powerOff.isEnabled = adapterPresent && (activeProcess?.isRunning != true)
        menu.addItem(powerOff)

        let showLog = NSMenuItem(title: "Show Activity Log…", action: #selector(actionShowLog), keyEquivalent: "l")
        showLog.target = self
        menu.addItem(showLog)

        let quit = NSMenuItem(title: "Quit T2U Wi-Fi", action: #selector(actionQuit), keyEquivalent: "q")
        quit.target = self
        menu.addItem(quit)

        statusItem.menu = menu
    }

    private func makeToggle(_ title: String, state: Bool, action: Selector) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: "")
        item.target = self
        item.state = state ? .on : .off
        return item
    }

    private func liveStatusSummary() -> String {
        var parts: [String] = []
        switch mode {
        case .idle:
            return ""
        case .scanning:
            return "Scanning all 2.4 GHz & 5 GHz channels…"
        case .connected(let ssid, let ch):
            parts.append("STA \(ssid) ch \(ch)")
            if !liveIpv4.isEmpty { parts.append(liveIpv4) }
            if !liveRate.isEmpty { parts.append(liveRate) }
            if let w = liveWidth { parts.append("\(w) MHz") }
            if let rssi = liveRssi { parts.append("\(formatSignalDbm(rssi)) dBm") }
            if let igi = liveIgi, let fa = liveFa { parts.append("IGI 0x\(String(igi, radix: 16)) FA \(fa)") }
            if let th = liveThermal { parts.append("ΔT \(th >= 0 ? "+" : "")\(th)") }
        case .hotspot(let ssid, let ch, let width, let shared):
            parts.append("\(shared ? "NAT Hotspot" : "Local AP") \(ssid) ch \(ch) \(width)MHz")
            parts.append("\(apClients) client\(apClients == 1 ? "" : "s")")
        case .monitor(let ch, let width):
            parts.append("Monitor ch \(ch) \(width)MHz")
        case .ibss(let ssid, let ch):
            parts.append("IBSS \(ssid) ch \(ch)")
        case .p2p(let label):
            parts.append("P2P \(label)")
        }
        return parts.joined(separator: " • ")
    }

    // MARK: - Launching Driver Modes

    private func launchDriver(
        args: [String],
        newMode: AdapterMode,
        passphrase: String? = nil,
        useJson: Bool = true,
        extraInheritFd: Int32? = nil,
        broker: ShareBrokerSession? = nil
    ) {
        guard activeProcess?.isRunning != true else { return }
        guard FileManager.default.isExecutableFile(atPath: driverBin) else {
            broker?.cleanup()
            showAlert(title: "Driver binary missing", message: "Could not find executable `t2u` at \(driverBin).")
            return
        }

        var fullArgs: [String] = []
        if useJson { fullArgs.append("--json") }
        if Prefs.randomMac { fullArgs.append(contentsOf: ["--mac", "random"]) }
        fullArgs.append(contentsOf: args)

        let proc = DriverProcess()
        activeProcess = proc
        shareBroker = broker
        liveNeighborBssids.removeAll()
        mode = newMode
        updateStatusIcon()
        rebuildMenu()
        logWindow.append("exec: t2u \(fullArgs.joined(separator: " "))")

        let ok = proc.start(
            executable: driverBin,
            args: fullArgs,
            passphrase: passphrase,
            extraInheritFd: extraInheritFd,
            onStdoutLine: { [weak self] line in
                self?.handleDriverOutput(line)
            },
            onStderrLine: { [weak self] line in
                self?.logWindow.append("[err] \(line)")
            },
            onExit: { [weak self] code in
                guard let self else { return }
                self.logWindow.append("driver exited with status \(code)")
                self.activeProcess = nil
                self.shareBroker?.cleanup()
                self.shareBroker = nil
                self.resetLiveState()
                self.updateStatusIcon()
                self.rebuildMenu()
            }
        )
        // Parent no longer needs the inherited broker FD once child has spawned
        broker?.closeControlInParent()
        if !ok {
            activeProcess = nil
            shareBroker?.cleanup()
            shareBroker = nil
            resetLiveState()
            updateStatusIcon()
            rebuildMenu()
            showAlert(title: "Failed to start driver", message: "Could not spawn \(driverBin).")
        }
    }

    private func handleDriverOutput(_ line: String) {
        if line.hasPrefix("{"), let data = line.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let event = obj["type"] as? String {
            handleJsonEvent(event, obj)
            return
        }
        logWindow.append(line)
    }

    private func handleJsonEvent(_ event: String, _ obj: [String: Any]) {
        switch event {
        case "beacon":
            guard let ssid = obj["ssid"] as? String, !ssid.isEmpty,
                  let bssid = obj["bssid"] as? String,
                  let ch = obj["channel"] as? Int,
                  let rssi = obj["signal_dbm"] as? Int else { return }
            let sec = (obj["security"] as? String) ?? "Open"
            let candidate = ScannedNetwork(ssid: ssid, bssid: bssid, channel: ch, rssi: rssi, security: sec)
            if let idx = networks.firstIndex(where: { $0.ssid == ssid }) {
                if rssi > networks[idx].rssi { networks[idx] = candidate }
            } else {
                networks.append(candidate)
            }
            networks.sort { $0.rssi > $1.rssi }
            rebuildMenu()

        case "scan_done":
            let count = (obj["count"] as? Int) ?? networks.count
            logWindow.append("Scan complete: \(count) networks found")
            rebuildMenu()

        case "tunnel":
            if let ifn = obj["iface"] as? String { liveIfName = ifn }
            if let ip = obj["ipv4"] as? String { liveIpv4 = ip }
            logWindow.append("Tunnel active on \(liveIfName): \(liveIpv4)")
            rebuildMenu()

        case "status":
            if let rssi = obj["rssi_raw"] as? Int { liveRssi = rssiDbmFromRaw(rssi) }
            if let rateIdx = obj["ra_rate"] as? Int {
                liveRate = decodeRateLabel(code: rateIdx, sgi: (obj["ra_sgi"] as? Int ?? 0) != 0)
            }
            if let w = obj["width"] as? Int { liveWidth = w }
            if let ch = obj["channel"] as? Int, ch > 0, case .connected(let ssid, let curCh) = mode, ch != curCh {
                mode = .connected(ssid: ssid, channel: ch)
            }
            if let igi = obj["igi"] as? Int { liveIgi = igi }
            if let fa = obj["fa"] as? Int { liveFa = fa }
            if let th = obj["thermal"] as? Int { liveThermal = th }
            updateStatusIcon()
            rebuildMenu()

        case "csa", "csa_switch":
            let fromCh = (obj["from"] as? Int).map(String.init) ?? "?"
            let toCh = (obj["to"] as? Int) ?? (obj["channel"] as? Int) ?? 0
            let width = obj["width"] as? Int
            if let width { liveWidth = width }
            var widthNote = ""
            if let width { widthNote = " (\(width) MHz)" }
            logWindow.append("CSA channel switch: \(fromCh) -> \(toCh)\(widthNote)")
            if toCh > 0 {
                switch mode {
                case .connected(let ssid, _):
                    mode = .connected(ssid: ssid, channel: toCh)
                case .hotspot(let ssid, _, let curW, let shared):
                    mode = .hotspot(ssid: ssid, channel: toCh, width: width.map(String.init) ?? curW, shared: shared)
                default: break
                }
            }
            updateStatusIcon()
            rebuildMenu()

        case "ap_csa":
            let phase = (obj["event"] as? String) ?? ""
            let toCh = (obj["to"] as? Int) ?? (obj["channel"] as? Int) ?? 0
            let width = obj["width"] as? Int
            if phase == "switched" {
                if let width { liveWidth = width }
                if case .hotspot(let ssid, _, let curW, let shared) = mode, toCh > 0 {
                    mode = .hotspot(ssid: ssid, channel: toCh, width: width.map(String.init) ?? curW, shared: shared)
                }
                logWindow.append("AP CSA switched to channel \(toCh)\(width.map { " (\($0) MHz)" } ?? "")")
                updateStatusIcon()
                rebuildMenu()
            } else {
                let fromCh = obj["from"] as? Int ?? 0
                logWindow.append("AP CSA announce: \(fromCh) -> \(toCh)")
            }

        case "neighbor":
            let bssid = ((obj["bssid"] as? String) ?? "unknown").lowercased()
            if bssid != "unknown", !bssid.isEmpty {
                liveNeighborBssids.insert(bssid)
            }
            if let ch = obj["channel"] as? Int {
                logWindow.append("11k neighbor report: \(bssid) ch \(ch) (total \(liveNeighborBssids.count))")
            } else {
                logWindow.append("11k neighbor report: \(bssid) (total \(liveNeighborBssids.count))")
            }

        case "btm_request":
            let modeBits = (obj["mode"] as? Int) ?? 0
            let candCount: Int
            if let list = obj["candidates"] as? [Any] {
                candCount = list.count
            } else {
                candCount = (obj["candidates"] as? Int) ?? (obj["count"] as? Int) ?? 0
            }
            lastBtmInfo = "mode=\(modeBits) candidates=\(candCount)"
            logWindow.append("11v BTM request: mode=\(modeBits) candidates=\(candCount)")

        case "ap_ready":
            let ssid = (obj["ssid"] as? String) ?? ""
            let ch = (obj["channel"] as? Int) ?? 0
            let w = (obj["width"] as? Int) ?? 20
            logWindow.append("Hotspot ready: \(ssid) ch \(ch) \(w) MHz")
            rebuildMenu()

        case "ap_client":
            let action = (obj["event"] as? String) ?? ""
            let mac = (obj["mac"] as? String) ?? ""
            if action == "join" { apClients += 1 }
            else if action == "leave" { apClients = max(0, apClients - 1) }
            logWindow.append("AP client \(action): \(mac) (active: \(apClients))")
            rebuildMenu()

        case "p2p_peer":
            if let name = obj["name"] as? String, let mac = obj["mac"] as? String {
                let entry = "\(name) (\(mac))"
                if !p2pPeers.contains(entry) { p2pPeers.append(entry) }
                logWindow.append("P2P peer: \(entry)")
                rebuildMenu()
            }

        default:
            logWindow.append("[json:\(event)] \(obj)")
        }
    }

    // MARK: - Actions

    @objc private func actionStop() {
        userStoppedSession = true
        logWindow.append("Sending SIGINT to stop active session…")
        activeProcess?.stopGracefully()
    }

    @objc private func actionReconnectSaved() {
        guard let saved = Prefs.lastNetwork else { return }
        userStoppedSession = false
        connectToNetwork(ssid: saved.ssid, channel: saved.channel, security: saved.security, bssid: saved.bssid)
    }

    @objc private func actionScan() {
        networks.removeAll()
        launchDriver(args: ["scan", firmwarePath], newMode: .scanning)
    }

    @objc private func actionJoinScanned(_ sender: NSMenuItem) {
        guard let net = sender.representedObject as? ScannedNetwork else { return }
        userStoppedSession = false
        connectToNetwork(ssid: net.ssid, channel: net.channel, security: net.security, bssid: net.bssid)
    }

    @objc private func actionJoinOther() {
        let alert = NSAlert()
        alert.messageText = "Join Wi-Fi Network"
        alert.informativeText = "Enter SSID, channel, and security profile."
        alert.addButton(withTitle: "Connect")
        alert.addButton(withTitle: "Cancel")

        let stack = NSStackView(frame: NSRect(x: 0, y: 0, width: 300, height: 112))
        stack.orientation = .vertical
        stack.spacing = 6

        let ssidField = NSTextField(string: "")
        ssidField.placeholderString = "Network SSID"
        let chField = NSTextField(string: "36")
        chField.placeholderString = "Channel (e.g. 6, 36, 149)"
        let secPopup = NSPopUpButton()
        secPopup.addItems(withTitles: ["WPA2", "WPA3", "Open"])
        let passField = NSSecureTextField(string: "")
        passField.placeholderString = "Passphrase (empty for Open)"

        stack.addArrangedSubview(ssidField)
        stack.addArrangedSubview(chField)
        stack.addArrangedSubview(secPopup)
        stack.addArrangedSubview(passField)
        alert.accessoryView = stack

        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let ssid = ssidField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ssid.isEmpty, let ch = Int(chField.stringValue.trimmingCharacters(in: .whitespaces)) else { return }
        let sec = secPopup.titleOfSelectedItem ?? "WPA2"
        let secret = passField.stringValue
        if sec != "Open" && !secret.isEmpty {
            _ = KeychainStore.save(ssid: ssid, secret: secret)
        }
        userStoppedSession = false
        connectToNetwork(ssid: ssid, channel: ch, security: sec, bssid: nil, explicitPassphrase: secret.isEmpty ? nil : secret)
    }

    private func connectToNetwork(
        ssid: String,
        channel: Int,
        security: String,
        bssid: String?,
        explicitPassphrase: String? = nil,
        interactive: Bool = true
    ) {
        var passphrase: String? = explicitPassphrase
        let isOpen = security.lowercased() == "open"
        if !isOpen && passphrase == nil {
            if let saved = KeychainStore.load(ssid: ssid) {
                passphrase = saved
            } else if interactive {
                let alert = NSAlert()
                alert.messageText = "Connect to “\(ssid)”"
                alert.informativeText = "Enter the \(security) password (stored securely in your macOS Keychain if checked)."
                alert.addButton(withTitle: "Connect")
                alert.addButton(withTitle: "Cancel")

                let stack = NSStackView(frame: NSRect(x: 0, y: 0, width: 280, height: 52))
                stack.orientation = .vertical
                stack.spacing = 6
                let pw = NSSecureTextField(string: "")
                pw.placeholderString = "Password or 64-hex PMK"
                let saveBox = NSButton(checkboxWithTitle: "Remember in Keychain (enables Auto-Connect)", target: nil, action: nil)
                saveBox.state = .on
                stack.addArrangedSubview(pw)
                stack.addArrangedSubview(saveBox)
                alert.accessoryView = stack

                NSApp.activate(ignoringOtherApps: true)
                guard alert.runModal() == .alertFirstButtonReturn else { return }
                let entered = pw.stringValue
                guard !entered.isEmpty else { return }
                if saveBox.state == .on {
                    _ = KeychainStore.save(ssid: ssid, secret: entered)
                }
                passphrase = entered
            } else {
                return
            }
        }

        // Remember this network for future plug-in Auto-Connect
        Prefs.lastNetwork = SavedNetwork(ssid: ssid, channel: channel, security: security, bssid: bssid)

        var args = ["connect", firmwarePath, ssid, String(channel)]
        if let bssid, !bssid.isEmpty { args.append(contentsOf: ["--bssid", bssid]) }
        let secLower = security.lowercased()
        let isWpa3Only = !isOpen && secLower.contains("wpa3") && !secLower.contains("wpa2")
        if isOpen { args.append("--open") }
        else if isWpa3Only { args.append("--wpa3") }
        args.append(contentsOf: staPmfArgs(preferRequired: Prefs.preferPmf, isOpen: isOpen, isWpa3: isWpa3Only))
        if Prefs.defaultRoute { args.append("--default-route") }
        if Prefs.autoDns { args.append(contentsOf: ["--dns", "auto"]) }
        if Prefs.hwCrypto { args.append("--hw-crypto") }

        launchDriver(args: args, newMode: .connected(ssid: ssid, channel: channel), passphrase: isOpen ? nil : passphrase)
    }

    @objc private func actionStartLocalHotspot() {
        promptAndStartHotspot(shared: false)
    }

    @objc private func actionStartSharedHotspot() {
        guard installedHelpersReady() else {
            showAlert(
                title: "Passwordless Sharing Helper Not Installed",
                message: "Run scripts/install-macos.sh once to install the root-owned vmnet NAT helper."
            )
            return
        }
        promptAndStartHotspot(shared: true)
    }

    private func promptAndStartHotspot(shared: Bool) {
        let alert = NSAlert()
        alert.messageText = shared
            ? "Start Internet-Sharing Hotspot (vmnet NAT)"
            : "Start Local Hotspot (Access Point)"
        alert.informativeText = shared
            ? "Shares your Mac's internet over up to 16 clients (IPv4 + IPv6 NAT, 5 GHz 80 MHz = 433 Mbps PHY)."
            : "Local DHCP hotspot for up to 16 clients. 5 GHz 80 MHz enables 433 Mbps VHT80 PHY."
        alert.addButton(withTitle: "Start Hotspot")
        alert.addButton(withTitle: "Cancel")

        let stack = NSStackView(frame: NSRect(x: 0, y: 0, width: 300, height: 176))
        stack.orientation = .vertical
        stack.spacing = 6

        let ssidField = NSTextField(string: shared ? "T2U-Share" : "T2U-Hotspot")
        let chPopup = NSPopUpButton()
        chPopup.addItems(withTitles: ["36", "44", "48", "1", "6", "11", "13"])
        let widthPopup = NSPopUpButton()
        widthPopup.addItems(withTitles: ["80", "40", "20"])
        let secPopup = NSPopUpButton()
        secPopup.addItems(withTitles: ["WPA2/WPA3", "WPA2", "WPA3", "Open"])
        let pmfPopup = NSPopUpButton()
        pmfPopup.addItems(withTitles: ["Off", "Optional", "Required"])
        hotspotPmfPopup = pmfPopup
        secPopup.target = self
        secPopup.action = #selector(hotspotSecurityChanged(_:))
        hotspotSecurityChanged(secPopup)
        let pwField = NSSecureTextField(string: "")
        pwField.placeholderString = "Passphrase (8-63 chars; blank for Open)"

        stack.addArrangedSubview(ssidField)
        stack.addArrangedSubview(chPopup)
        stack.addArrangedSubview(widthPopup)
        stack.addArrangedSubview(secPopup)
        stack.addArrangedSubview(pmfPopup)
        stack.addArrangedSubview(pwField)
        alert.accessoryView = stack

        NSApp.activate(ignoringOtherApps: true)
        let modalResult = alert.runModal()
        hotspotPmfPopup = nil
        guard modalResult == .alertFirstButtonReturn else { return }
        let ssid = ssidField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ssid.isEmpty else { return }
        let chStr = chPopup.titleOfSelectedItem ?? "36"
        let ch = Int(chStr) ?? 36
        var width = widthPopup.titleOfSelectedItem ?? "20"
        if ch <= 14 && width == "80" { width = "40" }
        let sec = secPopup.titleOfSelectedItem ?? "WPA2"
        let isOpen = sec == "Open"
        let isWpa3Only = !isOpen && sec == "WPA3"
        let pmfSelection = (pmfPopup.titleOfSelectedItem ?? "Off").lowercased()
        let pmfFlags = apPmfArgs(selection: pmfSelection, isOpen: isOpen, isWpa3: isWpa3Only)
        let pw = pwField.stringValue
        if !isOpen && pw.count < 8 {
            showAlert(title: "Invalid passphrase", message: "Hotspot passphrase must be 8 to 63 characters (or choose Open).")
            return
        }

        if shared {
            let broker = ShareBrokerSession()
            switch broker.start() {
            case .failure(let err):
                showAlert(title: "Failed to start NAT sharing helper", message: err.localizedDescription)
                return
            case .success(let controlFd):
                var args = ["ap-share-test", firmwarePath, ssid, chStr, String(controlFd), "--ap-width", width]
                if isOpen { args.append("--open") }
                else if isWpa3Only { args.append("--wpa3") }
                else if sec == "WPA2/WPA3" { args.append("--wpa2-wpa3") }
                args.append(contentsOf: pmfFlags)
                if Prefs.hwCrypto { args.append("--hw-crypto") }
                launchDriver(
                    args: args,
                    newMode: .hotspot(ssid: ssid, channel: ch, width: width, shared: true),
                    passphrase: isOpen ? nil : pw,
                    extraInheritFd: controlFd,
                    broker: broker
                )
            }
        } else {
            var args = ["ap-local", firmwarePath, ssid, chStr, "0", "--ap-width", width]
            if isOpen { args.append("--open") }
            else if isWpa3Only { args.append("--wpa3") }
            else if sec == "WPA2/WPA3" { args.append("--wpa2-wpa3") }
            args.append(contentsOf: pmfFlags)
            if Prefs.hwCrypto { args.append("--hw-crypto") }
            launchDriver(
                args: args,
                newMode: .hotspot(ssid: ssid, channel: ch, width: width, shared: false),
                passphrase: isOpen ? nil : pw
            )
        }
    }

    @objc private func hotspotSecurityChanged(_ sender: NSPopUpButton) {
        let sec = sender.titleOfSelectedItem ?? ""
        let enabled = sec != "Open" && sec != "WPA3"
        hotspotPmfPopup?.isEnabled = enabled
        if !enabled { hotspotPmfPopup?.selectItem(withTitle: "Off") }
    }

    @objc private func actionStartMonitor() {
        let alert = NSAlert()
        alert.messageText = "Start Monitor Capture (Radiotap PCAP)"
        alert.informativeText = "Saves to ~/Downloads/t2u-ch*.pcap (stop anytime from the menu bar)."
        alert.addButton(withTitle: "Start Capture")
        alert.addButton(withTitle: "Cancel")

        let stack = NSStackView(frame: NSRect(x: 0, y: 0, width: 300, height: 112))
        stack.orientation = .vertical
        stack.spacing = 6

        let chField = NSTextField(string: "36")
        chField.placeholderString = "Channel or hop list (e.g. 36 or 1,6,11)"
        let widthPopup = NSPopUpButton()
        widthPopup.addItems(withTitles: ["20", "40", "40+", "40-", "80"])
        let hopField = NSTextField(string: "0")
        hopField.placeholderString = "Hop interval ms (0 = auto/off)"
        let bpfField = NSTextField(string: "")
        bpfField.placeholderString = "Optional BPF filter (blank = all)"

        stack.addArrangedSubview(chField)
        stack.addArrangedSubview(widthPopup)
        stack.addArrangedSubview(hopField)
        stack.addArrangedSubview(bpfField)
        alert.accessoryView = stack

        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let ch = chField.stringValue.trimmingCharacters(in: .whitespaces)
        guard !ch.isEmpty else { return }
        let width = widthPopup.titleOfSelectedItem ?? "20"
        let hop = Int(hopField.stringValue.trimmingCharacters(in: .whitespaces)) ?? 0
        let bpf = bpfField.stringValue.trimmingCharacters(in: .whitespaces)

        let ts = Int(Date().timeIntervalSince1970)
        let outPath = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Downloads/t2u-ch\(ch.replacingOccurrences(of: ",", with: "_"))-\(ts).pcap").path

        var args = ["monitor", firmwarePath, ch, "0", outPath, bpf, width]
        if hop >= 10 { args.append(contentsOf: ["--hop", String(hop)]) }
        launchDriver(args: args, newMode: .monitor(channel: ch, width: width), useJson: false)
    }

    @objc private func actionWireshark() {
        let installCmd = "mkdir -p ~/.config/wireshark/extcap && ln -sf \"\(extcapPath)\" ~/.config/wireshark/extcap/t2u-extcap.py"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(installCmd, forType: .string)
        let wsApp = URL(fileURLWithPath: "/Applications/Wireshark.app")
        if FileManager.default.fileExists(atPath: wsApp.path) {
            NSWorkspace.shared.openApplication(at: wsApp, configuration: .init())
            showAlert(title: "Wireshark Extcap Setup Copied", message: "To enable live `t2u0` capture inside Wireshark, run this once in Terminal (copied to clipboard):\n\n\(installCmd)")
        } else {
            showAlert(title: "Wireshark Not Installed", message: "Install Wireshark, then enable the `t2u0` extcap plugin with (copied to clipboard):\n\n\(installCmd)")
        }
    }

    @objc private func actionP2pScan() {
        p2pPeers.removeAll()
        launchDriver(args: ["p2p-scan", firmwarePath, "6"], newMode: .p2p(label: "Scanning"))
    }

    @objc private func actionP2pGo() {
        let alert = NSAlert()
        alert.messageText = "Start Wi-Fi Direct Group Owner (P2P GO)"
        alert.informativeText = "Broadcasts DIRECT-xy-<Name> on the chosen channel."
        alert.addButton(withTitle: "Start P2P GO")
        alert.addButton(withTitle: "Cancel")

        let stack = NSStackView(frame: NSRect(x: 0, y: 0, width: 280, height: 84))
        stack.orientation = .vertical
        stack.spacing = 6
        let nameField = NSTextField(string: "MacT2U")
        let chField = NSTextField(string: "6")
        let pwField = NSSecureTextField(string: "")
        pwField.placeholderString = "Passphrase (8-63 chars)"
        stack.addArrangedSubview(nameField)
        stack.addArrangedSubview(chField)
        stack.addArrangedSubview(pwField)
        alert.accessoryView = stack

        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let name = nameField.stringValue.trimmingCharacters(in: .whitespaces)
        let ch = chField.stringValue.trimmingCharacters(in: .whitespaces)
        let pw = pwField.stringValue
        guard !name.isEmpty, !ch.isEmpty, pw.count >= 8 else { return }
        launchDriver(args: ["p2p-go", firmwarePath, name, ch, "0"], newMode: .p2p(label: "GO \(name)"), passphrase: pw)
    }

    @objc private func actionIbss() {
        let alert = NSAlert()
        alert.messageText = "Start / Join Ad-Hoc IBSS Network"
        alert.addButton(withTitle: "Start IBSS")
        alert.addButton(withTitle: "Cancel")

        let stack = NSStackView(frame: NSRect(x: 0, y: 0, width: 280, height: 56))
        stack.orientation = .vertical
        stack.spacing = 6
        let ssidField = NSTextField(string: "T2U-AdHoc")
        let chField = NSTextField(string: "6")
        stack.addArrangedSubview(ssidField)
        stack.addArrangedSubview(chField)
        alert.accessoryView = stack

        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let ssid = ssidField.stringValue.trimmingCharacters(in: .whitespaces)
        let ch = Int(chField.stringValue.trimmingCharacters(in: .whitespaces)) ?? 6
        guard !ssid.isEmpty else { return }
        launchDriver(args: ["ibss", firmwarePath, ssid, String(ch), "0"], newMode: .ibss(ssid: ssid, channel: ch))
    }

    @objc private func actionClearAutoConnect() {
        Prefs.lastNetwork = nil
        logWindow.append("Cleared saved Auto-Connect network")
        rebuildMenu()
    }

    @objc private func actionForgetPassword() {
        let alert = NSAlert()
        alert.messageText = "Forget Saved Keychain Password"
        alert.informativeText = "Enter the SSID to remove from macOS Keychain:"
        alert.addButton(withTitle: "Forget")
        alert.addButton(withTitle: "Cancel")
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        alert.accessoryView = field
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let ssid = field.stringValue.trimmingCharacters(in: .whitespaces)
        if !ssid.isEmpty {
            _ = KeychainStore.delete(ssid: ssid)
            if Prefs.lastNetwork?.ssid == ssid { Prefs.lastNetwork = nil }
            logWindow.append("Removed Keychain password for \(ssid)")
            rebuildMenu()
        }
    }

    @objc private func actionOpenCapturesFolder() {
        let downloads = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Downloads")
        NSWorkspace.shared.open(downloads)
    }

    @objc private func actionPowerOff() {
        launchDriver(args: ["power-off"], newMode: .idle, useJson: false)
    }

    @objc private func actionShowLog() {
        NSApp.activate(ignoringOtherApps: true)
        logWindow.showWindow(nil)
    }

    @objc private func actionQuit() {
        activeProcess?.stopGracefully()
        shareBroker?.cleanup()
        NSApp.terminate(nil)
    }

    @objc private func toggleAutoConnect() { Prefs.autoConnect.toggle(); rebuildMenu() }
    @objc private func toggleDefaultRoute() { Prefs.defaultRoute.toggle(); rebuildMenu() }
    @objc private func toggleAutoDns() { Prefs.autoDns.toggle(); rebuildMenu() }
    @objc private func toggleHwCrypto() { Prefs.hwCrypto.toggle(); rebuildMenu() }
    @objc private func toggleRandomMac() { Prefs.randomMac.toggle(); rebuildMenu() }
    @objc private func togglePreferPmf() { Prefs.preferPmf.toggle(); rebuildMenu() }

    private func showAlert(title: String, message: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }
}

// MARK: - Single-Instance Entry Point

MainActor.assumeIsolated {
    let myPid = ProcessInfo.processInfo.processIdentifier
    let others = NSRunningApplication.runningApplications(withBundleIdentifier: kBundleID)
        .filter { $0.processIdentifier != myPid }
    if !others.isEmpty {
        exit(0)
    }

    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let delegate = T2UAppDelegate()
    app.delegate = delegate
    app.run()
}
