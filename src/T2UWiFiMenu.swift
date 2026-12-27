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

struct ScannedNetwork: Equatable {
    let ssid: String
    let bssid: String
    let channel: Int
    let rssi: Int
    let security: String
}

/// Non-secret connection profile metadata persisted in `profiles.json` (0600).
/// Passphrases are NEVER stored here; they live exclusively in macOS Keychain.
struct SavedProfile: Codable, Equatable {
    var ssid: String
    var channel: Int
    var security: String
    var bssid: String?
    var pmf: String?
    var owe: Bool
    var dfsClient: Bool
    var powerSave: Bool
    var ft: Bool
    var hwCrypto: Bool
    var randomMac: Bool
    var priority: Int
    var autoJoin: Bool

    init(
        ssid: String,
        channel: Int,
        security: String,
        bssid: String? = nil,
        pmf: String? = nil,
        owe: Bool = false,
        dfsClient: Bool = false,
        powerSave: Bool = false,
        ft: Bool = false,
        hwCrypto: Bool = true,
        randomMac: Bool = false,
        priority: Int = 0,
        autoJoin: Bool = true
    ) {
        self.ssid = ssid
        self.channel = channel
        self.security = security
        self.bssid = bssid
        self.pmf = pmf
        self.owe = owe
        self.dfsClient = dfsClient
        self.powerSave = powerSave
        self.ft = ft
        self.hwCrypto = hwCrypto
        self.randomMac = randomMac
        self.priority = priority
        self.autoJoin = autoJoin
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ssid = try c.decode(String.self, forKey: .ssid)
        channel = try c.decodeIfPresent(Int.self, forKey: .channel) ?? 36
        security = try c.decodeIfPresent(String.self, forKey: .security) ?? "WPA2"
        bssid = try c.decodeIfPresent(String.self, forKey: .bssid)
        pmf = try c.decodeIfPresent(String.self, forKey: .pmf)
        owe = try c.decodeIfPresent(Bool.self, forKey: .owe) ?? false
        dfsClient = try c.decodeIfPresent(Bool.self, forKey: .dfsClient) ?? false
        powerSave = try c.decodeIfPresent(Bool.self, forKey: .powerSave) ?? false
        ft = try c.decodeIfPresent(Bool.self, forKey: .ft) ?? false
        hwCrypto = try c.decodeIfPresent(Bool.self, forKey: .hwCrypto) ?? true
        randomMac = try c.decodeIfPresent(Bool.self, forKey: .randomMac) ?? false
        priority = try c.decodeIfPresent(Int.self, forKey: .priority) ?? 0
        autoJoin = try c.decodeIfPresent(Bool.self, forKey: .autoJoin) ?? true
    }
}

func securityRequiresPassphrase(security: String, owe: Bool) -> Bool {
    let lower = security.lowercased()
    if owe || lower == "owe" || lower == "open" { return false }
    return true
}

enum ProfileStore {
    static let maxFileBytes = 1_048_576

    static var defaultURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/T2UWiFi", isDirectory: true)
            .appendingPathComponent("profiles.json", isDirectory: false)
    }

    static func load(from url: URL = defaultURL) -> [SavedProfile] {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return [] }
        defer { _ = Darwin.close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size >= 0,
              st.st_size <= maxFileBytes else {
            return []
        }

        var data = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while data.count <= maxFileBytes {
            let n = Darwin.read(fd, &buf, buf.count)
            if n > 0 {
                data.append(contentsOf: buf[0..<n])
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                return []
            }
        }
        guard data.count <= maxFileBytes else { return [] }
        return (try? JSONDecoder().decode([SavedProfile].self, from: data)) ?? []
    }

    static func save(_ profiles: [SavedProfile], to url: URL = defaultURL) throws {
        let dirURL = url.deletingLastPathComponent()
        let fm = FileManager.default
        if !fm.fileExists(atPath: dirURL.path) {
            try fm.createDirectory(at: dirURL, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        var dirSt = stat()
        guard lstat(dirURL.path, &dirSt) == 0, (dirSt.st_mode & S_IFMT) == S_IFDIR else {
            throw NSError(domain: "T2UProfileStore", code: 1, userInfo: [NSLocalizedDescriptionKey: "Profile directory is not a regular directory"])
        }
        var existingSt = stat()
        if lstat(url.path, &existingSt) == 0, (existingSt.st_mode & S_IFMT) != S_IFREG {
            throw NSError(domain: "T2UProfileStore", code: 2, userInfo: [NSLocalizedDescriptionKey: "Refusing to overwrite non-regular profiles.json"])
        }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let payload = try encoder.encode(profiles)
        guard payload.count <= maxFileBytes else {
            throw NSError(domain: "T2UProfileStore", code: 3, userInfo: [NSLocalizedDescriptionKey: "profiles.json exceeds size limit"])
        }

        let tmpURL = dirURL.appendingPathComponent(".profiles.json.\(UUID().uuidString).tmp")
        let fd = Darwin.open(tmpURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw NSError(domain: "T2UProfileStore", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "Failed to create temp profiles file"])
        }

        var committed = false
        defer {
            _ = Darwin.close(fd)
            if !committed { _ = Darwin.unlink(tmpURL.path) }
        }
        guard fchmod(fd, 0o600) == 0 else {
            throw NSError(domain: "T2UProfileStore", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "Failed to set 0600 permissions"])
        }
        try payload.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < raw.count {
                let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                if n > 0 {
                    written += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    throw NSError(domain: "T2UProfileStore", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "Failed to write profiles.json"])
                }
            }
        }
        guard Darwin.fsync(fd) == 0 else {
            throw NSError(domain: "T2UProfileStore", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "Failed to fsync profiles.json"])
        }
        guard Darwin.rename(tmpURL.path, url.path) == 0 else {
            throw NSError(domain: "T2UProfileStore", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "Failed to atomically replace profiles.json"])
        }
        committed = true
    }

    static func upsert(_ profile: SavedProfile, in profiles: [SavedProfile]) -> [SavedProfile] {
        var next = profiles
        if let idx = next.firstIndex(where: { $0.ssid == profile.ssid }) {
            next[idx] = profile
        } else {
            next.append(profile)
        }
        return next
    }
}

struct AutoJoinCandidate: Equatable {
    let network: ScannedNetwork
    let profile: SavedProfile
    let preferredBssidMatch: Bool
}

func rankAutoJoinCandidates(
    scanned: [ScannedNetwork],
    profiles: [SavedProfile],
    hasSecret: (String) -> Bool
) -> [AutoJoinCandidate] {
    var bySsid: [String: SavedProfile] = [:]
    for profile in profiles where profile.autoJoin {
        if securityRequiresPassphrase(security: profile.security, owe: profile.owe) && !hasSecret(profile.ssid) {
            continue
        }
        if let existing = bySsid[profile.ssid], existing.priority >= profile.priority {
            continue
        }
        bySsid[profile.ssid] = profile
    }

    var candidates: [AutoJoinCandidate] = []
    for net in scanned {
        guard let profile = bySsid[net.ssid] else { continue }
        let bssidMatch: Bool
        if let pref = profile.bssid, !pref.isEmpty {
            bssidMatch = pref.caseInsensitiveCompare(net.bssid) == .orderedSame
        } else {
            bssidMatch = false
        }
        candidates.append(AutoJoinCandidate(network: net, profile: profile, preferredBssidMatch: bssidMatch))
    }

    candidates.sort { lhs, rhs in
        if lhs.profile.priority != rhs.profile.priority {
            return lhs.profile.priority > rhs.profile.priority
        }
        if lhs.preferredBssidMatch != rhs.preferredBssidMatch {
            return lhs.preferredBssidMatch && !rhs.preferredBssidMatch
        }
        if lhs.network.rssi != rhs.network.rssi {
            return lhs.network.rssi > rhs.network.rssi
        }
        return lhs.profile.ssid < rhs.profile.ssid
    }
    return candidates
}

func buildStaConnectArgs(
    firmwarePath: String,
    ssid: String,
    channel: Int,
    security: String,
    bssid: String? = nil,
    pmf: String? = nil,
    owe: Bool = false,
    dfsClient: Bool = false,
    powerSave: Bool = false,
    ft: Bool = false,
    hwCrypto: Bool = true,
    randomMac: Bool = false,
    defaultRoute: Bool = false,
    autoDns: Bool = true,
    monitorPcapPath: String? = nil
) -> [String] {
    var args = ["connect", firmwarePath, ssid, String(channel)]
    if let bssid, !bssid.isEmpty { args.append(contentsOf: ["--bssid", bssid]) }
    let secLower = security.lowercased()
    let effectiveOwe = owe || secLower == "owe"
    let isOpen = !effectiveOwe && secLower == "open"
    let isWpa3Only = !effectiveOwe && !isOpen && secLower.contains("wpa3") && !secLower.contains("wpa2")
    if effectiveOwe {
        args.append("--owe")
    } else if isOpen {
        args.append("--open")
    } else if isWpa3Only {
        args.append("--wpa3")
    }
    if !effectiveOwe && !isOpen && !isWpa3Only,
       let pmf, pmf == "optional" || pmf == "required" || pmf == "off" {
        args.append(contentsOf: ["--pmf", pmf])
    }
    if dfsClient { args.append("--dfs-client") }
    if powerSave { args.append("--power-save") }
    if ft { args.append("--ft") }
    if hwCrypto { args.append("--hw-crypto") }
    if randomMac { args.append(contentsOf: ["--mac", "random"]) }
    if defaultRoute { args.append("--default-route") }
    if autoDns { args.append(contentsOf: ["--dns", "auto"]) }
    if let pcap = monitorPcapPath, !pcap.isEmpty, pcap != "-" {
        args.append(contentsOf: ["--monitor-pcap", pcap])
    }
    return args
}

func buildHotspotArgs(
    shared: Bool,
    firmwarePath: String,
    ssid: String,
    channel: String,
    controlFd: Int32? = nil,
    width: String,
    security: String,
    pmfSelection: String = "off",
    acs: Bool = false,
    owe: Bool = false,
    staRateLimitKbps: Int = 0,
    hwCrypto: Bool = true
) -> [String] {
    let chArg = acs ? "auto" : channel
    var args = shared
        ? ["ap-share-test", firmwarePath, ssid, chArg, String(controlFd ?? 0)]
        : ["ap-local", firmwarePath, ssid, chArg, "0"]
    args.append(contentsOf: ["--ap-width", width])
    if acs { args.append("--acs") }
    let secLower = security.lowercased()
    let effectiveOwe = owe || secLower == "owe"
    let isOpen = !effectiveOwe && secLower == "open"
    let isWpa3Only = !effectiveOwe && !isOpen && secLower == "wpa3"
    if effectiveOwe {
        args.append("--owe")
    } else if isOpen {
        args.append("--open")
    } else if isWpa3Only {
        args.append("--wpa3")
    } else if secLower == "wpa2/wpa3" {
        args.append("--wpa2-wpa3")
    }
    if !effectiveOwe {
        args.append(contentsOf: apPmfArgs(selection: pmfSelection, isOpen: isOpen, isWpa3: isWpa3Only))
    }
    if staRateLimitKbps > 0 {
        args.append(contentsOf: ["--sta-rate-limit", String(staRateLimitKbps)])
    }
    if hwCrypto { args.append("--hw-crypto") }
    return args
}

func buildSurveyArgs(firmwarePath: String, channels: String, seconds: Int, width: String) -> [String] {
    return ["survey", firmwarePath, channels, String(max(1, seconds)), width]
}

func isCaptivePortalResponse(statusCode: Int, body: String) -> Bool {
    return statusCode != 200 || !body.contains("Success")
}

func isAllowedCaptiveRedirectURL(_ url: URL) -> Bool {
    guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
        return false
    }
    if url.user != nil || url.password != nil { return false }
    if let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
       comps.user != nil || comps.password != nil ||
       comps.percentEncodedUser != nil || comps.percentEncodedPassword != nil {
        return false
    }
    guard let rawHost = url.host?.lowercased(), !rawHost.isEmpty else { return false }
    let host = rawHost.hasSuffix(".") ? String(rawHost.dropLast()) : rawHost
    let bareHost = (host.hasPrefix("[") && host.hasSuffix("]"))
        ? String(host.dropFirst().dropLast())
        : host
    if bareHost == "localhost" || bareHost.hasSuffix(".localhost") { return false }

    var v4 = in_addr()
    if inet_pton(AF_INET, bareHost, &v4) == 1 {
        let addr = UInt32(bigEndian: v4.s_addr)
        if (addr & 0xFF00_0000) == 0x7F00_0000 { return false } // 127.0.0.0/8
        if (addr & 0xFFFF_0000) == 0xA9FE_0000 { return false } // 169.254.0.0/16
        if (addr & 0xFF00_0000) == 0x0000_0000 { return false } // 0.0.0.0/8
        return true
    }

    let v6Text = bareHost.split(separator: "%", maxSplits: 1).first.map(String.init) ?? bareHost
    var v6 = in6_addr()
    if inet_pton(AF_INET6, v6Text, &v6) == 1 {
        let bytes = withUnsafeBytes(of: v6) { Array($0) }
        if bytes[0..<15].allSatisfy({ $0 == 0 }) && (bytes[15] == 0 || bytes[15] == 1) { return false } // :: or ::1
        if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 { return false } // fe80::/10
        let isV4Mapped = bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xFF && bytes[11] == 0xFF
        if isV4Mapped {
            let b0 = bytes[12], b1 = bytes[13]
            if b0 == 127 || b0 == 0 || (b0 == 169 && b1 == 254) { return false }
        }
        return true
    }

    // Also reject decimal/hex/octal/short IPv4 forms such as 2130706433, 0x7f000001, or 127.1.
    var v4Alt = in_addr()
    if inet_aton(bareHost, &v4Alt) == 1 {
        let addr = UInt32(bigEndian: v4Alt.s_addr)
        if (addr & 0xFF00_0000) == 0x7F00_0000 { return false }
        if (addr & 0xFFFF_0000) == 0xA9FE_0000 { return false }
        if (addr & 0xFF00_0000) == 0x0000_0000 { return false }
        return true
    }
    return true
}

enum TelemetrySummary: Equatable {
    case csaSwitch(from: Int?, to: Int, width: Int?, text: String)
    case acsChoice(channel: Int, width: Int?, text: String)
    case anqp(text: String)
    case roamCandidate(text: String)
    case survey(text: String)
}

func parseTelemetrySummary(event: String, obj: [String: Any]) -> TelemetrySummary? {
    switch event {
    case "csa", "csa_switch":
        let fromCh = obj["from"] as? Int
        guard let toCh = (obj["to"] as? Int) ?? (obj["channel"] as? Int), toCh > 0 else { return nil }
        let width = obj["width"] as? Int
        var text = fromCh != nil ? "CSA switch: \(fromCh!) → \(toCh)" : "CSA switch: ch \(toCh)"
        if let width { text += " (\(width) MHz)" }
        return .csaSwitch(from: fromCh, to: toCh, width: width, text: text)

    case "acs_choice":
        guard let ch = obj["channel"] as? Int, ch > 0 else { return nil }
        let width = obj["width"] as? Int
        var details: [String] = []
        if let width { details.append("\(width) MHz") }
        if let busy = obj["busy_pct"] as? Int { details.append("busy \(busy)%") }
        if let fa = obj["fa"] as? Int { details.append("FA \(fa)") }
        if let score = obj["score"] as? Int {
            details.append("score \(score)")
        } else if let scoreD = obj["score"] as? Double {
            details.append(String(format: "score %.1f", scoreD))
        }
        let suffix = details.isEmpty ? "" : " (\(details.joined(separator: ", ")))"
        return .acsChoice(channel: ch, width: width, text: "ACS selected ch \(ch)\(suffix)")

    case "anqp":
        var parts: [String] = []
        if let bssid = obj["bssid"] as? String, !bssid.isEmpty { parts.append(bssid) }
        if let venue = (obj["venue_name"] as? String) ?? (obj["venue"] as? String), !venue.isEmpty { parts.append(venue) }
        if let domain = (obj["domain_name"] as? String) ?? (obj["domain"] as? String), !domain.isEmpty {
            parts.append(domain)
        } else if let domains = obj["domains"] as? [String], !domains.isEmpty {
            parts.append(domains.joined(separator: ","))
        }
        if let summary = obj["summary"] as? String, !summary.isEmpty { parts.append(summary) }
        if let realms = obj["nai_realm"] as? String, !realms.isEmpty { parts.append("NAI \(realms)") }
        else if let realmList = obj["nai_realm"] as? [String], !realmList.isEmpty { parts.append("NAI \(realmList.joined(separator: ","))") }
        if parts.isEmpty { parts.append("response received") }
        return .anqp(text: "ANQP: \(parts.joined(separator: " • "))")

    case "roam_candidate":
        var parts: [String] = []
        if let bssid = obj["bssid"] as? String, !bssid.isEmpty { parts.append(bssid) }
        if let ch = obj["channel"] as? Int, ch > 0 { parts.append("ch \(ch)") }
        if let rssi = (obj["rssi_dbm"] as? Int) ?? (obj["signal_dbm"] as? Int) ?? (obj["rssi"] as? Int) {
            parts.append("\(formatSignalDbm(rssi)) dBm")
        }
        if let score = obj["score"] as? Int {
            parts.append("score \(score)")
        } else if let scoreD = obj["score"] as? Double {
            parts.append(String(format: "score %.1f", scoreD))
        }
        if let reason = obj["reason"] as? String, !reason.isEmpty { parts.append(reason) }
        if parts.isEmpty { parts.append("evaluated") }
        return .roamCandidate(text: "Roam candidate: \(parts.joined(separator: " • "))")

    case "survey":
        guard let ch = obj["channel"] as? Int, ch > 0 else { return nil }
        var parts: [String] = ["ch \(ch)"]
        if let width = obj["width"] as? Int { parts.append("\(width) MHz") }
        if let busy = obj["busy_pct"] as? Int { parts.append("busy \(busy)%") }
        if let fa = obj["fa"] as? Int { parts.append("FA \(fa)") }
        if let noise = obj["noise_dbm"] as? Int { parts.append("noise \(formatSignalDbm(noise)) dBm") }
        if let rssi = obj["rssi_dbm"] as? Int { parts.append("RSSI \(formatSignalDbm(rssi)) dBm") }
        if let frames = obj["frames"] as? Int { parts.append("\(frames) frames") }
        return .survey(text: "Survey: \(parts.joined(separator: " • "))")

    default:
        return nil
    }
}

// MARK: - Secure Keychain Storage

enum KeychainStore {
    // Cached Keychain account names so menu construction never blocks the main actor on
    // synchronous SecItemCopyMatching IPC. Refreshed off-main at launch/periodically and
    // updated immediately on save/delete.
    private static let presenceLock = NSLock()
    private static var savedSSIDs: Set<String> = []
    private static var presenceGeneration: UInt64 = 0

    static func hasSavedSecret(ssid: String) -> Bool {
        presenceLock.lock()
        defer { presenceLock.unlock() }
        return savedSSIDs.contains(ssid)
    }

    private static func updatePresence(ssid: String, present: Bool) {
        presenceLock.lock()
        presenceGeneration &+= 1
        if present { savedSSIDs.insert(ssid) } else { savedSSIDs.remove(ssid) }
        presenceLock.unlock()
    }

    /// Enumerate account names only (attributes, never secret data) on a background queue.
    /// Completion runs on the main queue when provided.
    static func refreshPresence(completion: (() -> Void)? = nil) {
        presenceLock.lock()
        let gen = presenceGeneration
        presenceLock.unlock()
        DispatchQueue.global(qos: .utility).async {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: kKeychainService,
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitAll,
            ]
            var result: AnyObject?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            var names: Set<String> = []
            if status == errSecSuccess, let items = result as? [[String: Any]] {
                for item in items {
                    if let acct = item[kSecAttrAccount as String] as? String { names.insert(acct) }
                }
            }
            if status == errSecSuccess || status == errSecItemNotFound {
                presenceLock.lock()
                if presenceGeneration == gen { savedSSIDs = names }
                presenceLock.unlock()
            }
            if let completion {
                DispatchQueue.main.async { completion() }
            }
        }
    }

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
        if SecItemUpdate(query as CFDictionary, attrs as CFDictionary) == errSecSuccess {
            updatePresence(ssid: ssid, present: true)
            return true
        }
        var addQuery = query
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let added = SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
        if added { updatePresence(ssid: ssid, present: true) }
        return added
    }

    static func delete(ssid: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: kKeychainService,
            kSecAttrAccount as String: ssid,
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecSuccess || status == errSecItemNotFound {
            updatePresence(ssid: ssid, present: false)
            return true
        }
        return false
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
    static var stationOwe: Bool {
        get { d.bool(forKey: "stationOwe") }
        set { d.set(newValue, forKey: "stationOwe") }
    }
    static var stationDfsClient: Bool {
        get { d.bool(forKey: "stationDfsClient") }
        set { d.set(newValue, forKey: "stationDfsClient") }
    }
    static var stationPowerSave: Bool {
        get { d.bool(forKey: "stationPowerSave") }
        set { d.set(newValue, forKey: "stationPowerSave") }
    }
    static var stationFt: Bool {
        get { d.bool(forKey: "stationFt") }
        set { d.set(newValue, forKey: "stationFt") }
    }
    static var captivePortalCheck: Bool {
        get { d.object(forKey: "captivePortalCheck") == nil ? true : d.bool(forKey: "captivePortalCheck") }
        set { d.set(newValue, forKey: "captivePortalCheck") }
    }
    static var sidecarPcapPath: String? {
        get {
            guard let v = d.string(forKey: "sidecarPcapPath"), !v.isEmpty else { return nil }
            return v
        }
        set {
            if let v = newValue, !v.isEmpty { d.set(v, forKey: "sidecarPcapPath") }
            else { d.removeObject(forKey: "sidecarPcapPath") }
        }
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

        let bindRc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(listener, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRc == 0, chmod(path, 0o600) == 0, listen(listener, 1) == 0 else {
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

        // Verify peer is root and consume the protocol greeting byte ('5' current, '4' legacy)
        var euid: uid_t = 99999
        var egid: gid_t = 99999
        var tv = timeval(tv_sec: 5, tv_usec: 0)
        _ = setsockopt(peerFd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var greeting: UInt8 = 0
        var n: Int
        repeat {
            n = Darwin.read(peerFd, &greeting, 1)
        } while n < 0 && errno == EINTR
        guard getpeereid(peerFd, &euid, &egid) == 0, euid == 0, n == 1, (greeting == 0x35 || greeting == 0x34) else {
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

    private static func waitForHelperExit(pid: pid_t, graceDeciseconds: Int = 30) {
        // Give helper time to exit naturally after control socket closes, then SIGTERM.
        for _ in 0..<graceDeciseconds {
            var status: Int32 = 0
            let r = waitpid(pid, &status, WNOHANG)
            if r == pid || (r < 0 && errno == ECHILD) { return }
            usleep(100_000)
        }
        if kill(pid, SIGTERM) != 0 {
            let err = errno
            if err == ESRCH { return }
            // sudo runs the root-owned launcher, so EPERM is expected for unprivileged kill.
            // Closing controlFd already signaled t2u-share-launcher to restore sysctls and exit.
            if err == EPERM {
                for _ in 0..<20 {
                    var status: Int32 = 0
                    let r = waitpid(pid, &status, WNOHANG)
                    if r == pid || (r < 0 && errno == ECHILD) { return }
                    usleep(100_000)
                }
                return
            }
        }
        for _ in 0..<10 {
            var status: Int32 = 0
            let r = waitpid(pid, &status, WNOHANG)
            if r == pid || (r < 0 && errno == ECHILD) { return }
            usleep(100_000)
        }
    }

    func cleanup() {
        closeControlInParent()
        if helperPid > 0 {
            let pid = helperPid
            helperPid = 0
            DispatchQueue.global(qos: .utility).async {
                ShareBrokerSession.waitForHelperExit(pid: pid)
            }
        }
        if let p = sockPath { unlink(p); sockPath = nil }
        if let d = tempDir { rmdir(d); tempDir = nil }
    }

    func cleanupSynchronously() {
        closeControlInParent()
        if helperPid > 0 {
            let pid = helperPid
            helperPid = 0
            ShareBrokerSession.waitForHelperExit(pid: pid)
        }
        if let p = sockPath { unlink(p); sockPath = nil }
        if let d = tempDir { rmdir(d); tempDir = nil }
    }
}

// MARK: - Subprocess Runner with Explicit FD Inheritance (posix_spawn)

final class DriverProcess {
    private(set) var pid: pid_t = 0
    private var stdinWriteFd: Int32 = -1
    private var stdinSource: DispatchSourceWrite?
    private var stdinBuffer = Data()
    private var stdinCloseRequested = false
    private var stdoutSource: DispatchSourceRead?
    private var stderrSource: DispatchSourceRead?
    private var stdoutBuf = Data()
    private var stderrBuf = Data()
    private var stdoutEOF = false
    private var stderrEOF = false
    private var running = false
    private var generation: UInt64 = 0
    private var stopEscalation: DispatchWorkItem?
    private let lock = NSLock()
    // Serial queue owns all pipe buffers, read/write sources, and stdin flushing.
    private let ioQueue = DispatchQueue(label: "com.rtl8821au.t2u.driver.io")
    private let ioQueueKey = DispatchSpecificKey<UInt8>()

    private static let maxStdinBufferBytes = 1_048_576
    private static let maxPassphraseUTF8Bytes = 255

    init() {
        ioQueue.setSpecific(key: ioQueueKey, value: 1)
    }

    deinit {
        stopEscalation?.cancel()
        stopEscalation = nil
        if let src = stdinSource {
            stdinSource = nil
            let fdToClose = stdinWriteFd
            stdinWriteFd = -1
            if fdToClose >= 0 {
                src.setCancelHandler { close(fdToClose) }
            }
            src.cancel()
        } else if stdinWriteFd >= 0 {
            close(stdinWriteFd)
            stdinWriteFd = -1
        }
        if let src = stdoutSource {
            stdoutSource = nil
            src.cancel()
        }
        if let src = stderrSource {
            stderrSource = nil
            src.cancel()
        }
        if running && pid > 0 {
            let target = pid
            running = false
            pid = 0
            _ = kill(target, SIGTERM)
            var status: Int32 = 0
            let deadline = Date().addingTimeInterval(0.3)
            while Date() < deadline {
                let r = waitpid(target, &status, WNOHANG)
                if r == target || (r < 0 && errno == ECHILD) { break }
                usleep(10_000)
            }
        }
    }

    private func onIOQueue() -> Bool {
        DispatchQueue.getSpecific(key: ioQueueKey) != nil
    }

    /// Wait for queued exit teardown without deadlocking if already on ioQueue.
    private func joinIOQueue() {
        if !onIOQueue() { ioQueue.sync {} }
    }

    var isRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return running
    }

    /// Blocking full write loop used only before spawn for the small passphrase pipe payload.
    private static func writeAll(fd: Int32, bytes: [UInt8]) -> Bool {
        guard !bytes.isEmpty else { return true }
        var offset = 0
        var stalls = 0
        while offset < bytes.count {
            let n = bytes.withUnsafeBytes { raw -> Int in
                Darwin.write(fd, raw.baseAddress!.advanced(by: offset), bytes.count - offset)
            }
            if n > 0 { offset += n; stalls = 0; continue }
            if n < 0 && errno == EINTR { continue }
            if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                stalls += 1
                if stalls > 500 { return false }
                var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                let pr = poll(&pfd, 1, 10)
                if pr < 0 && errno != EINTR { return false }
                continue
            }
            return false
        }
        return true
    }

    func start(
        executable: String,
        args: [String],
        passphrase: String? = nil,
        extraInheritFd: Int32? = nil,
        withStdinPipe: Bool = false,
        onStdoutLine: @escaping (String) -> Void,
        onStderrLine: @escaping (String) -> Void,
        onExit: @escaping (Int32) -> Void
    ) -> Bool {
        lock.lock()
        let busy = running
        lock.unlock()
        if busy { return false }
        if let secret = passphrase,
           secret.utf8.count > DriverProcess.maxPassphraseUTF8Bytes ||
           secret.contains("\n") || secret.contains("\r") {
            return false
        }
        var inPipe: [Int32] = [-1, -1]
        var outPipe: [Int32] = [-1, -1]
        var errPipe: [Int32] = [-1, -1]
        if withStdinPipe {
            guard pipe(&inPipe) == 0 else { return false }
        }
        guard pipe(&outPipe) == 0 else {
            if inPipe[0] >= 0 { close(inPipe[0]); close(inPipe[1]) }
            return false
        }
        guard pipe(&errPipe) == 0 else {
            if inPipe[0] >= 0 { close(inPipe[0]); close(inPipe[1]) }
            close(outPipe[0]); close(outPipe[1])
            return false
        }

        var secPipe: [Int32] = [-1, -1]
        var fullArgs = [executable] + args
        if let secret = passphrase {
            guard pipe(&secPipe) == 0 else {
                if inPipe[0] >= 0 { close(inPipe[0]); close(inPipe[1]) }
                close(outPipe[0]); close(outPipe[1])
                close(errPipe[0]); close(errPipe[1])
                return false
            }
            _ = fcntl(secPipe[1], F_SETNOSIGPIPE, 1)
            let secFlags = fcntl(secPipe[1], F_GETFL)
            guard secFlags >= 0, fcntl(secPipe[1], F_SETFL, secFlags | O_NONBLOCK) == 0 else {
                close(secPipe[0])
                close(secPipe[1])
                secPipe[0] = -1
                secPipe[1] = -1
                if inPipe[0] >= 0 { close(inPipe[0]); close(inPipe[1]) }
                close(outPipe[0]); close(outPipe[1])
                close(errPipe[0]); close(errPipe[1])
                return false
            }
            var payload = Array((secret + "\n").utf8)
            let wrote = DriverProcess.writeAll(fd: secPipe[1], bytes: payload)
            for i in payload.indices { payload[i] = 0 }
            close(secPipe[1])
            secPipe[1] = -1
            if !wrote {
                close(secPipe[0])
                secPipe[0] = -1
                if inPipe[0] >= 0 { close(inPipe[0]); close(inPipe[1]) }
                close(outPipe[0]); close(outPipe[1])
                close(errPipe[0]); close(errPipe[1])
                return false
            }
            fullArgs.insert("--passphrase-fd", at: 1)
            fullArgs.insert(String(secPipe[0]), at: 2)
        }

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        if withStdinPipe {
            posix_spawn_file_actions_adddup2(&actions, inPipe[0], STDIN_FILENO)
        } else {
            posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
        }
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
        if inPipe[0] >= 0 { close(inPipe[0]) }
        close(outPipe[1])
        close(errPipe[1])
        if secPipe[0] >= 0 { close(secPipe[0]) }

        guard rc == 0 else {
            if inPipe[1] >= 0 { close(inPipe[1]) }
            close(outPipe[0])
            close(errPipe[0])
            return false
        }

        if inPipe[1] >= 0 {
            _ = fcntl(inPipe[1], F_SETNOSIGPIPE, 1)
            let cur = fcntl(inPipe[1], F_GETFL)
            if cur >= 0 { _ = fcntl(inPipe[1], F_SETFL, cur | O_NONBLOCK) }
        }

        // Drain any prior run's teardown before resetting the shared pipe state.
        ioQueue.sync {
            self.closeStdinNowOnIOQueue()
            if let src = self.stdoutSource {
                self.stdoutSource = nil
                src.cancel()
            }
            if let src = self.stderrSource {
                self.stderrSource = nil
                src.cancel()
            }
            self.stdoutBuf.removeAll(keepingCapacity: false)
            self.stderrBuf.removeAll(keepingCapacity: false)
            self.stdoutEOF = false
            self.stderrEOF = false
            self.stdinCloseRequested = false
        }

        lock.lock()
        generation &+= 1
        let runGeneration = generation
        pid = childPid
        stdinWriteFd = inPipe[1]
        running = true
        stopEscalation?.cancel()
        stopEscalation = nil
        lock.unlock()

        _ = fcntl(outPipe[0], F_SETFL, O_NONBLOCK)
        _ = fcntl(errPipe[0], F_SETFL, O_NONBLOCK)

        let queue = ioQueue
        let outSrc = DispatchSource.makeReadSource(fileDescriptor: outPipe[0], queue: queue)
        outSrc.setEventHandler { [weak self] in
            guard let self, !self.stdoutEOF else { return }
            self.drainFD(outPipe[0], isStdout: true, handler: onStdoutLine)
        }
        outSrc.setCancelHandler { close(outPipe[0]) }
        stdoutSource = outSrc
        outSrc.resume()

        let errSrc = DispatchSource.makeReadSource(fileDescriptor: errPipe[0], queue: queue)
        errSrc.setEventHandler { [weak self] in
            guard let self, !self.stderrEOF else { return }
            self.drainFD(errPipe[0], isStdout: false, handler: onStderrLine)
        }
        errSrc.setCancelHandler { close(errPipe[0]) }
        stderrSource = errSrc
        errSrc.resume()

        DispatchQueue.global(qos: .utility).async { [weak self] in
            var status: Int32 = 0
            while waitpid(childPid, &status, 0) < 0 && errno == EINTR {}
            let exitCode: Int32 = (status & 0x7f) == 0 ? ((status >> 8) & 0xff) : (128 + (status & 0x7f))
            guard let self else { return }
            self.lock.lock()
            let owned = self.running && self.pid == childPid && self.generation == runGeneration
            if owned {
                let pendingStop = self.stopEscalation
                self.stopEscalation = nil
                // Queue teardown before clearing `running`, so a start() that sees
                // !isRunning and syncs on ioQueue waits behind this teardown.
                queue.async {
                    self.closeStdinNowOnIOQueue()
                    if !self.stdoutEOF {
                        self.finalDrain(outPipe[0], isStdout: true, handler: onStdoutLine)
                    }
                    if !self.stderrEOF {
                        self.finalDrain(errPipe[0], isStdout: false, handler: onStderrLine)
                    }
                    DispatchQueue.main.async { onExit(exitCode) }
                }
                self.running = false
                self.pid = 0
                self.lock.unlock()
                pendingStop?.cancel()
            } else {
                self.lock.unlock()
                DispatchQueue.main.async { onExit(exitCode) }
            }
        }
        return true
    }

    func writeStdinLine(_ line: String) {
        let payload = Data((line.hasSuffix("\n") ? line : line + "\n").utf8)
        ioQueue.async { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let open = self.running && self.stdinWriteFd >= 0 && !self.stdinCloseRequested
            let canAppend = open && (self.stdinBuffer.count + payload.count <= DriverProcess.maxStdinBufferBytes)
            if canAppend { self.stdinBuffer.append(payload) }
            self.lock.unlock()
            if open { self.flushStdinOnIOQueue() }
        }
    }

    /// Runs on ioQueue. Writes buffered bytes without dropping any on short writes/EINTR/EAGAIN.
    private func flushStdinOnIOQueue() {
        lock.lock()
        let fd = stdinWriteFd
        let open = running
        let pending = stdinBuffer
        lock.unlock()
        guard fd >= 0, open else { return }
        guard !pending.isEmpty else {
            lock.lock()
            let closeNow = stdinCloseRequested
            lock.unlock()
            if closeNow { closeStdinNowOnIOQueue() } else { cancelStdinWriteSource() }
            return
        }
        var offset = 0
        var wouldBlock = false
        let bytes = [UInt8](pending)
        while offset < bytes.count {
            let n = bytes.withUnsafeBytes { raw -> Int in
                Darwin.write(fd, raw.baseAddress!.advanced(by: offset), bytes.count - offset)
            }
            if n > 0 { offset += n; continue }
            if n < 0 && errno == EINTR { continue }
            if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                wouldBlock = true
                break
            }
            // EPIPE or fatal fd error: child is gone; discard remaining bytes.
            offset = bytes.count
            break
        }
        lock.lock()
        if fd == stdinWriteFd {
            if offset >= pending.count {
                stdinBuffer.removeAll(keepingCapacity: true)
            } else if offset > 0 {
                stdinBuffer.removeFirst(offset)
            }
        }
        let remaining = !stdinBuffer.isEmpty && running && stdinWriteFd == fd
        let closeNow = !remaining && stdinCloseRequested
        lock.unlock()
        if closeNow {
            closeStdinNowOnIOQueue()
        } else if remaining && wouldBlock {
            armStdinWriteSource(fd: fd)
        } else if !remaining {
            cancelStdinWriteSource()
        }
    }

    private func armStdinWriteSource(fd: Int32) {
        if stdinSource != nil { return }
        let src = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: ioQueue)
        src.setEventHandler { [weak self] in
            self?.flushStdinOnIOQueue()
        }
        src.setCancelHandler {}
        stdinSource = src
        src.resume()
    }

    private func cancelStdinWriteSource() {
        if let src = stdinSource {
            stdinSource = nil
            src.cancel()
        }
    }

    /// Close stdin immediately, discarding any pending buffered bytes (used on process teardown).
    private func closeStdinNowOnIOQueue() {
        cancelStdinWriteSource()
        lock.lock()
        if stdinWriteFd >= 0 {
            close(stdinWriteFd)
            stdinWriteFd = -1
        }
        stdinBuffer.removeAll(keepingCapacity: false)
        stdinCloseRequested = false
        lock.unlock()
    }

    private func requestStdinCloseOnIOQueue() {
        lock.lock()
        let open = running && stdinWriteFd >= 0
        if !open {
            lock.unlock()
            closeStdinNowOnIOQueue()
            return
        }
        stdinCloseRequested = true
        let empty = stdinBuffer.isEmpty
        lock.unlock()
        if empty {
            closeStdinNowOnIOQueue()
        } else {
            flushStdinOnIOQueue()
        }
    }

    /// Request stdin close after all buffered bytes have been written to the pipe.
    func closeStdin() {
        if onIOQueue() {
            requestStdinCloseOnIOQueue()
        } else {
            ioQueue.sync { self.requestStdinCloseOnIOQueue() }
        }
    }

    private func drainFD(_ fd: Int32, isStdout: Bool, handler: @escaping (String) -> Void) {
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            if isStdout ? stdoutEOF : stderrEOF { return }
            let n = Darwin.read(fd, &chunk, chunk.count)
            if n > 0 {
                let data = Data(chunk[0..<n])
                if isStdout {
                    stdoutBuf.append(data)
                    emitLines(&stdoutBuf, handler: handler)
                } else {
                    stderrBuf.append(data)
                    emitLines(&stderrBuf, handler: handler)
                }
                continue
            }
            if n == 0 {
                finishReadStream(isStdout: isStdout, handler: handler)
                return
            }
            if errno == EINTR { continue }
            if errno == EAGAIN || errno == EWOULDBLOCK { return }
            finishReadStream(isStdout: isStdout, handler: handler)
            return
        }
    }

    /// Final bounded read after the child exited; delivers trailing unterminated data, then EOF.
    private func finalDrain(_ fd: Int32, isStdout: Bool, handler: @escaping (String) -> Void) {
        if isStdout ? stdoutEOF : stderrEOF { return }
        var chunk = [UInt8](repeating: 0, count: 4096)
        var total = 0
        while total < 4 * 1024 * 1024 {
            let n = Darwin.read(fd, &chunk, chunk.count)
            if n > 0 {
                total += n
                let data = Data(chunk[0..<n])
                if isStdout {
                    stdoutBuf.append(data)
                    emitLines(&stdoutBuf, handler: handler)
                } else {
                    stderrBuf.append(data)
                    emitLines(&stderrBuf, handler: handler)
                }
                continue
            }
            if n < 0 && errno == EINTR { continue }
            break
        }
        finishReadStream(isStdout: isStdout, handler: handler)
    }

    private func finishReadStream(isStdout: Bool, handler: @escaping (String) -> Void) {
        if isStdout {
            if stdoutEOF { return }
            stdoutEOF = true
            flushRemainder(&stdoutBuf, handler: handler)
            let src = stdoutSource
            stdoutSource = nil
            src?.cancel()
        } else {
            if stderrEOF { return }
            stderrEOF = true
            flushRemainder(&stderrBuf, handler: handler)
            let src = stderrSource
            stderrSource = nil
            src?.cancel()
        }
    }

    private func flushRemainder(_ buf: inout Data, handler: @escaping (String) -> Void) {
        guard !buf.isEmpty else { return }
        let line = String(decoding: buf, as: UTF8.self)
        buf.removeAll(keepingCapacity: false)
        DispatchQueue.main.async { handler(line) }
    }

    private func emitLines(_ buf: inout Data, handler: @escaping (String) -> Void) {
        var cursor = buf.startIndex
        var lines: [String] = []
        while let nl = buf[cursor...].firstIndex(of: 0x0a) {
            lines.append(String(decoding: buf[cursor..<nl], as: UTF8.self))
            cursor = buf.index(after: nl)
        }
        guard cursor > buf.startIndex else { return }
        if cursor == buf.endIndex {
            buf.removeAll(keepingCapacity: true)
        } else {
            buf.removeSubrange(buf.startIndex..<cursor)
        }
        DispatchQueue.main.async {
            for line in lines { handler(line) }
        }
    }

    func stopSynchronously(timeoutSeconds: TimeInterval = 2.0) {
        closeStdin()
        lock.lock()
        let target = pid
        let active = running
        let gen = generation
        stopEscalation?.cancel()
        stopEscalation = nil
        if active && target > 0 { _ = kill(target, SIGINT) }
        lock.unlock()
        guard active && target > 0 else {
            joinIOQueue()
            return
        }
        let deadline = Date().addingTimeInterval(max(0, timeoutSeconds))
        var alive = true
        while Date() < deadline {
            lock.lock()
            alive = running && pid == target && generation == gen
            lock.unlock()
            if !alive { break }
            usleep(20_000)
        }
        if alive {
            lock.lock()
            alive = running && pid == target && generation == gen
            if alive { _ = kill(target, SIGTERM) }
            lock.unlock()
            if alive {
                let termDeadline = Date().addingTimeInterval(0.5)
                while Date() < termDeadline {
                    lock.lock()
                    alive = running && pid == target && generation == gen
                    lock.unlock()
                    if !alive { break }
                    usleep(10_000)
                }
            }
        }
        joinIOQueue()
    }

    func stopGracefully() {
        lock.lock()
        let target = pid
        let active = running
        let gen = generation
        if active && target > 0 { _ = kill(target, SIGINT) }
        stopEscalation?.cancel()
        var work: DispatchWorkItem?
        if active && target > 0 {
            let item = DispatchWorkItem { [weak self] in
                guard let self else { return }
                self.lock.lock()
                if self.running && self.pid == target && self.generation == gen {
                    _ = kill(target, SIGTERM)
                }
                self.lock.unlock()
            }
            work = item
            stopEscalation = item
        }
        lock.unlock()
        if let work {
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 4.0, execute: work)
        }
    }

    func terminateSynchronously(timeoutMs: Int = 800) {
        closeStdin()
        lock.lock()
        let target = pid
        let active = running
        if active && target > 0 { _ = kill(target, SIGTERM) }
        lock.unlock()
        if active && target > 0 {
            let deadline = Date().addingTimeInterval(Double(max(0, timeoutMs)) / 1000.0)
            var alive = true
            while Date() < deadline {
                lock.lock()
                alive = running && pid == target
                lock.unlock()
                if !alive { break }
                usleep(20_000)
            }
            if alive {
                lock.lock()
                alive = running && pid == target
                if alive { _ = kill(target, SIGKILL) }
                lock.unlock()
                if alive {
                    let killDeadline = Date().addingTimeInterval(0.2)
                    while Date() < killDeadline {
                        lock.lock()
                        alive = running && pid == target
                        lock.unlock()
                        if !alive { break }
                        usleep(10_000)
                    }
                }
            }
        }
        // If the process exited, its teardown was queued before running became false.
        // Join it so trailing output is flushed before this synchronous call returns.
        joinIOQueue()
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

enum AdapterMode {
    case idle
    case scanning
    case survey(channels: String, width: String)
    case connected(ssid: String, channel: Int)
    case hotspot(ssid: String, channel: Int, width: String, shared: Bool)
    case monitor(channel: String, width: String)
    case ibss(ssid: String, channel: Int)
    case p2p(label: String)
}

private final class CaptiveRedirectBlocker: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var _redirectURL: URL?
    private let onBlocked: ((URL) -> Void)?

    init(onBlocked: ((URL) -> Void)? = nil) {
        self.onBlocked = onBlocked
    }

    var redirectURL: URL? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _redirectURL
        }
        set {
            lock.lock()
            _redirectURL = newValue
            lock.unlock()
        }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        if let url = request.url {
            if isAllowedCaptiveRedirectURL(url) {
                redirectURL = url
            } else {
                onBlocked?(url)
            }
        }
        completionHandler(nil)
    }
}

// MARK: - Activity Log Window

final class LogWindowController: NSWindowController {
    private let textView = NSTextView()
    private let maxLines = 2000
    private let maxChars = 256 * 1024
    private var lineCount = 0
    private static let logAttributes: [NSAttributedString.Key: Any] = [
        .font: NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular),
        .foregroundColor: NSColor.labelColor,
    ]
    private let timestampFormatter: DateFormatter = {
        let fmt = DateFormatter()
        fmt.dateStyle = .none
        fmt.timeStyle = .medium
        return fmt
    }()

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
        let stamp = timestampFormatter.string(from: Date())
        let entry = "[\(stamp)] \(line)\n"
        guard let storage = textView.textStorage else { return }
        storage.append(NSAttributedString(string: entry, attributes: LogWindowController.logAttributes))
        lineCount += 1
        if lineCount > maxLines || storage.length > maxChars {
            let str = storage.string as NSString
            var cut = 0
            var dropped = 0
            if storage.length > maxChars {
                let target = storage.length - maxChars
                let nlRange = str.range(of: "\n", options: [], range: NSRange(location: target, length: str.length - target))
                cut = nlRange.location != NSNotFound ? nlRange.location + 1 : target
                str.substring(with: NSRange(location: 0, length: cut)).utf8.forEach { if $0 == 0x0a { dropped += 1 } }
            }
            while lineCount - dropped > maxLines && cut < str.length {
                let nlRange = str.range(of: "\n", options: [], range: NSRange(location: cut, length: str.length - cut))
                if nlRange.location == NSNotFound { break }
                cut = nlRange.location + 1
                dropped += 1
            }
            if cut > 0 {
                storage.deleteCharacters(in: NSRange(location: 0, length: cut))
                lineCount = max(0, lineCount - dropped)
            }
        }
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
    private var dashboardProcess: DriverProcess?
    private var dashboardPort: UInt16?
    private var dashboardStartupTimeout: DispatchWorkItem?
    private var dashboardHistory: [String] = []
    private let maxDashboardHistory = 200
    private let maxNetworks = 256
    private let maxP2pPeers = 128
    private let maxNeighborBssids = 128
    private var shareBroker: ShareBrokerSession?
    private var keychainPresenceTimer: Timer?
    private var menuRebuildWorkItem: DispatchWorkItem?
    private var lastMenuRebuildTime: TimeInterval = 0
    private let minMenuRebuildInterval: TimeInterval = 0.35

    private var adapterPresent = false
    private var userStoppedSession = false
    private var isSleeping = false
    private var waitingForWakeReconnect = false
    private var wakeGeneration: UInt64 = 0
    private var wakeRetryCount = 0
    private var wakeReconnectWorkItem: DispatchWorkItem?
    private var wakeTimeoutWorkItem: DispatchWorkItem?
    private var autoConnectWorkItem: DispatchWorkItem?
    private var pendingAutoConnectAfterScan = false
    private var activeConnectionProfile: SavedProfile?
    private var resumeAfterWake: SavedProfile?
    private var savedProfiles: [SavedProfile] = []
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
    private var lastCsaInfo = ""
    private var lastAcsInfo = ""
    private var lastAnqpInfo = ""
    private var lastRoamInfo = ""
    private var lastSurveyInfo = ""
    private var apClients = 0
    private var captivePortalCheckedForSession = false
    private var captivePortalFailures = 0
    private var captivePortalDetected = false
    private var captivePortalURL = URL(string: "http://captive.apple.com/hotspot-detect.html")!
    private var captivePortalTask: URLSessionDataTask?
    private var captivePortalRedirectBlocker: CaptiveRedirectBlocker?
    private var captivePortalSession: URLSession?
    private weak var hotspotPmfPopup: NSPopUpButton?
    private weak var hotspotPassField: NSSecureTextField?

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

    private var dashboardScriptPath: String {
        if let res = Bundle.main.resourceURL?.appendingPathComponent("t2u-dashboard.py").path,
           FileManager.default.fileExists(atPath: res) {
            return res
        }
        return repoRoot.appendingPathComponent("scripts/t2u-dashboard.py").path
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        loadSavedProfiles()
        KeychainStore.refreshPresence { [weak self] in
            guard let self else { return }
            self.rebuildMenu()
            if self.adapterPresent { self.scheduleAutoConnectIfEligible() }
        }
        keychainPresenceTimer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { _ in
            KeychainStore.refreshPresence()
        }

        // Consume launchd com.apple.iokit.matching USB attach events cleanly so launchd
        // auto-starts the app on plug-in without respawning in a loop.
        xpc_set_event_stream_handler("com.apple.iokit.matching", DispatchQueue.main) { [weak self] _ in
            self?.logWindow.append("launchd USB attach trigger received (2357:0120)")
        }

        let wsCenter = NSWorkspace.shared.notificationCenter
        wsCenter.addObserver(self, selector: #selector(handleWillSleep(_:)), name: NSWorkspace.willSleepNotification, object: nil)
        wsCenter.addObserver(self, selector: #selector(handleDidWake(_:)), name: NSWorkspace.didWakeNotification, object: nil)
        wsCenter.addObserver(self, selector: #selector(handleWillPowerOff(_:)), name: NSWorkspace.willPowerOffNotification, object: nil)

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
                        self.pendingAutoConnectAfterScan = false
                        if !self.isSleeping && !self.waitingForWakeReconnect {
                            self.userStoppedSession = false
                            self.resumeAfterWake = nil
                        }
                        self.activeProcess?.stopGracefully()
                        self.shareBroker?.cleanup()
                        self.shareBroker = nil
                        self.resetLiveState()
                    } else {
                        self.userStoppedSession = false
                        if self.waitingForWakeReconnect && self.resumeAfterWake != nil {
                            self.scheduleWakeReconnectAttempt(delay: 0.8, generation: self.wakeGeneration)
                        } else {
                            self.scheduleAutoConnectIfEligible()
                        }
                    }
                }
                self.updateStatusIcon()
                self.rebuildMenu()
            }
        }
    }

    private func cancelWakeTimers() {
        wakeReconnectWorkItem?.cancel()
        wakeReconnectWorkItem = nil
        wakeTimeoutWorkItem?.cancel()
        wakeTimeoutWorkItem = nil
    }

    func applicationWillTerminate(_ notification: Notification) {
        keychainPresenceTimer?.invalidate()
        keychainPresenceTimer = nil
        menuRebuildWorkItem?.cancel()
        menuRebuildWorkItem = nil
        autoConnectWorkItem?.cancel()
        autoConnectWorkItem = nil
        dashboardStartupTimeout?.cancel()
        dashboardStartupTimeout = nil
        cancelWakeTimers()
        NSWorkspace.shared.notificationCenter.removeObserver(self)
        cancelCaptivePortalProbe()
        activeProcess?.stopSynchronously(timeoutSeconds: 2.0)
        activeProcess = nil
        dashboardProcess?.terminateSynchronously()
        dashboardProcess = nil
        dashboardPort = nil
        shareBroker?.cleanupSynchronously()
        shareBroker = nil
    }

    @objc private func handleWillSleep(_ notification: Notification) {
        wakeGeneration &+= 1
        isSleeping = true
        waitingForWakeReconnect = false
        wakeRetryCount = 0
        cancelWakeTimers()
        autoConnectWorkItem?.cancel()
        autoConnectWorkItem = nil
        pendingAutoConnectAfterScan = false
        if activeProcess?.isRunning == true {
            if case .connected = mode, let activeProfile = activeConnectionProfile, !userStoppedSession {
                resumeAfterWake = activeProfile
                logWindow.append("System sleeping — saving “\(activeProfile.ssid)” and sending SIGINT to t2u")
            } else {
                resumeAfterWake = nil
                logWindow.append("System sleeping — sending SIGINT to t2u")
            }
            activeProcess?.stopGracefully()
        } else {
            resumeAfterWake = nil
        }
        cancelCaptivePortalProbe()
        shareBroker?.cleanup()
        shareBroker = nil
    }

    @objc private func handleDidWake(_ notification: Notification) {
        isSleeping = false
        wakeGeneration &+= 1
        let gen = wakeGeneration
        cancelWakeTimers()
        guard let target = resumeAfterWake, !userStoppedSession else {
            resumeAfterWake = nil
            return
        }
        waitingForWakeReconnect = true
        wakeRetryCount = 0
        logWindow.append("System woke — waiting for USB re-enumeration to resume “\(target.ssid)”…")
        scheduleWakeReconnectAttempt(delay: 1.5, generation: gen)
    }

    @objc private func handleWillPowerOff(_ notification: Notification) {
        wakeGeneration &+= 1
        isSleeping = true
        resumeAfterWake = nil
        waitingForWakeReconnect = false
        wakeRetryCount = 0
        cancelWakeTimers()
        autoConnectWorkItem?.cancel()
        autoConnectWorkItem = nil
        dashboardStartupTimeout?.cancel()
        dashboardStartupTimeout = nil
        cancelCaptivePortalProbe()
        activeProcess?.stopSynchronously(timeoutSeconds: 2.0)
        activeProcess = nil
        dashboardProcess?.terminateSynchronously()
        dashboardProcess = nil
        dashboardPort = nil
        shareBroker?.cleanupSynchronously()
        shareBroker = nil
    }

    private func scheduleWakeReconnectAttempt(delay: TimeInterval, generation: UInt64) {
        wakeReconnectWorkItem?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self,
                  generation == self.wakeGeneration,
                  !self.isSleeping,
                  self.waitingForWakeReconnect,
                  !self.userStoppedSession,
                  let target = self.resumeAfterWake else { return }
            self.wakeReconnectWorkItem = nil
            if self.activeProcess?.isRunning == true {
                if self.wakeRetryCount < 12 {
                    self.wakeRetryCount += 1
                    self.scheduleWakeReconnectAttempt(delay: 0.5, generation: generation)
                } else {
                    self.waitingForWakeReconnect = false
                    self.resumeAfterWake = nil
                    self.cancelWakeTimers()
                    self.logWindow.append("Wake resume timed out: previous driver session still running")
                }
                return
            }
            if self.usbWatcher?.checkConnectedNow() ?? self.adapterPresent {
                self.adapterPresent = true
                self.waitingForWakeReconnect = false
                self.resumeAfterWake = nil
                self.cancelWakeTimers()
                self.logWindow.append("Resuming “\(target.ssid)” (ch \(target.channel)) after wake")
                self.connectWithProfile(target, interactive: false)
            } else if self.wakeTimeoutWorkItem == nil {
                // Keep waiting briefly for slow USB re-enumeration; usbWatcher will also trigger us.
                let timeout = DispatchWorkItem { [weak self] in
                    guard let self,
                          generation == self.wakeGeneration,
                          self.waitingForWakeReconnect else { return }
                    self.wakeTimeoutWorkItem = nil
                    self.wakeReconnectWorkItem?.cancel()
                    self.wakeReconnectWorkItem = nil
                    self.waitingForWakeReconnect = false
                    self.resumeAfterWake = nil
                    self.logWindow.append("Wake resume timed out: adapter not re-enumerated")
                }
                self.wakeTimeoutWorkItem = timeout
                DispatchQueue.main.asyncAfter(deadline: .now() + 8.0, execute: timeout)
            }
        }
        wakeReconnectWorkItem = item
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: item)
    }

    private func loadSavedProfiles() {
        savedProfiles = ProfileStore.load()
        if savedProfiles.isEmpty, let legacy = Prefs.lastNetwork {
            let migrated = SavedProfile(
                ssid: legacy.ssid,
                channel: legacy.channel,
                security: legacy.security,
                bssid: legacy.bssid,
                pmf: Prefs.preferPmf ? "required" : nil,
                hwCrypto: Prefs.hwCrypto,
                randomMac: Prefs.randomMac,
                priority: 0,
                autoJoin: true
            )
            savedProfiles = [migrated]
            if persistSavedProfiles() {
                Prefs.lastNetwork = nil
            }
        }
    }

    @discardableResult
    private func persistSavedProfiles() -> Bool {
        do {
            try ProfileStore.save(savedProfiles)
            return true
        } catch {
            logWindow.append("[err] Failed to save profiles.json: \(error.localizedDescription)")
            return false
        }
    }

    private func preferredProfileForQuickConnect() -> SavedProfile? {
        return savedProfiles
            .sorted { $0.priority != $1.priority ? $0.priority > $1.priority : $0.ssid < $1.ssid }
            .first
    }

    private func scheduleAutoConnectIfEligible() {
        guard Prefs.autoConnect,
              !isSleeping,
              !waitingForWakeReconnect,
              activeProcess?.isRunning != true,
              !pendingAutoConnectAfterScan,
              !userStoppedSession else { return }

        let eligible = savedProfiles.filter { p in
            p.autoJoin && (!securityRequiresPassphrase(security: p.security, owe: p.owe) || KeychainStore.hasSavedSecret(ssid: p.ssid))
        }
        guard !eligible.isEmpty else { return }

        autoConnectWorkItem?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.autoConnectWorkItem = nil
            guard self.adapterPresent, !self.isSleeping, !self.waitingForWakeReconnect,
                  self.activeProcess?.isRunning != true, !self.pendingAutoConnectAfterScan,
                  !self.userStoppedSession, Prefs.autoConnect else { return }
            guard NSApp.modalWindow == nil else { // Don't take the adapter while a dialog is open.
                self.scheduleAutoConnectIfEligible()
                return
            }
            self.logWindow.append("Auto-connect: scanning to rank \(eligible.count) saved profile(s)…")
            self.networks.removeAll()
            self.pendingAutoConnectAfterScan = true
            self.launchDriver(args: ["scan", self.firmwarePath], newMode: .scanning)
        }
        autoConnectWorkItem = item
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8, execute: item)
    }

    private func finishAutoConnectScanIfNeeded() {
        guard pendingAutoConnectAfterScan else { return }
        pendingAutoConnectAfterScan = false
        guard adapterPresent, !isSleeping, !userStoppedSession, Prefs.autoConnect else { return }
        let ranked = rankAutoJoinCandidates(
            scanned: networks,
            profiles: savedProfiles,
            hasSecret: { KeychainStore.hasSavedSecret(ssid: $0) }
        )
        guard let best = ranked.first else {
            logWindow.append("Auto-connect: no eligible saved profiles visible in scan")
            return
        }
        var target = best.profile
        target.channel = best.network.channel
        target.bssid = best.network.bssid
        if target.security.isEmpty { target.security = best.network.security }
        logWindow.append("Auto-connect winner: “\(target.ssid)” (priority \(target.priority), \(best.network.rssi) dBm, ch \(best.network.channel))")
        connectWithProfile(target, interactive: false)
    }

    private func cancelCaptivePortalProbe() {
        captivePortalTask?.cancel()
        captivePortalTask = nil
        captivePortalSession?.invalidateAndCancel()
        captivePortalSession = nil
        captivePortalRedirectBlocker = nil
        captivePortalCheckedForSession = false
        captivePortalFailures = 0
        captivePortalDetected = false
        captivePortalURL = URL(string: "http://captive.apple.com/hotspot-detect.html")!
    }

    private func runCaptivePortalProbeIfNeeded() {
        guard Prefs.captivePortalCheck, !captivePortalCheckedForSession, !isSleeping else { return }
        captivePortalCheckedForSession = true
        let probeURL = URL(string: "http://captive.apple.com/hotspot-detect.html")!
        let blocker = CaptiveRedirectBlocker { [weak self] blockedURL in
            DispatchQueue.main.async {
                self?.logWindow.append("Blocked unsafe captive portal redirect: \(blockedURL.absoluteString)")
            }
        }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4.0
        config.timeoutIntervalForResource = 4.0
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.httpShouldSetCookies = false
        let session = URLSession(configuration: config, delegate: blocker, delegateQueue: nil)
        captivePortalRedirectBlocker = blocker
        captivePortalSession = session

        var req = URLRequest(url: probeURL)
        req.timeoutInterval = 4.0
        let task = session.dataTask(with: req) { [weak self] data, response, error in
            let redirect = blocker.redirectURL
            let statusCode = (response as? HTTPURLResponse)?.statusCode
            let body = data.flatMap { String(data: $0, encoding: .utf8) } ?? ""
            DispatchQueue.main.async {
                guard let self else { return }
                defer {
                    session.finishTasksAndInvalidate()
                    if self.captivePortalSession === session {
                        self.captivePortalSession = nil
                        self.captivePortalRedirectBlocker = nil
                        self.captivePortalTask = nil
                    }
                }
                guard case .connected = self.mode else { return }
                if let urlErr = error as? URLError, urlErr.code == .cancelled { return }
                guard let code = statusCode else {
                    self.captivePortalFailures += 1
                    self.captivePortalCheckedForSession = self.captivePortalFailures >= 3
                    if let error {
                        self.logWindow.append("Captive portal probe failed (\(self.captivePortalFailures)/3): \(error.localizedDescription)")
                    }
                    return
                }
                if isCaptivePortalResponse(statusCode: code, body: body) {
                    self.captivePortalDetected = true
                    self.captivePortalURL = redirect ?? probeURL
                    self.logWindow.append("Captive Portal Detected (HTTP \(code)) — open \(self.captivePortalURL.absoluteString)")
                    self.updateStatusIcon()
                    self.rebuildMenu()
                }
            }
        }
        captivePortalTask = task
        task.resume()
    }

    private func resetLiveState() {
        cancelCaptivePortalProbe()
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
        lastCsaInfo = ""
        lastAcsInfo = ""
        lastAnqpInfo = ""
        lastRoamInfo = ""
        apClients = 0
    }

    private func updateStatusIcon() {
        let symbolName: String
        if !adapterPresent {
            symbolName = "wifi.slash"
        } else {
            switch mode {
            case .idle: symbolName = "wifi"
            case .scanning, .survey, .ibss, .p2p: symbolName = "antenna.radiowaves.left.and.right"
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
            case .connected(_, _):
                let badge = captivePortalDetected ? " !" : ""
                btn.title = (liveRssi != nil ? " \(formatSignalDbm(liveRssi!))dBm" : " STA") + badge
            case .hotspot(_, _, let w, let shared): btn.title = shared ? " NAT \(w)" : " AP \(w)"
            case .monitor(let ch, _): btn.title = " MON \(ch)"
            case .survey: btn.title = " SURV"
            default: break
            }
            let detail = liveStatusSummary()
            btn.toolTip = detail.isEmpty ? "T2U Wi-Fi" : detail
        }
    }

    // MARK: - Menu Construction

    private func scheduleRebuildMenu() {
        if menuRebuildWorkItem != nil { return }
        let elapsed = ProcessInfo.processInfo.systemUptime - lastMenuRebuildTime
        if elapsed >= minMenuRebuildInterval {
            rebuildMenu()
            return
        }
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.menuRebuildWorkItem = nil
            self.rebuildMenu()
        }
        menuRebuildWorkItem = item
        DispatchQueue.main.asyncAfter(deadline: .now() + (minMenuRebuildInterval - elapsed), execute: item)
    }

    private func rebuildMenu() {
        menuRebuildWorkItem?.cancel()
        menuRebuildWorkItem = nil
        lastMenuRebuildTime = ProcessInfo.processInfo.systemUptime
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

        if captivePortalDetected {
            let portalItem = NSMenuItem(
                title: "Captive Portal Detected — Open Login",
                action: #selector(actionOpenCaptivePortal),
                keyEquivalent: ""
            )
            portalItem.target = self
            menu.addItem(portalItem)
        }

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
        for line in [lastCsaInfo, lastAcsInfo, lastAnqpInfo, lastRoamInfo, lastSurveyInfo] where !line.isEmpty {
            let ti = NSMenuItem(title: line, action: nil, keyEquivalent: "")
            ti.isEnabled = false
            menu.addItem(ti)
        }

        if activeProcess?.isRunning == true {
            let stopItem = NSMenuItem(title: "Stop Active Session", action: #selector(actionStop), keyEquivalent: ".")
            stopItem.target = self
            menu.addItem(stopItem)
        }

        menu.addItem(.separator())

        // Quick-connect saved profile when idle
        if let saved = preferredProfileForQuickConnect(), adapterPresent, activeProcess?.isRunning != true {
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
                let saved = KeychainStore.hasSavedSecret(ssid: net.ssid) ? " ★" : ""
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
        optMenu.autoenablesItems = false
        optMenu.addItem(makeToggle("Auto-Connect on Plug-in (Rank Saved Profiles)", state: Prefs.autoConnect, action: #selector(toggleAutoConnect)))
        optMenu.addItem(makeToggle("Detect Captive Portals", state: Prefs.captivePortalCheck, action: #selector(toggleCaptivePortalCheck)))
        optMenu.addItem(.separator())
        optMenu.addItem(makeToggle("Set as Default Route", state: Prefs.defaultRoute, action: #selector(toggleDefaultRoute)))
        optMenu.addItem(makeToggle("Auto-Configure macOS DNS", state: Prefs.autoDns, action: #selector(toggleAutoDns)))
        optMenu.addItem(makeToggle("Hardware AES Crypto Offload", state: Prefs.hwCrypto, action: #selector(toggleHwCrypto)))
        optMenu.addItem(makeToggle("Randomize MAC Address", state: Prefs.randomMac, action: #selector(toggleRandomMac)))
        optMenu.addItem(makeToggle("Prefer PMF (802.11w)", state: Prefs.preferPmf, action: #selector(togglePreferPmf)))
        optMenu.addItem(.separator())
        optMenu.addItem(makeToggle("Enhanced Open / OWE (--owe)", state: Prefs.stationOwe, action: #selector(toggleStationOwe)))
        optMenu.addItem(makeToggle("DFS Client Passive-First (--dfs-client)", state: Prefs.stationDfsClient, action: #selector(toggleStationDfsClient)))
        optMenu.addItem(makeToggle("Power Save (--power-save)", state: Prefs.stationPowerSave, action: #selector(toggleStationPowerSave)))
        optMenu.addItem(makeToggle("Fast Roaming / 802.11r FT (--ft)", state: Prefs.stationFt, action: #selector(toggleStationFt)))
        optMenu.addItem(.separator())
        let pcapLabel = Prefs.sidecarPcapPath.map { "Sidecar PCAP: \(URL(fileURLWithPath: $0).lastPathComponent)…" } ?? "Set Sidecar PCAP Path (--monitor-pcap)…"
        let sidecarItem = NSMenuItem(title: pcapLabel, action: #selector(actionChooseSidecarPcap), keyEquivalent: "")
        sidecarItem.target = self
        optMenu.addItem(sidecarItem)
        if Prefs.sidecarPcapPath != nil {
            let clearPcap = NSMenuItem(title: "Disable Sidecar PCAP", action: #selector(actionClearSidecarPcap), keyEquivalent: "")
            clearPcap.target = self
            optMenu.addItem(clearPcap)
        }
        optMenu.addItem(.separator())
        let profilesItem = NSMenuItem(title: "Saved Profiles (\(savedProfiles.count))", action: nil, keyEquivalent: "")
        let profilesMenu = NSMenu()
        profilesMenu.autoenablesItems = false
        if savedProfiles.isEmpty {
            let empty = NSMenuItem(title: "No saved profiles", action: nil, keyEquivalent: "")
            empty.isEnabled = false
            profilesMenu.addItem(empty)
        } else {
            for profile in savedProfiles.sorted(by: { $0.priority != $1.priority ? $0.priority > $1.priority : $0.ssid < $1.ssid }) {
                var flags: [String] = []
                if profile.owe { flags.append("OWE") }
                if profile.dfsClient { flags.append("DFS") }
                if profile.powerSave { flags.append("PS") }
                if profile.ft { flags.append("FT") }
                let flagText = flags.isEmpty ? "" : " " + flags.joined(separator: ",")
                let autoText = profile.autoJoin ? "Auto" : "Manual"
                let pi = NSMenuItem(title: "\(profile.ssid)  [\(profile.security)\(flagText) • P\(profile.priority) • \(autoText)]", action: nil, keyEquivalent: "")
                let sub = NSMenu()
                sub.autoenablesItems = false
                let connectItem = NSMenuItem(title: "Connect Now", action: #selector(actionConnectProfile(_:)), keyEquivalent: "")
                connectItem.target = self
                connectItem.representedObject = profile.ssid
                connectItem.isEnabled = adapterPresent && (activeProcess?.isRunning != true)
                sub.addItem(connectItem)
                let autoToggle = NSMenuItem(title: "Auto-Join Enabled", action: #selector(actionToggleProfileAutoJoin(_:)), keyEquivalent: "")
                autoToggle.target = self
                autoToggle.representedObject = profile.ssid
                autoToggle.state = profile.autoJoin ? .on : .off
                sub.addItem(autoToggle)
                let pHigh = NSMenuItem(title: "Priority: High (10)", action: #selector(actionSetProfilePriority(_:)), keyEquivalent: "")
                pHigh.target = self; pHigh.representedObject = ["ssid": profile.ssid, "priority": 10]
                pHigh.state = profile.priority == 10 ? .on : .off
                sub.addItem(pHigh)
                let pNorm = NSMenuItem(title: "Priority: Normal (0)", action: #selector(actionSetProfilePriority(_:)), keyEquivalent: "")
                pNorm.target = self; pNorm.representedObject = ["ssid": profile.ssid, "priority": 0]
                pNorm.state = profile.priority == 0 ? .on : .off
                sub.addItem(pNorm)
                let pLow = NSMenuItem(title: "Priority: Low (−10)", action: #selector(actionSetProfilePriority(_:)), keyEquivalent: "")
                pLow.target = self; pLow.representedObject = ["ssid": profile.ssid, "priority": -10]
                pLow.state = profile.priority == -10 ? .on : .off
                sub.addItem(pLow)
                sub.addItem(.separator())
                let forgetProf = NSMenuItem(title: "Forget Profile & Password", action: #selector(actionForgetProfile(_:)), keyEquivalent: "")
                forgetProf.target = self
                forgetProf.representedObject = profile.ssid
                sub.addItem(forgetProf)
                pi.submenu = sub
                profilesMenu.addItem(pi)
            }
        }
        profilesItem.submenu = profilesMenu
        optMenu.addItem(profilesItem)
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

        // Tools Submenu
        let toolsItem = NSMenuItem(title: "Tools", action: nil, keyEquivalent: "")
        let toolsMenu = NSMenu()
        toolsMenu.autoenablesItems = false
        let surveyItem = NSMenuItem(title: "Run Channel Survey…", action: #selector(actionRunSurvey), keyEquivalent: "")
        surveyItem.target = self
        surveyItem.isEnabled = adapterPresent && (activeProcess?.isRunning != true)
        toolsMenu.addItem(surveyItem)
        let dashTitle = dashboardProcess?.isRunning == true
            ? "Open Live Dashboard (\(dashboardPort.map { "Running on :\($0)" } ?? "Starting…"))"
            : "Open Live Dashboard"
        let dashItem = NSMenuItem(title: dashTitle, action: #selector(actionOpenDashboard), keyEquivalent: "")
        dashItem.target = self
        toolsMenu.addItem(dashItem)
        if dashboardProcess?.isRunning == true {
            let stopDash = NSMenuItem(title: "Stop Live Dashboard", action: #selector(actionStopDashboard), keyEquivalent: "")
            stopDash.target = self
            toolsMenu.addItem(stopDash)
        }
        toolsItem.submenu = toolsMenu
        menu.addItem(toolsItem)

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
        case .survey(let ch, let width):
            return "Channel survey: \(ch) (\(width) MHz)"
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
        applyDefaultMac: Bool = true,
        extraInheritFd: Int32? = nil,
        broker: ShareBrokerSession? = nil
    ) {
        guard activeProcess?.isRunning != true else {
            broker?.cleanup()
            if case .scanning = newMode { pendingAutoConnectAfterScan = false }
            logWindow.append("Adapter is busy; stop the current session first.")
            return
        }
        guard FileManager.default.isExecutableFile(atPath: driverBin) else {
            broker?.cleanup()
            pendingAutoConnectAfterScan = false
            showAlert(title: "Driver binary missing", message: "Could not find executable `t2u` at \(driverBin).")
            return
        }

        var fullArgs: [String] = []
        if useJson { fullArgs.append("--json") }
        if applyDefaultMac && Prefs.randomMac { fullArgs.append(contentsOf: ["--mac", "random"]) }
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
                let wasAutoScan = self.pendingAutoConnectAfterScan
                self.logWindow.append("driver exited with status \(code)")
                self.activeProcess = nil
                self.activeConnectionProfile = nil
                self.shareBroker?.cleanup()
                self.shareBroker = nil
                self.resetLiveState()
                self.updateStatusIcon()
                self.rebuildMenu()
                if wasAutoScan {
                    self.finishAutoConnectScanIfNeeded()
                }
            }
        )
        // Parent no longer needs the inherited broker FD once child has spawned
        broker?.closeControlInParent()
        if !ok {
            pendingAutoConnectAfterScan = false
            activeProcess = nil
            activeConnectionProfile = nil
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
            if dashboardHistory.count >= maxDashboardHistory {
                dashboardHistory.removeFirst()
            }
            dashboardHistory.append(line)
            dashboardProcess?.writeStdinLine(line)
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
                if rssi > networks[idx].rssi {
                    networks[idx] = candidate
                    networks.sort { $0.rssi > $1.rssi }
                }
            } else if networks.count < maxNetworks || rssi > networks[networks.count - 1].rssi {
                networks.append(candidate)
                networks.sort { $0.rssi > $1.rssi }
                if networks.count > maxNetworks {
                    networks.removeSubrange(maxNetworks...)
                }
            }
            scheduleRebuildMenu()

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
                activeConnectionProfile?.channel = ch
            }
            if let igi = obj["igi"] as? Int { liveIgi = igi }
            if let fa = obj["fa"] as? Int { liveFa = fa }
            if let th = obj["thermal"] as? Int { liveThermal = th }
            if (obj["state"] as? String) == "connected" {
                runCaptivePortalProbeIfNeeded()
            }
            updateStatusIcon()
            rebuildMenu()

        case "csa", "csa_switch":
            if case .csaSwitch(_, let toCh, let width, let text) = parseTelemetrySummary(event: event, obj: obj) {
                lastCsaInfo = text
                if let width { liveWidth = width }
                logWindow.append(text)
                if toCh > 0 {
                    switch mode {
                    case .connected(let ssid, _):
                        mode = .connected(ssid: ssid, channel: toCh)
                        activeConnectionProfile?.channel = toCh
                    case .hotspot(let ssid, _, let curW, let shared):
                        mode = .hotspot(ssid: ssid, channel: toCh, width: width.map(String.init) ?? curW, shared: shared)
                    default: break
                    }
                }
                updateStatusIcon()
                rebuildMenu()
            }

        case "acs_choice":
            if case .acsChoice(let ch, let width, let text) = parseTelemetrySummary(event: event, obj: obj) {
                lastAcsInfo = text
                if let width { liveWidth = width }
                if case .hotspot(let ssid, _, let curW, let shared) = mode {
                    mode = .hotspot(ssid: ssid, channel: ch, width: width.map(String.init) ?? curW, shared: shared)
                }
                logWindow.append(text)
                updateStatusIcon()
                rebuildMenu()
            }

        case "anqp":
            if case .anqp(let text) = parseTelemetrySummary(event: event, obj: obj) {
                lastAnqpInfo = text
                logWindow.append(text)
                rebuildMenu()
            }

        case "roam_candidate":
            if case .roamCandidate(let text) = parseTelemetrySummary(event: event, obj: obj) {
                lastRoamInfo = text
                logWindow.append(text)
                rebuildMenu()
            }

        case "survey":
            if case .survey(let text) = parseTelemetrySummary(event: event, obj: obj) {
                lastSurveyInfo = text
                logWindow.append(text)
                rebuildMenu()
            }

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
            if bssid != "unknown", !bssid.isEmpty,
               (liveNeighborBssids.contains(bssid) || liveNeighborBssids.count < maxNeighborBssids) {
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
                if !p2pPeers.contains(entry), p2pPeers.count < maxP2pPeers {
                    p2pPeers.append(entry)
                    logWindow.append("P2P peer: \(entry)")
                    scheduleRebuildMenu()
                }
            }

        default:
            logWindow.append("[json:\(event)] \(obj)")
        }
    }

    // MARK: - Actions

    @objc private func actionStop() {
        wakeGeneration &+= 1
        userStoppedSession = true
        pendingAutoConnectAfterScan = false
        waitingForWakeReconnect = false
        wakeRetryCount = 0
        resumeAfterWake = nil
        logWindow.append("Sending SIGINT to stop active session…")
        activeProcess?.stopGracefully()
    }

    @objc private func actionOpenCaptivePortal() {
        guard isAllowedCaptiveRedirectURL(captivePortalURL) else {
            logWindow.append("Blocked unsafe captive portal URL: \(captivePortalURL.absoluteString)")
            return
        }
        NSWorkspace.shared.open(captivePortalURL)
    }

    @objc private func actionReconnectSaved() {
        guard let saved = preferredProfileForQuickConnect() else { return }
        userStoppedSession = false
        connectWithProfile(saved, interactive: true)
    }

    @objc private func actionScan() {
        pendingAutoConnectAfterScan = false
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
        secPopup.addItems(withTitles: ["WPA2", "WPA3", "OWE", "Open"])
        let passField = NSSecureTextField(string: "")
        passField.placeholderString = "Passphrase (empty for Open/OWE)"

        stack.addArrangedSubview(ssidField)
        stack.addArrangedSubview(chField)
        stack.addArrangedSubview(secPopup)
        stack.addArrangedSubview(passField)
        alert.accessoryView = stack

        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let ssid = ssidField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ssid.isEmpty, let ch = Int(chField.stringValue.trimmingCharacters(in: .whitespaces)) else { return }
        guard !ssid.hasPrefix("-") else {
            showAlert(title: "Invalid network name", message: "Network names starting with '-' are not supported by the menu bar app; use the t2u CLI with '--'.")
            return
        }
        let sec = secPopup.titleOfSelectedItem ?? "WPA2"
        let secret = passField.stringValue
        if !secret.isEmpty && (secret.utf8.count > 255 || secret.contains("\n") || secret.contains("\r")) {
            showAlert(title: "Invalid passphrase", message: "Passphrase must be at most 255 UTF-8 bytes without line breaks.")
            return
        }
        if securityRequiresPassphrase(security: sec, owe: sec == "OWE") && !secret.isEmpty {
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
        let existing = savedProfiles.first(where: { $0.ssid == ssid })
        let secLower = security.lowercased()
        let owe = secLower == "owe" || (Prefs.stationOwe && secLower == "open")
        let profile = SavedProfile(
            ssid: ssid,
            channel: channel,
            security: owe ? "OWE" : security,
            bssid: bssid ?? existing?.bssid,
            pmf: Prefs.preferPmf ? "required" : nil,
            owe: owe,
            dfsClient: Prefs.stationDfsClient,
            powerSave: Prefs.stationPowerSave,
            ft: Prefs.stationFt,
            hwCrypto: Prefs.hwCrypto,
            randomMac: Prefs.randomMac,
            priority: existing?.priority ?? 0,
            autoJoin: existing?.autoJoin ?? true
        )
        connectWithProfile(profile, explicitPassphrase: explicitPassphrase, interactive: interactive)
    }

    private func connectWithProfile(
        _ profile: SavedProfile,
        explicitPassphrase: String? = nil,
        interactive: Bool = true
    ) {
        guard !profile.ssid.hasPrefix("-") else {
            showAlert(title: "Invalid network name", message: "Network names starting with '-' are not supported by the menu bar app; use the t2u CLI with '--'.")
            return
        }
        var passphrase: String? = explicitPassphrase
        let needsSecret = securityRequiresPassphrase(security: profile.security, owe: profile.owe)
        if needsSecret && passphrase == nil {
            if let saved = KeychainStore.load(ssid: profile.ssid) {
                passphrase = saved
            } else if interactive {
                let alert = NSAlert()
                alert.messageText = "Connect to “\(profile.ssid)”"
                alert.informativeText = "Enter the \(profile.security) password (stored securely in your macOS Keychain if checked)."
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
                if entered.utf8.count > 255 || entered.contains("\n") || entered.contains("\r") {
                    showAlert(title: "Invalid passphrase", message: "Passphrase must be at most 255 UTF-8 bytes without line breaks.")
                    return
                }
                if saveBox.state == .on {
                    _ = KeychainStore.save(ssid: profile.ssid, secret: entered)
                }
                passphrase = entered
            } else {
                return
            }
        }

        // Persist non-secret profile metadata in 0600 profiles.json.
        savedProfiles = ProfileStore.upsert(profile, in: savedProfiles)
        _ = persistSavedProfiles()
        activeConnectionProfile = profile

        let args = buildStaConnectArgs(
            firmwarePath: firmwarePath,
            ssid: profile.ssid,
            channel: profile.channel,
            security: profile.security,
            bssid: profile.bssid,
            pmf: profile.pmf,
            owe: profile.owe,
            dfsClient: profile.dfsClient,
            powerSave: profile.powerSave,
            ft: profile.ft,
            hwCrypto: profile.hwCrypto,
            randomMac: profile.randomMac,
            defaultRoute: Prefs.defaultRoute,
            autoDns: Prefs.autoDns,
            monitorPcapPath: Prefs.sidecarPcapPath
        )

        launchDriver(
            args: args,
            newMode: .connected(ssid: profile.ssid, channel: profile.channel),
            passphrase: needsSecret ? passphrase : nil,
            applyDefaultMac: false
        )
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

        let stack = NSStackView(frame: NSRect(x: 0, y: 0, width: 320, height: 236))
        stack.orientation = .vertical
        stack.spacing = 6

        let ssidField = NSTextField(string: shared ? "T2U-Share" : "T2U-Hotspot")
        let chPopup = NSPopUpButton()
        chPopup.addItems(withTitles: ["36", "44", "48", "1", "6", "11", "13"])
        let acsBox = NSButton(checkboxWithTitle: "Auto Channel Selection (--acs)", target: nil, action: nil)
        acsBox.state = .off
        let widthPopup = NSPopUpButton()
        widthPopup.addItems(withTitles: ["80", "40", "20"])
        let secPopup = NSPopUpButton()
        secPopup.addItems(withTitles: ["WPA2/WPA3", "WPA2", "WPA3", "OWE", "Open"])
        let pmfPopup = NSPopUpButton()
        pmfPopup.addItems(withTitles: ["Off", "Optional", "Required"])
        hotspotPmfPopup = pmfPopup
        let rateLimitField = NSTextField(string: "0")
        rateLimitField.placeholderString = "Per-STA rate limit kbps (0 = unlimited)"
        let pwField = NSSecureTextField(string: "")
        pwField.placeholderString = "Passphrase (8-63 chars; blank for Open/OWE)"
        hotspotPassField = pwField
        secPopup.target = self
        secPopup.action = #selector(hotspotSecurityChanged(_:))
        hotspotSecurityChanged(secPopup)

        stack.addArrangedSubview(ssidField)
        stack.addArrangedSubview(chPopup)
        stack.addArrangedSubview(acsBox)
        stack.addArrangedSubview(widthPopup)
        stack.addArrangedSubview(secPopup)
        stack.addArrangedSubview(pmfPopup)
        stack.addArrangedSubview(rateLimitField)
        stack.addArrangedSubview(pwField)
        alert.accessoryView = stack

        NSApp.activate(ignoringOtherApps: true)
        let modalResult = alert.runModal()
        hotspotPmfPopup = nil
        hotspotPassField = nil
        guard modalResult == .alertFirstButtonReturn else { return }
        let ssid = ssidField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ssid.isEmpty else { return }
        let chStr = chPopup.titleOfSelectedItem ?? "36"
        let ch = Int(chStr) ?? 36
        let useAcs = acsBox.state == .on
        var width = widthPopup.titleOfSelectedItem ?? "20"
        if !useAcs && ch <= 14 && width == "80" { width = "40" }
        let sec = secPopup.titleOfSelectedItem ?? "WPA2"
        let isOwe = sec == "OWE"
        let needsSecret = securityRequiresPassphrase(security: sec, owe: isOwe)
        let pmfSelection = (pmfPopup.titleOfSelectedItem ?? "Off").lowercased()
        let rateLimitText = rateLimitField.stringValue.trimmingCharacters(in: .whitespaces)
        let rateLimitKbps: Int
        if rateLimitText.isEmpty {
            rateLimitKbps = 0
        } else if let parsed = Int(rateLimitText), parsed >= 0 && parsed <= 1_000_000 {
            rateLimitKbps = parsed
        } else {
            showAlert(title: "Invalid rate limit", message: "Rate limit must be a number between 0 and 1,000,000 kbps.")
            return
        }
        let pw = pwField.stringValue
        if needsSecret {
            let isHexPmk = pw.utf8.count == 64 && pw.allSatisfy(\.isHexDigit)
            let validLength = (pw.utf8.count >= 8 && pw.utf8.count <= 63) || isHexPmk
            if !validLength || pw.contains("\n") || pw.contains("\r") {
                showAlert(title: "Invalid passphrase", message: "Hotspot passphrase must be 8 to 63 UTF-8 bytes (or 64 hex digits) without line breaks.")
                return
            }
        }
        guard !ssid.hasPrefix("-") else {
            showAlert(title: "Invalid network name", message: "Hotspot names starting with '-' are not supported by the menu bar app.")
            return
        }

        if shared {
            let broker = ShareBrokerSession()
            switch broker.start() {
            case .failure(let err):
                showAlert(title: "Failed to start NAT sharing helper", message: err.localizedDescription)
                return
            case .success(let controlFd):
                let args = buildHotspotArgs(
                    shared: true,
                    firmwarePath: firmwarePath,
                    ssid: ssid,
                    channel: chStr,
                    controlFd: controlFd,
                    width: width,
                    security: sec,
                    pmfSelection: pmfSelection,
                    acs: useAcs,
                    owe: isOwe,
                    staRateLimitKbps: rateLimitKbps,
                    hwCrypto: Prefs.hwCrypto
                )
                launchDriver(
                    args: args,
                    newMode: .hotspot(ssid: ssid, channel: ch, width: width, shared: true),
                    passphrase: needsSecret ? pw : nil,
                    extraInheritFd: controlFd,
                    broker: broker
                )
            }
        } else {
            let args = buildHotspotArgs(
                shared: false,
                firmwarePath: firmwarePath,
                ssid: ssid,
                channel: chStr,
                width: width,
                security: sec,
                pmfSelection: pmfSelection,
                acs: useAcs,
                owe: isOwe,
                staRateLimitKbps: rateLimitKbps,
                hwCrypto: Prefs.hwCrypto
            )
            launchDriver(
                args: args,
                newMode: .hotspot(ssid: ssid, channel: ch, width: width, shared: false),
                passphrase: needsSecret ? pw : nil
            )
        }
    }

    @objc private func hotspotSecurityChanged(_ sender: NSPopUpButton) {
        let sec = sender.titleOfSelectedItem ?? ""
        let pmfEnabled = sec != "Open" && sec != "WPA3" && sec != "OWE"
        hotspotPmfPopup?.isEnabled = pmfEnabled
        if !pmfEnabled { hotspotPmfPopup?.selectItem(withTitle: "Off") }
        let needsPw = securityRequiresPassphrase(security: sec, owe: sec == "OWE")
        hotspotPassField?.isEnabled = needsPw
        if !needsPw { hotspotPassField?.stringValue = "" }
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
        guard !ch.hasPrefix("-"), !ch.contains("/"), !ch.contains("..") else {
            showAlert(title: "Invalid channel", message: "Channel must not start with '-' or contain '/' or '..'.")
            return
        }
        let width = widthPopup.titleOfSelectedItem ?? "20"
        let hopText = hopField.stringValue.trimmingCharacters(in: .whitespaces)
        let hop: Int
        if hopText.isEmpty {
            hop = 0
        } else if let parsed = Int(hopText), parsed >= 0 && parsed <= 3_600_000 {
            hop = parsed
        } else {
            showAlert(title: "Invalid hop interval", message: "Hop interval must be between 0 and 3,600,000 ms.")
            return
        }
        let bpf = bpfField.stringValue.trimmingCharacters(in: .whitespaces)
        guard !bpf.hasPrefix("-") else {
            showAlert(title: "Invalid BPF filter", message: "BPF filter must not start with '-'.")
            return
        }

        let ts = Int(Date().timeIntervalSince1970)
        let outPath = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Downloads/t2u-ch\(ch.replacingOccurrences(of: ",", with: "_"))-\(ts).pcap").path

        var args = ["monitor", firmwarePath, ch, "0", outPath, bpf, width]
        if hop >= 10 { args.append(contentsOf: ["--hop", String(hop)]) }
        launchDriver(args: args, newMode: .monitor(channel: ch, width: width), useJson: false)
    }

    @objc private func actionWireshark() {
        let quotedExtcap = "'" + extcapPath.replacingOccurrences(of: "'", with: "'\\''") + "'"
        let installCmd = "mkdir -p ~/.config/wireshark/extcap && ln -sf \(quotedExtcap) ~/.config/wireshark/extcap/t2u-extcap.py"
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
        guard !name.isEmpty, !ch.isEmpty else { return }
        guard !name.hasPrefix("-"), name.utf8.count <= 22 else {
            showAlert(title: "Invalid P2P GO name", message: "Name must be 1 to 22 UTF-8 bytes and must not start with '-'.")
            return
        }
        guard !ch.hasPrefix("-") else {
            showAlert(title: "Invalid channel", message: "Channel must not start with '-'.")
            return
        }
        guard pw.utf8.count >= 8, pw.utf8.count <= 63, !pw.contains("\n"), !pw.contains("\r") else {
            showAlert(title: "Invalid passphrase", message: "P2P GO passphrase must be 8 to 63 UTF-8 bytes without line breaks.")
            return
        }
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
        let chStr = chField.stringValue.trimmingCharacters(in: .whitespaces)
        guard !ssid.isEmpty else { return }
        guard let ch = Int(chStr), ch > 0, ch <= 196 else {
            showAlert(title: "Invalid channel", message: "Enter a numeric Wi-Fi channel (e.g. 6, 36, 149).")
            return
        }
        guard !ssid.hasPrefix("-") else {
            showAlert(title: "Invalid network name", message: "Network names starting with '-' are not supported by the menu bar app; use the t2u CLI with '--'.")
            return
        }
        launchDriver(args: ["ibss", firmwarePath, ssid, String(ch), "0"], newMode: .ibss(ssid: ssid, channel: ch))
    }

    @objc private func actionChooseSidecarPcap() {
        let panel = NSSavePanel()
        panel.title = "Choose Sidecar PCAP Capture File"
        panel.nameFieldStringValue = "t2u-sidecar.pcap"
        panel.canCreateDirectories = true
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Prefs.sidecarPcapPath = url.path
        logWindow.append("Sidecar PCAP path set: \(url.path)")
        rebuildMenu()
    }

    @objc private func actionClearSidecarPcap() {
        Prefs.sidecarPcapPath = nil
        logWindow.append("Sidecar PCAP disabled")
        rebuildMenu()
    }

    @objc private func actionConnectProfile(_ sender: NSMenuItem) {
        guard let ssid = sender.representedObject as? String,
              let profile = savedProfiles.first(where: { $0.ssid == ssid }) else { return }
        userStoppedSession = false
        connectWithProfile(profile, interactive: true)
    }

    @objc private func actionToggleProfileAutoJoin(_ sender: NSMenuItem) {
        guard let ssid = sender.representedObject as? String,
              let idx = savedProfiles.firstIndex(where: { $0.ssid == ssid }) else { return }
        savedProfiles[idx].autoJoin.toggle()
        _ = persistSavedProfiles()
        rebuildMenu()
    }

    @objc private func actionSetProfilePriority(_ sender: NSMenuItem) {
        guard let info = sender.representedObject as? [String: Any],
              let ssid = info["ssid"] as? String,
              let priority = info["priority"] as? Int,
              let idx = savedProfiles.firstIndex(where: { $0.ssid == ssid }) else { return }
        savedProfiles[idx].priority = priority
        _ = persistSavedProfiles()
        rebuildMenu()
    }

    @objc private func actionForgetProfile(_ sender: NSMenuItem) {
        guard let ssid = sender.representedObject as? String else { return }
        savedProfiles.removeAll { $0.ssid == ssid }
        _ = persistSavedProfiles()
        let deleted = KeychainStore.delete(ssid: ssid)
        if Prefs.lastNetwork?.ssid == ssid { Prefs.lastNetwork = nil }
        if deleted {
            logWindow.append("Forgot saved profile and Keychain password for \(ssid)")
        } else {
            logWindow.append("[err] Forgot profile for \(ssid), but failed to remove Keychain password")
        }
        rebuildMenu()
    }

    @objc private func actionRunSurvey() {
        let alert = NSAlert()
        alert.messageText = "Run Passive Channel Survey"
        alert.informativeText = "Runs read-only FA/CCA/RSSI/noise survey (zero TX) and shows NDJSON results."
        alert.addButton(withTitle: "Start Survey")
        alert.addButton(withTitle: "Cancel")

        let stack = NSStackView(frame: NSRect(x: 0, y: 0, width: 280, height: 84))
        stack.orientation = .vertical
        stack.spacing = 6
        let chField = NSTextField(string: "all")
        chField.placeholderString = "Channels (all, 2g, 5g, or 36,40,44)"
        let secField = NSTextField(string: "10")
        secField.placeholderString = "Duration seconds (e.g. 10)"
        let widthPopup = NSPopUpButton()
        widthPopup.addItems(withTitles: ["20", "40", "80"])
        stack.addArrangedSubview(chField)
        stack.addArrangedSubview(secField)
        stack.addArrangedSubview(widthPopup)
        alert.accessoryView = stack

        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let ch = chField.stringValue.trimmingCharacters(in: .whitespaces)
        guard !ch.isEmpty else { return }
        guard !ch.hasPrefix("-") else {
            showAlert(title: "Invalid channels", message: "Channel selector must not start with '-'.")
            return
        }
        let seconds = max(1, Int(secField.stringValue.trimmingCharacters(in: .whitespaces)) ?? 10)
        let width = widthPopup.titleOfSelectedItem ?? "20"
        lastSurveyInfo = ""
        let args = buildSurveyArgs(firmwarePath: firmwarePath, channels: ch, seconds: seconds, width: width)
        launchDriver(args: args, newMode: .survey(channels: ch, width: width), useJson: true, applyDefaultMac: false)
    }

    @objc private func actionOpenDashboard() {
        if dashboardProcess?.isRunning == true {
            if let port = dashboardPort, let url = URL(string: "http://127.0.0.1:\(port)/") {
                NSWorkspace.shared.open(url)
            }
            return
        }
        let script = dashboardScriptPath
        guard FileManager.default.fileExists(atPath: script) else {
            showAlert(title: "Live Dashboard Missing", message: "Could not find `t2u-dashboard.py` at \(script).")
            return
        }
        let pythonBin = FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/python3")
            ? "/opt/homebrew/bin/python3"
            : "/usr/bin/python3"
        dashboardStartupTimeout?.cancel()
        dashboardStartupTimeout = nil
        let proc = DriverProcess()
        dashboardProcess = proc
        dashboardPort = nil
        let ok = proc.start(
            executable: pythonBin,
            args: [script, "--port", "0"],
            withStdinPipe: true,
            onStdoutLine: { [weak self] line in
                guard let self else { return }
                self.logWindow.append("[dash] \(line)")
                if self.dashboardProcess === proc, self.dashboardPort == nil,
                   let url = URL(string: line.trimmingCharacters(in: .whitespacesAndNewlines)),
                   url.scheme == "http", url.host == "127.0.0.1",
                   url.user == nil, url.password == nil,
                   let port = url.port, (1...65535).contains(port),
                   let safeURL = URL(string: "http://127.0.0.1:\(port)/") {
                    self.dashboardStartupTimeout?.cancel()
                    self.dashboardStartupTimeout = nil
                    self.dashboardPort = UInt16(port)
                    self.logWindow.append("Live dashboard listening on \(safeURL.absoluteString)")
                    self.rebuildMenu()
                    NSWorkspace.shared.open(safeURL)
                }
            },
            onStderrLine: { [weak self] line in self?.logWindow.append("[dash:err] \(line)") },
            onExit: { [weak self] code in
                guard let self else { return }
                self.logWindow.append("Live dashboard exited with status \(code)")
                if self.dashboardProcess === proc {
                    self.dashboardStartupTimeout?.cancel()
                    self.dashboardStartupTimeout = nil
                    self.dashboardProcess = nil
                    self.dashboardPort = nil
                    self.rebuildMenu()
                }
            }
        )
        guard ok else {
            dashboardProcess = nil
            dashboardPort = nil
            showAlert(title: "Failed to Start Dashboard", message: "Could not launch \(pythonBin) \(script).")
            return
        }
        let timeoutItem = DispatchWorkItem { [weak self] in
            guard let self, self.dashboardProcess === proc, self.dashboardPort == nil else { return }
            self.dashboardStartupTimeout = nil
            self.logWindow.append("[dash:err] Timed out waiting for dashboard startup URL")
            proc.stopGracefully()
        }
        dashboardStartupTimeout = timeoutItem
        DispatchQueue.main.asyncAfter(deadline: .now() + 5.0, execute: timeoutItem)
        for line in dashboardHistory {
            proc.writeStdinLine(line)
        }
        rebuildMenu()
    }

    @objc private func actionStopDashboard() {
        dashboardStartupTimeout?.cancel()
        dashboardStartupTimeout = nil
        dashboardProcess?.closeStdin()
        dashboardProcess?.stopGracefully()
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
            let deleted = KeychainStore.delete(ssid: ssid)
            savedProfiles.removeAll { $0.ssid == ssid }
            _ = persistSavedProfiles()
            if Prefs.lastNetwork?.ssid == ssid { Prefs.lastNetwork = nil }
            if deleted {
                logWindow.append("Removed Keychain password and profile for \(ssid)")
            } else {
                logWindow.append("[err] Removed profile for \(ssid), but failed to remove Keychain password")
            }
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
        NSApp.terminate(nil)
    }

    @objc private func toggleAutoConnect() { Prefs.autoConnect.toggle(); rebuildMenu() }
    @objc private func toggleCaptivePortalCheck() { Prefs.captivePortalCheck.toggle(); rebuildMenu() }
    @objc private func toggleDefaultRoute() { Prefs.defaultRoute.toggle(); rebuildMenu() }
    @objc private func toggleAutoDns() { Prefs.autoDns.toggle(); rebuildMenu() }
    @objc private func toggleHwCrypto() { Prefs.hwCrypto.toggle(); rebuildMenu() }
    @objc private func toggleRandomMac() { Prefs.randomMac.toggle(); rebuildMenu() }
    @objc private func togglePreferPmf() { Prefs.preferPmf.toggle(); rebuildMenu() }
    @objc private func toggleStationOwe() { Prefs.stationOwe.toggle(); rebuildMenu() }
    @objc private func toggleStationDfsClient() { Prefs.stationDfsClient.toggle(); rebuildMenu() }
    @objc private func toggleStationPowerSave() { Prefs.stationPowerSave.toggle(); rebuildMenu() }
    @objc private func toggleStationFt() { Prefs.stationFt.toggle(); rebuildMenu() }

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
