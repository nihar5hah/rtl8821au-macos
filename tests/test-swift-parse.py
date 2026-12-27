#!/usr/bin/env python3
"""Offline pure-logic tests for T2UWiFiMenu.swift PHY rate / RSSI / PMF helpers.

Never launches the app, opens USB, or creates utun interfaces.
"""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "T2UWiFiMenu.swift"


class TestSwiftMenuHelpers(unittest.TestCase):
    def test_pure_helpers(self):
        text = SRC.read_text()
        start = text.index("// MARK: - Pure PHY/Rate Helpers")
        end = text.index("// MARK: - Secure Keychain Storage")
        snippet = text[start:end]
        harness = snippet + """
        func expect(_ cond: Bool, _ msg: String) {
            if !cond { FileHandle.standardError.write((msg + "\\n").data(using: .utf8)!); exit(1) }
        }
        expect(decodeRateLabel(code: 0, sgi: false) == "1 Mb/s", "cck0")
        expect(decodeRateLabel(code: 3, sgi: false) == "11 Mb/s", "cck3")
        expect(decodeRateLabel(code: 4, sgi: false) == "6 Mb/s", "ofdm0")
        expect(decodeRateLabel(code: 11, sgi: false) == "54 Mb/s", "ofdm7")
        expect(decodeRateLabel(code: 12, sgi: false) == "MCS0", "mcs0")
        expect(decodeRateLabel(code: 19, sgi: false) == "MCS7", "mcs7")
        expect(decodeRateLabel(code: 44, sgi: false) == "VHT MCS0", "vht0")
        expect(decodeRateLabel(code: 53, sgi: true) == "VHT MCS9 SGI", "vht9 sgi")
        expect(decodeRateLabel(code: 11, sgi: true) == "54 Mb/s", "no sgi legacy")
        expect(decodeRateLabel(code: 0, sgi: true) == "1 Mb/s", "no sgi cck")
        expect(decodeRateLabel(code: -1, sgi: false) == "Starting", "no report")
        expect(decodeRateLabel(code: 99, sgi: false) == "Rate 99", "unknown")
        expect(rssiDbmFromRaw(28) == -72, "raw 28 -> -72 dBm")
        expect(rssiDbmFromRaw(-1) == nil, "invalid rssi")
        expect(formatSignalDbm(-72) == "\\u{2212}72", "minus sign")
        expect(staPmfArgs(preferRequired: true, isOpen: false, isWpa3: false) == ["--pmf", "required"], "sta pmf")
        expect(staPmfArgs(preferRequired: true, isOpen: true, isWpa3: false).isEmpty, "sta open no pmf")
        expect(staPmfArgs(preferRequired: true, isOpen: false, isWpa3: true).isEmpty, "sta wpa3 no pmf")
        expect(staPmfArgs(preferRequired: false, isOpen: false, isWpa3: false).isEmpty, "sta default no pmf")
        expect(apPmfArgs(selection: "off", isOpen: false, isWpa3: false).isEmpty, "ap off default")
        expect(apPmfArgs(selection: "optional", isOpen: false, isWpa3: false) == ["--pmf", "optional"], "ap optional")
        expect(apPmfArgs(selection: "required", isOpen: false, isWpa3: false) == ["--pmf", "required"], "ap required")
        expect(apPmfArgs(selection: "required", isOpen: true, isWpa3: false).isEmpty, "ap open no pmf")
        expect(apPmfArgs(selection: "required", isOpen: false, isWpa3: true).isEmpty, "ap wpa3 no pmf")

        // SavedProfile serialization, atomic 0600 O_NOFOLLOW write, symlink refusal, zero secrets.
        let tmpDir = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("t2u-profile-test-\\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let profilesURL = tmpDir.appendingPathComponent("profiles.json")
        let p1 = SavedProfile(
            ssid: "Office5G",
            channel: 36,
            security: "WPA2",
            bssid: "aa:bb:cc:dd:ee:01",
            pmf: "required",
            owe: false,
            dfsClient: true,
            powerSave: true,
            ft: true,
            hwCrypto: true,
            randomMac: true,
            priority: 10,
            autoJoin: true
        )
        let p2 = SavedProfile(
            ssid: "CafeOWE",
            channel: 149,
            security: "OWE",
            owe: true,
            priority: 5,
            autoJoin: true
        )
        let p3 = SavedProfile(
            ssid: "DisabledNet",
            channel: 6,
            security: "Open",
            priority: 100,
            autoJoin: false
        )
        let p4 = SavedProfile(
            ssid: "NoSecretWPA2",
            channel: 11,
            security: "WPA2",
            priority: 50,
            autoJoin: true
        )
        try! ProfileStore.save([p1, p2, p3, p4], to: profilesURL)
        var st = stat()
        expect(lstat(profilesURL.path, &st) == 0, "profiles.json exists")
        expect((st.st_mode & 0o777) == 0o600, "profiles.json mode 0600")
        let rawText = try! String(contentsOf: profilesURL, encoding: .utf8)
        expect(!rawText.lowercased().contains("passphrase"), "no passphrase key")
        expect(!rawText.lowercased().contains("password"), "no password key")
        let loaded = ProfileStore.load(from: profilesURL)
        expect(loaded == [p1, p2, p3, p4], "profile round-trip")

        // Partial legacy JSON decodes cleanly with safe defaults.
        let partialURL = tmpDir.appendingPathComponent("partial.json")
        try! "[{\\"ssid\\":\\"LegacyNet\\"}]".write(to: partialURL, atomically: true, encoding: .utf8)
        let partial = ProfileStore.load(from: partialURL)
        expect(partial.count == 1 && partial[0].ssid == "LegacyNet" && partial[0].autoJoin && !partial[0].owe, "partial decode")

        // Symlink refusal on both load and save.
        let targetFile = tmpDir.appendingPathComponent("target.json")
        try! "[]".write(to: targetFile, atomically: true, encoding: .utf8)
        let linkURL = tmpDir.appendingPathComponent("link.json")
        try! FileManager.default.createSymbolicLink(at: linkURL, withDestinationURL: targetFile)
        expect(ProfileStore.load(from: linkURL).isEmpty, "symlink load refused")
        var saveThrew = false
        do { try ProfileStore.save([p2], to: linkURL) } catch { saveThrew = true }
        expect(saveThrew, "symlink save refused")

        // Profile ranking: priority > preferred BSSID match > RSSI; skips autoJoin=false and missing secret.
        let scans = [
            ScannedNetwork(ssid: "Office5G", bssid: "aa:bb:cc:dd:ee:99", channel: 36, rssi: -45, security: "WPA2"),
            ScannedNetwork(ssid: "Office5G", bssid: "AA:BB:CC:DD:EE:01", channel: 36, rssi: -68, security: "WPA2"),
            ScannedNetwork(ssid: "CafeOWE", bssid: "11:22:33:44:55:66", channel: 149, rssi: -40, security: "OWE"),
            ScannedNetwork(ssid: "DisabledNet", bssid: "00:11:22:33:44:55", channel: 6, rssi: -30, security: "Open"),
            ScannedNetwork(ssid: "NoSecretWPA2", bssid: "00:11:22:33:44:66", channel: 11, rssi: -35, security: "WPA2"),
        ]
        let ranked = rankAutoJoinCandidates(scanned: scans, profiles: [p1, p2, p3, p4]) { $0 == "Office5G" }
        expect(ranked.count == 3, "ranked count excludes disabled & missing secret")
        expect(ranked[0].network.bssid == "AA:BB:CC:DD:EE:01", "preferred BSSID beats stronger RSSI same priority")
        expect(ranked[1].network.bssid == "aa:bb:cc:dd:ee:99", "second Office5G")
        expect(ranked[2].profile.ssid == "CafeOWE", "OWE needs no secret, lower priority")

        // Passphrase requirement helper.
        expect(!securityRequiresPassphrase(security: "Open", owe: false), "open no secret")
        expect(!securityRequiresPassphrase(security: "OWE", owe: false), "owe security no secret")
        expect(!securityRequiresPassphrase(security: "Open", owe: true), "owe flag no secret")
        expect(securityRequiresPassphrase(security: "WPA2", owe: false), "wpa2 needs secret")

        // Station CLI arg builders (OWE, DFS, PS, FT, PMF, HW crypto, MAC, sidecar).
        let staArgs = buildStaConnectArgs(
            firmwarePath: "fw.bin",
            ssid: "Office5G",
            channel: 52,
            security: "WPA2",
            bssid: "aa:bb:cc:dd:ee:01",
            pmf: "required",
            owe: false,
            dfsClient: true,
            powerSave: true,
            ft: true,
            hwCrypto: true,
            randomMac: true,
            defaultRoute: true,
            autoDns: true,
            monitorPcapPath: "/tmp/sidecar.pcap"
        )
        expect(staArgs == [
            "connect", "fw.bin", "Office5G", "52",
            "--bssid", "aa:bb:cc:dd:ee:01",
            "--pmf", "required",
            "--dfs-client", "--power-save", "--ft",
            "--hw-crypto", "--mac", "random",
            "--default-route", "--dns", "auto",
            "--monitor-pcap", "/tmp/sidecar.pcap"
        ], "sta full args")

        let oweStaArgs = buildStaConnectArgs(
            firmwarePath: "fw.bin",
            ssid: "CafeOWE",
            channel: 149,
            security: "Open",
            pmf: "off",
            owe: true,
            hwCrypto: false,
            autoDns: false,
            monitorPcapPath: "-"
        )
        expect(oweStaArgs == ["connect", "fw.bin", "CafeOWE", "149", "--owe"], "owe overrides open/pmf off and rejects dash pcap")

        // Hotspot CLI arg builders (ACS, OWE, rate limit, PMF).
        let apArgs = buildHotspotArgs(
            shared: false,
            firmwarePath: "fw.bin",
            ssid: "MyAP",
            channel: "36",
            width: "80",
            security: "WPA2",
            pmfSelection: "optional",
            acs: true,
            owe: false,
            staRateLimitKbps: 5000,
            hwCrypto: true
        )
        expect(apArgs == [
            "ap-local", "fw.bin", "MyAP", "auto", "0",
            "--ap-width", "80", "--acs", "--pmf", "optional",
            "--sta-rate-limit", "5000", "--hw-crypto"
        ], "ap acs rate limit args")

        let apOweArgs = buildHotspotArgs(
            shared: true,
            firmwarePath: "fw.bin",
            ssid: "OweAP",
            channel: "44",
            controlFd: 7,
            width: "40",
            security: "OWE",
            pmfSelection: "required",
            acs: false,
            owe: true,
            staRateLimitKbps: 0,
            hwCrypto: false
        )
        expect(apOweArgs == [
            "ap-share-test", "fw.bin", "OweAP", "44", "7",
            "--ap-width", "40", "--owe"
        ], "ap share owe args")

        expect(buildSurveyArgs(firmwarePath: "fw.bin", channels: "all", seconds: 0, width: "20") == ["survey", "fw.bin", "all", "1", "20"], "survey args clamps seconds")

        // Captive portal classification.
        expect(!isCaptivePortalResponse(statusCode: 200, body: "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"), "apple success")
        expect(isCaptivePortalResponse(statusCode: 302, body: ""), "redirect portal")
        expect(isCaptivePortalResponse(statusCode: 200, body: "Sign in to Wi-Fi"), "200 login page")
        expect(isCaptivePortalResponse(statusCode: 511, body: "Auth required"), "511 portal")

        // Captive portal redirect safety checks (loopback, link-local, userinfo, schemes).
        expect(isAllowedCaptiveRedirectURL(URL(string: "http://captive.apple.com/hotspot-detect.html")!), "apple probe allowed")
        expect(isAllowedCaptiveRedirectURL(URL(string: "https://login.cafe.example/portal")!), "public https allowed")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://127.0.0.1:8080/admin")!), "ipv4 loopback blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://127.1/admin")!), "short ipv4 loopback blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://2130706433/")!), "decimal loopback blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://localhost/login")!), "localhost blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://sub.localhost/login")!), "sub.localhost blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://[::1]/login")!), "ipv6 loopback blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://[::ffff:127.0.0.1]/login")!), "v4-mapped loopback blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://169.254.169.254/latest/meta-data/")!), "ipv4 link-local blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://[::ffff:169.254.169.254]/")!), "v4-mapped link-local blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://[fe80::1]/login")!), "ipv6 link-local blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://0.0.0.0/")!), "unspecified ipv4 blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://user:pass@login.cafe.example/")!), "userinfo blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "http://@login.cafe.example/")!), "empty userinfo blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "javascript:alert(1)")!), "non-http scheme blocked")
        expect(!isAllowedCaptiveRedirectURL(URL(string: "file:///etc/passwd")!), "file scheme blocked")

        // New telemetry JSON event parsing.
        if case .csaSwitch(let f, let t, let w, let txt) = parseTelemetrySummary(event: "csa_switch", obj: ["from": 36, "to": 149, "width": 80]) {
            expect(f == 36 && t == 149 && w == 80 && txt.contains("36 → 149"), "csa_switch with from")
        } else { expect(false, "csa_switch failed") }
        if case .csaSwitch(let f, let t, let w, _) = parseTelemetrySummary(event: "csa_switch", obj: ["channel": 44, "width": 40]) {
            expect(f == nil && t == 44 && w == 40, "csa_switch channel key")
        } else { expect(false, "csa_switch channel failed") }
        if case .acsChoice(let ch, let w, let txt) = parseTelemetrySummary(event: "acs_choice", obj: ["channel": 36, "width": 80, "busy_pct": 4, "fa": 12]) {
            expect(ch == 36 && w == 80 && txt.contains("busy 4%") && txt.contains("FA 12"), "acs_choice")
        } else { expect(false, "acs_choice failed") }
        if case .anqp(let txt) = parseTelemetrySummary(event: "anqp", obj: ["bssid": "11:22:33:44:55:66", "domain_name": "example.com", "venue_name": "Cafe"]) {
            expect(txt.contains("11:22:33:44:55:66") && txt.contains("example.com") && txt.contains("Cafe"), "anqp")
        } else { expect(false, "anqp failed") }
        if case .roamCandidate(let txt) = parseTelemetrySummary(event: "roam_candidate", obj: ["bssid": "aa:bb:cc:dd:ee:02", "channel": 149, "rssi_dbm": -58, "score": 88]) {
            expect(txt.contains("aa:bb:cc:dd:ee:02") && txt.contains("ch 149") && txt.contains("−58 dBm") && txt.contains("score 88"), "roam_candidate")
        } else { expect(false, "roam_candidate failed") }
        if case .survey(let txt) = parseTelemetrySummary(event: "survey", obj: ["channel": 36, "width": 20, "busy_pct": 7, "fa": 5, "noise_dbm": -92, "frames": 40]) {
            expect(txt.contains("ch 36") && txt.contains("busy 7%") && txt.contains("40 frames"), "survey")
        } else { expect(false, "survey failed") }

        print("PASS: swift menu pure helpers")
        """
        with tempfile.TemporaryDirectory(prefix="t2u-swift-test-") as td:
            src_file = pathlib.Path(td) / "helpers.swift"
            bin_file = pathlib.Path(td) / "helpers"
            src_file.write_text("import Darwin\nimport Foundation\n" + harness)
            subprocess.run(["swiftc", "-warnings-as-errors", str(src_file), "-o", str(bin_file)], check=True)
            res = subprocess.run([str(bin_file)], capture_output=True, text=True, check=True)
            self.assertIn("PASS: swift menu pure helpers", res.stdout)

    def test_no_unmerged_commands_wired(self):
        text = SRC.read_text()
        self.assertNotIn('["csa"', text)
        self.assertIn('"survey"', text)
        self.assertIn("willSleepNotification", text)
        self.assertIn("didWakeNotification", text)
        self.assertIn("kSecAttrAccessibleWhenUnlockedThisDeviceOnly", text)

    def test_wave3_safety_guards_present(self):
        text = SRC.read_text()
        self.assertIn("private var wakeGeneration: UInt64 = 0", text)
        self.assertIn("generation == self.wakeGeneration", text)
        self.assertIn("wakeRetryCount", text)
        self.assertIn("terminateSynchronously", text)
        self.assertIn("withStdinPipe: true", text)
        self.assertIn("writeStdinLine", text)
        self.assertIn("F_SETNOSIGPIPE", text)
        self.assertIn("private let lock = NSLock()", text)
        self.assertIn("isAllowedCaptiveRedirectURL", text)

    def test_audit_fixes_present(self):
        text = SRC.read_text()
        # 1. Share helper v5 ('5' / 0x35) greeting with v4 compat + EINTR retry, no global umask.
        share_start = text.index("final class ShareBrokerSession {")
        share_end = text.index("// MARK: - Subprocess Runner")
        share_src = text[share_start:share_end]
        self.assertIn("greeting == 0x35 || greeting == 0x34", share_src)
        self.assertIn("errno == EINTR", share_src)
        self.assertNotIn("umask(", share_src)
        self.assertIn("chmod(path, 0o600) == 0", share_src)
        self.assertIn("err == EPERM", share_src)
        self.assertIn("func cleanupSynchronously()", share_src)

        # 2. Quit / power-off wait synchronously without double SIGINT in actionQuit.
        term_src = text[text.index("func applicationWillTerminate"):text.index("@objc private func handleWillSleep")]
        self.assertIn("stopSynchronously(timeoutSeconds: 2.0)", term_src)
        self.assertIn("cleanupSynchronously()", term_src)
        poff_src = text[text.index("@objc private func handleWillPowerOff"):text.index("private func scheduleWakeReconnectAttempt")]
        self.assertIn("stopSynchronously(timeoutSeconds: 2.0)", poff_src)
        self.assertIn("cleanupSynchronously()", poff_src)
        quit_src = text[text.index("@objc private func actionQuit()"):text.index("@objc private func toggleAutoConnect()")]
        self.assertNotIn("stopGracefully", quit_src)
        self.assertNotIn("terminateSynchronously", quit_src)
        self.assertIn("NSApp.terminate(nil)", quit_src)

        # 3. Dashboard uses --port 0 and parses stdout URL instead of TOCTOU pickFreeLoopbackPort.
        self.assertNotIn("pickFreeLoopbackPort", text)
        self.assertIn('args: [script, "--port", "0"]', text)
        self.assertIn("dashboardStartupTimeout", text)

        # 4. Leading-'-' and modal validation guards.
        mon_src = text[text.index("@objc private func actionStartMonitor()"):text.index("@objc private func actionWireshark()")]
        self.assertIn('!ch.hasPrefix("-")', mon_src)
        self.assertIn('!ch.contains("/")', mon_src)
        self.assertIn('!ch.contains("..")', mon_src)
        self.assertIn("3_600_000", mon_src)
        self.assertIn('!bpf.hasPrefix("-")', mon_src)

        p2p_src = text[text.index("@objc private func actionP2pGo()"):text.index("@objc private func actionIbss()")]
        self.assertIn('!name.hasPrefix("-")', p2p_src)
        self.assertIn("name.utf8.count <= 22", p2p_src)
        self.assertIn('!ch.hasPrefix("-")', p2p_src)
        self.assertIn("pw.utf8.count <= 63", p2p_src)

        survey_src = text[text.index("@objc private func actionRunSurvey()"):text.index("@objc private func actionOpenDashboard()")]
        self.assertIn('!ch.hasPrefix("-")', survey_src)

        ibss_src = text[text.index("@objc private func actionIbss()"):text.index("@objc private func actionChooseSidecarPcap()")]
        self.assertNotIn("?? 6", ibss_src)
        self.assertIn("guard let ch = Int(chStr)", ibss_src)

        hs_src = text[text.index("private func promptAndStartHotspot("):text.index("@objc private func hotspotSecurityChanged(")]
        self.assertIn("1_000_000", hs_src)
        self.assertIn("pw.utf8.count <= 63", hs_src)
        self.assertIn("isHexPmk", hs_src)

        ws_src = text[text.index("@objc private func actionWireshark()"):text.index("@objc private func actionP2pScan()")]
        self.assertIn("replacingOccurrences(of: \"'\", with: \"'\\\\''\")", ws_src)

        # 5. Auto-connect uses cached secret presence and saves the BSSID it actually joins.
        ac_src = text[text.index("private func scheduleAutoConnectIfEligible()"):text.index("private func cancelCaptivePortalProbe()")]
        self.assertNotIn("KeychainStore.load", ac_src)
        self.assertIn("KeychainStore.hasSavedSecret", ac_src)
        self.assertIn("target.bssid = best.network.bssid", ac_src)

        # 6. Station toggles take effect cleanly without OR-ing stale saved flags.
        conn_src = text[text.index("private func connectToNetwork("):text.index("private func connectWithProfile(")]
        self.assertNotIn("existing?.dfsClient", conn_src)
        self.assertNotIn("existing?.powerSave", conn_src)
        self.assertNotIn("existing?.ft", conn_src)
        self.assertNotIn("existing?.pmf", conn_src)

        # 7. Captive probe retries on nil statusCode and logs blocked redirects via callback.
        cap_src = text[text.index("private func runCaptivePortalProbeIfNeeded()"):text.index("private func resetLiveState()")]
        self.assertIn("self.captivePortalFailures >= 3", cap_src)
        self.assertNotIn("else {\n                        if let redirect", cap_src)

        # 8. Memory caps, menu throttling, cached DateFormatter, and KeychainStore.delete check.
        self.assertIn("private let maxNetworks = 256", text)
        self.assertIn("private let maxP2pPeers = 128", text)
        self.assertIn("private let maxNeighborBssids = 128", text)
        self.assertIn("private func scheduleRebuildMenu()", text)
        self.assertIn("private let timestampFormatter: DateFormatter", text)
        self.assertIn("private let maxLines = 2000", text)
        self.assertIn("let deleted = KeychainStore.delete(ssid: ssid)", text)


if __name__ == "__main__":
    unittest.main()
