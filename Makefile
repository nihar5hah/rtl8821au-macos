CC = clang
# clang's default header search can resolve the CommandLineTools SDK, whose
# libSystem.tbd may not match the active toolchain (seen on macOS 27 with an
# older CLT install: "unknown architecture arm64e.x1-macos"). Pin the SDK that
# xcrun reports for the selected developer directory; override with SDKROOT=.
SDKROOT ?= $(shell xcrun --sdk macosx --show-sdk-path 2>/dev/null)
SYSROOT = $(if $(SDKROOT),-isysroot $(SDKROOT))
.DEFAULT_GOAL := all
WPA = references/wpa_supplicant-2.12/src
CPPFLAGS = -I/opt/homebrew/include/libusb-1.0 -Ibuild -isystem $(WPA) -isystem $(WPA)/utils -isystem /opt/homebrew/opt/openssl@3/include -DCONFIG_NO_RANDOM_POOL -DCONFIG_OPENSSL_CMAC -DCONFIG_SHA256 -DCONFIG_SHA384 -DCONFIG_SHA512 -DCONFIG_SAE -DCONFIG_OWE -DCONFIG_IEEE80211R -DCONFIG_IEEE80211R_AP -DCONFIG_ECC -DCONFIG_HMAC_SHA256_KDF -DCONFIG_WPS -DCONFIG_DPP -DCONFIG_JSON -DIEEE8021X_EAPOL -DEAP_TLS -DEAP_PEAP -DEAP_TTLS -DEAP_FAST -DEAP_TEAP -DEAP_MSCHAPv2 -DEAP_GTC -DEAP_MD5 -DEAP_PWD -DEAP_TLS_OPENSSL -DTLS_DEFAULT_CIPHERS='"DEFAULT:!EXP:!LOW"' -DCONFIG_NO_CONFIG_BLOBS
CFLAGS = $(SYSROOT) -std=c11 -Wall -Wextra -Werror -O2 -g
LDLIBS = -L/opt/homebrew/opt/openssl@3/lib -L/opt/homebrew/lib -lusb-1.0 -lssl -lcrypto -lpcap -lz -lresolv -Wl,-dead_strip
WPA_PARTS = common/wpa_common common/ieee802_11_common common/sae common/dragonfly common/gas common/dpp common/dpp_auth common/dpp_crypto utils/wpa_debug utils/common utils/os_unix utils/eloop utils/wpabuf utils/uuid utils/json utils/base64 utils/ip_addr rsn_supp/wpa rsn_supp/wpa_ft rsn_supp/wpa_ie rsn_supp/pmksa_cache crypto/crypto_openssl crypto/dh_groups crypto/aes-siv crypto/aes-ctr crypto/sha1-prf crypto/sha1-tprf crypto/sha256-prf crypto/sha384-prf crypto/sha512-prf crypto/sha256-kdf crypto/sha384-kdf crypto/sha512-kdf crypto/sha1-tlsprf crypto/sha256-tlsprf crypto/sha384-tlsprf crypto/tls_openssl crypto/ms_funcs eapol_supp/eapol_supp_sm eap_peer/eap eap_peer/eap_methods eap_common/eap_common eap_common/eap_wsc_common eap_peer/eap_tls_common eap_peer/eap_tls eap_peer/eap_peap eap_common/eap_peap_common eap_peer/eap_ttls eap_peer/eap_fast eap_peer/eap_fast_pac eap_common/eap_fast_common eap_peer/eap_teap eap_common/eap_teap_common eap_peer/eap_mschapv2 eap_peer/mschapv2 eap_common/chap eap_peer/eap_gtc eap_peer/eap_md5 eap_peer/eap_pwd eap_common/eap_pwd_common eap_server/eap_server eap_server/eap_server_methods eap_server/eap_server_identity eap_server/eap_server_tls eap_server/eap_server_tls_common wps/wps wps/wps_enrollee wps/wps_registrar wps/wps_common wps/wps_attr_build wps/wps_attr_parse wps/wps_attr_process wps/wps_dev_attr
WPA_OBJECTS = $(WPA_PARTS:%=build/wpa/%.o)
WPA_SANITIZED = $(WPA_OBJECTS:build/wpa/%=build/wpa-sanitized/%)
AP_OBJECTS = build/wpa/ap/wpa_auth.o build/wpa/ap/wpa_auth_ft.o build/wpa/ap/wpa_auth_ie.o build/wpa/ap/pmksa_cache_auth.o
AP_SANITIZED = $(AP_OBJECTS:build/wpa/%=build/wpa-sanitized/%)
$(AP_OBJECTS) $(AP_SANITIZED): CPPFLAGS += -DCONFIG_NO_RADIUS

build/t2u_eap_server.o: src/t2u_eap_server.c src/t2u_eap_server.h
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(SYSROOT) -std=c11 -Wall -Wextra -Werror -O2 -g -DCONFIG_NO_STDOUT_DEBUG -DCONFIG_NO_WPA_MSG -c $< -o $@

build/t2u_eap_server-sanitized.o: src/t2u_eap_server.c src/t2u_eap_server.h
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(SYSROOT) -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -DCONFIG_NO_STDOUT_DEBUG -DCONFIG_NO_WPA_MSG -c $< -o $@

AP_EXTRA_OBJECTS = build/t2u_eap_server.o
AP_EXTRA_SANITIZED = build/t2u_eap_server-sanitized.o

T2U_HEADERS = src/t2u_kvr.h src/t2u_ft.h src/t2u_mon_tx.h src/t2u_mon_stats.h src/t2u_csa.h src/t2u_sidecar.h src/t2u_security.h src/t2u_tkip.h src/t2u_ap.h src/t2u_ap_eap.h src/t2u_eap_server.h src/t2u_hwaccel.h src/t2u_ipv6.h src/t2u_modes.h src/t2u_phy_dm.h src/t2u_ps_defrag.h src/t2u_phy_tune.h src/t2u_tdls_anqp.h src/t2u_passpoint.h src/t2u_repeater.h src/t2u_mesh.h src/t2u_wps_dpp.h src/t2u_responder.h src/t2u_lab.h

build/test-ap-auth: tests/test-ap-auth.c src/t2u.c $(T2U_HEADERS) build/rtl8821a-tables.h $(WPA_OBJECTS) $(AP_OBJECTS) $(AP_EXTRA_OBJECTS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(WPA_OBJECTS) $(AP_OBJECTS) $(AP_EXTRA_OBJECTS) $(LDLIBS) -o $@

build/test-ap-auth-sanitized: tests/test-ap-auth.c src/t2u.c $(T2U_HEADERS) build/rtl8821a-tables.h $(WPA_SANITIZED) $(AP_SANITIZED) $(AP_EXTRA_SANITIZED)
	$(CC) $(CPPFLAGS) $(CFLAGS) -O1 -fsanitize=address,undefined $< $(WPA_SANITIZED) $(AP_SANITIZED) $(AP_EXTRA_SANITIZED) $(LDLIBS) -Wl,-stack_size,0x2000000 -o $@

build/test-ap-eap: tests/test-ap-eap.c src/t2u.c $(T2U_HEADERS) build/rtl8821a-tables.h $(WPA_OBJECTS) $(AP_OBJECTS) $(AP_EXTRA_OBJECTS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(WPA_OBJECTS) $(AP_OBJECTS) $(AP_EXTRA_OBJECTS) $(LDLIBS) -o $@

build/test-ap-eap-sanitized: tests/test-ap-eap.c src/t2u.c $(T2U_HEADERS) build/rtl8821a-tables.h $(WPA_SANITIZED) $(AP_SANITIZED) $(AP_EXTRA_SANITIZED)
	$(CC) $(CPPFLAGS) $(CFLAGS) -O1 -fsanitize=address,undefined $< $(WPA_SANITIZED) $(AP_SANITIZED) $(AP_EXTRA_SANITIZED) $(LDLIBS) -o $@

build/test-krack-guard: tests/test-krack-guard.c src/t2u.c $(T2U_HEADERS) build/rtl8821a-tables.h $(WPA_OBJECTS) $(AP_OBJECTS) $(AP_EXTRA_OBJECTS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(WPA_OBJECTS) $(AP_OBJECTS) $(AP_EXTRA_OBJECTS) $(LDLIBS) -o $@

build/test-krack-guard-sanitized: tests/test-krack-guard.c src/t2u.c $(T2U_HEADERS) build/rtl8821a-tables.h $(WPA_SANITIZED) $(AP_SANITIZED) $(AP_EXTRA_SANITIZED)
	$(CC) $(CPPFLAGS) $(CFLAGS) -O1 -fsanitize=address,undefined $< $(WPA_SANITIZED) $(AP_SANITIZED) $(AP_EXTRA_SANITIZED) $(LDLIBS) -o $@

.PHONY: all app probe test check
all: build/t2u build/t2u-tunnel build/t2u-share-test

SWIFTC ?= swiftc
APP_BUNDLE = build/T2U Wi-Fi.app

app: build/t2u build/t2u-tunnel build/t2u-share-test src/T2UWiFiMenu.swift references/rtw88/firmware/rtw8821a_fw.bin scripts/t2u-extcap.py scripts/t2u-dashboard.py
	mkdir -p "$(APP_BUNDLE)/Contents/MacOS" "$(APP_BUNDLE)/Contents/Resources"
	$(SWIFTC) -sdk "$(SDKROOT)" -target arm64-apple-macos15.0 -O -warnings-as-errors \
		-framework AppKit -framework IOKit -framework Security \
		src/T2UWiFiMenu.swift -o "$(APP_BUNDLE)/Contents/MacOS/T2U Wi-Fi"
	cp -f build/t2u build/t2u-tunnel build/t2u-share-test "$(APP_BUNDLE)/Contents/Resources/"
	cp -f references/rtw88/firmware/rtw8821a_fw.bin scripts/t2u-extcap.py scripts/t2u-dashboard.py "$(APP_BUNDLE)/Contents/Resources/"
	chmod 755 "$(APP_BUNDLE)/Contents/Resources/t2u" "$(APP_BUNDLE)/Contents/Resources/t2u-tunnel" "$(APP_BUNDLE)/Contents/Resources/t2u-share-test" "$(APP_BUNDLE)/Contents/Resources/t2u-extcap.py" "$(APP_BUNDLE)/Contents/Resources/t2u-dashboard.py"
	printf '%s\n' \
		'<?xml version="1.0" encoding="UTF-8"?>' \
		'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
		'<plist version="1.0"><dict>' \
		'<key>CFBundleExecutable</key><string>T2U Wi-Fi</string>' \
		'<key>CFBundleIdentifier</key><string>com.rtl8821au.t2uwifi</string>' \
		'<key>CFBundleName</key><string>T2U Wi-Fi</string>' \
		'<key>CFBundlePackageType</key><string>APPL</string>' \
		'<key>CFBundleShortVersionString</key><string>1.0</string>' \
		'<key>LSMinimumSystemVersion</key><string>15.0</string>' \
		'<key>LSUIElement</key><true/>' \
		'</dict></plist>' > "$(APP_BUNDLE)/Contents/Info.plist"

build/t2u-share-test: src/share-helper.c src/vmnet-session.h
	mkdir -p $(@D)
	$(CC) $(CFLAGS) -fblocks $< -framework vmnet -framework CoreFoundation -o $@

build/test-share-broker: tests/test-share-broker.c src/share-helper.c src/vmnet-session.h
	$(CC) $(CFLAGS) -fblocks $< -framework vmnet -framework CoreFoundation -o $@

build/test-share-broker-sanitized: tests/test-share-broker.c src/share-helper.c src/vmnet-session.h
	$(CC) $(CFLAGS) -O1 -fsanitize=address,undefined -fblocks $< -framework vmnet -framework CoreFoundation -o $@

build/probe-vmnet: tests/probe-vmnet.c src/vmnet-session.h
	mkdir -p $(@D)
	$(CC) $(CFLAGS) -fblocks $< -framework vmnet -framework CoreFoundation -o $@

build/probe-vmnet-dhcp: tests/probe-vmnet-dhcp.c tests/probe-vmnet.c src/vmnet-session.h src/t2u.c $(T2U_HEADERS) build/rtl8821a-tables.h $(WPA_OBJECTS) $(AP_OBJECTS) $(AP_EXTRA_OBJECTS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -fblocks $< $(WPA_OBJECTS) $(AP_OBJECTS) $(AP_EXTRA_OBJECTS) $(LDLIBS) -framework vmnet -framework CoreFoundation -o $@

build/t2u-tunnel: src/tunnel-helper.c
	mkdir -p $(@D)
	$(CC) $(CFLAGS) $< -framework SystemConfiguration -framework CoreFoundation -o $@

build/t2u-tunnel-sanitized: src/tunnel-helper.c
	mkdir -p $(@D)
	$(CC) $(CFLAGS) -O1 -fsanitize=address,undefined $< -framework SystemConfiguration -framework CoreFoundation -o $@

build/rtl8821a-tables.h: references/rtw88/rtw8821a_table.c
	mkdir -p build
	test "$$(shasum -a 256 $< | cut -d ' ' -f 1)" = 08fb956aaa71ae0df8651f73c847922bedcfe44c695cdc6867bd3a3900ef2393
	awk '/^static const u32 rtw8821a_(mac|agc|bb|rf_a)\[\] =/ { keep=1; sub(/u32/, "uint32_t"); count++ } keep { print } /^};/ { keep=0 } END { if (count != 4) exit 1 }' $< > $@

build/wpa/%.o: $(WPA)/%.c Makefile
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(SYSROOT) -std=c11 -O2 -g -DCONFIG_NO_STDOUT_DEBUG -DCONFIG_NO_WPA_MSG -c $< -o $@

build/wpa-sanitized/%.o: $(WPA)/%.c Makefile
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(SYSROOT) -std=c11 -O1 -g -fsanitize=address,undefined -DCONFIG_NO_STDOUT_DEBUG -DCONFIG_NO_WPA_MSG -c $< -o $@

build/t2u: src/t2u.c $(T2U_HEADERS) build/rtl8821a-tables.h $(WPA_OBJECTS) $(AP_OBJECTS) $(AP_EXTRA_OBJECTS) Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(WPA_OBJECTS) $(AP_OBJECTS) $(AP_EXTRA_OBJECTS) $(LDLIBS) -o $@

build/t2u-sanitized: src/t2u.c $(T2U_HEADERS) build/rtl8821a-tables.h $(WPA_SANITIZED) $(AP_SANITIZED) $(AP_EXTRA_SANITIZED) Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) -O1 -fsanitize=address,undefined $< $(WPA_SANITIZED) $(AP_SANITIZED) $(AP_EXTRA_SANITIZED) $(LDLIBS) -o $@

build/test-usb-reconnect: tests/test-usb-reconnect.c src/t2u.c $(T2U_HEADERS) build/rtl8821a-tables.h $(WPA_OBJECTS) $(AP_OBJECTS) $(AP_EXTRA_OBJECTS) Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(WPA_OBJECTS) $(AP_OBJECTS) $(AP_EXTRA_OBJECTS) $(LDLIBS) -o $@

build/test-usb-reconnect-sanitized: tests/test-usb-reconnect.c src/t2u.c $(T2U_HEADERS) build/rtl8821a-tables.h $(WPA_SANITIZED) $(AP_SANITIZED) $(AP_EXTRA_SANITIZED) Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) -O1 -fsanitize=address,undefined $< $(WPA_SANITIZED) $(AP_SANITIZED) $(AP_EXTRA_SANITIZED) $(LDLIBS) -o $@

probe: build/t2u
	./build/t2u probe

test: build/t2u
	./build/t2u selftest

check: test build/t2u-sanitized build/t2u-tunnel build/t2u-tunnel-sanitized build/t2u-share-test build/probe-vmnet-dhcp build/test-usb-reconnect build/test-usb-reconnect-sanitized build/test-ap-auth build/test-ap-auth-sanitized build/test-ap-eap build/test-ap-eap-sanitized build/test-krack-guard build/test-krack-guard-sanitized build/test-share-broker build/test-share-broker-sanitized
	./build/t2u-share-test selftest
	./build/test-share-broker
	./build/test-share-broker-sanitized
	python3 tests/test-share-cleanup.py
	./build/test-ap-auth
	./build/test-ap-auth-sanitized
	./build/test-ap-eap
	./build/test-ap-eap-sanitized
	./build/test-krack-guard
	./build/test-krack-guard-sanitized
	python3 tests/test-lab-eapol-tool.py
	python3 tests/test-lab-wps-toolkit.py
	python3 tests/test-lab-krack-test.py
	python3 tests/test-monitor-sweep.py
	python3 tests/test-extcap.py
	python3 tests/test-command-args.py
	python3 tests/test-phy-limits.py
	python3 tests/test-pcap-analyze.py
	python3 tests/test-pcap-tools.py
	python3 tests/test-wave3-tools.py
	python3 tests/test-lab-sae-audit.py
	python3 tests/test-lab-pmf-probe.py
	python3 tests/test-lab-frag-audit.py
	python3 tests/test-lab-fuzzer.py
	python3 tests/test-swift-parse.py
	python3 tests/test-swift-driver-process.py
	python3 tests/test-lab-netsim.py
	python3 tests/test-lab-console.py
	python3 tests/test-lab-lure.py
	python3 tests/test-lab-passpoint.py
	./build/t2u-sanitized selftest
	./build/t2u-tunnel selftest
	./build/t2u-tunnel-sanitized selftest
	./build/test-usb-reconnect
	./build/test-usb-reconnect-sanitized
	$(CC) --analyze $(CPPFLAGS) $(CFLAGS) src/t2u.c -o /dev/null
	$(CC) --analyze $(CFLAGS) src/tunnel-helper.c -o /dev/null
	$(CC) --analyze $(CFLAGS) -fblocks src/share-helper.c -o /dev/null

clean:
	rm -rf build/wpa build/wpa-sanitized build/*.o build/t2u build/t2u-sanitized build/t2u-tunnel build/t2u-tunnel-sanitized build/t2u-share-test build/test-* build/probe-* build/rtl8821a-tables.h "build/T2U Wi-Fi.app"

.PHONY: clean
