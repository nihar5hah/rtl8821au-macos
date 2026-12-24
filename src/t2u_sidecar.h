// SPDX-License-Identifier: BSD-3-Clause
// Sidecar passive capture on a running STA RX/TX path + own-session Wireshark keylog.
// Included once from src/t2u.c right after radiotapPacket(); no USB or adapter calls.
#ifndef T2U_SIDECAR_H
#define T2U_SIDECAR_H

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

// Wireshark's 802.11 decryption keys live in a UAT file named 80211_keys
// (epan/dissectors/packet-ieee80211.c: wep_uat, "80211_keys"). Its line grammar is
// uat_load.l CSV: field 0 is the quoted key type ("wpa-psk") and field 1 is the
// quoted key string (dot11decrypt.c parse_key_string WPA_PSK: 32-byte PMK in hex).
// Loading a 32-byte PMK with "wpa-psk" makes dot11decrypt.c derive the PTK from
// EAPOL M1 (ANonce, BSSID/STA addresses) and M2 (SNonce, MIC check), then decrypt
// both pairwise CCMP and group GTK (unwrapped from M3 with the KEK).
#define SIDECAR_KEYLOG_PREFIX "\"wpa-psk\",\""
#define SIDECAR_KEYLOG_SUFFIX "\"\n"

struct SidecarState {
  int fd;
  uint64_t tsfExt;
  bool haveTsf;
  bool failed;
  uint64_t saved, skipped, writeErrors;
};

static struct SidecarState sidecar = {.fd = -1};
static int sidecarKeylogFd = -1;
static char sidecarPcapPath[PATH_MAX];
static char sidecarKeylogPath[PATH_MAX];
static bool sidecarKeylogWritten;
static bool sidecarKeylogFailed;

static uint64_t sidecarNowWallUs(void) {
  struct timeval tv;
  if (gettimeofday(&tv, NULL)) return 0;
  return (uint64_t)tv.tv_sec * 1000000u + (uint64_t)tv.tv_usec;
}

static int sidecarWriteAll(int fd, const uint8_t *buf, size_t length) {
  size_t offset = 0;
  while (offset < length) {
    ssize_t n = write(fd, buf + offset, length - offset);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return -1;
    offset += (size_t)n;
  }
  return 0;
}

// Create or truncate a regular output file with mode 0600, refusing symlinks and
// non-regular files (such as FIFOs or devices) without blocking on open().
static int sidecarOpenOutput(const char *path) {
  if (!path || !path[0] || !strcmp(path, "-")) { errno = EINVAL; return -1; }
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
    close(fd);
    errno = EINVAL;
    return -1;
  }
  int flags = fcntl(fd, F_GETFL);
  if (flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) || fchmod(fd, 0600)) {
    int savedErrno = errno;
    close(fd);
    errno = savedErrno;
    return -1;
  }
  return fd;
}

// Classic little-endian PCAP global header: magic 0xa1b2c3d4, version 2.4,
// thiszone 0, sigfigs 0, snaplen 65535, network DLT_IEEE802_11_RADIO (127).
static size_t sidecarPcapGlobalHeader(uint8_t h[24]) {
  memset(h, 0, 24);
  WPA_PUT_LE32(h, 0xa1b2c3d4u);
  WPA_PUT_LE16(h + 4, 2);
  WPA_PUT_LE16(h + 6, 4);
  WPA_PUT_LE32(h + 16, 65535);
  WPA_PUT_LE32(h + 20, 127);
  return 24;
}

static int sidecarPcapInitFd(int fd) {
  uint8_t h[24];
  sidecarPcapGlobalHeader(h);
  return fd < 0 ? -1 : sidecarWriteAll(fd, h, sizeof(h));
}

// 16-byte classic PCAP per-packet header (seconds, microseconds, incl_len, orig_len).
static size_t sidecarPcapRecordHeader(uint64_t wallUsec, size_t len, uint8_t out[16]) {
  WPA_PUT_LE32(out, (uint32_t)(wallUsec / 1000000u));
  WPA_PUT_LE32(out + 4, (uint32_t)(wallUsec % 1000000u));
  WPA_PUT_LE32(out + 8, (uint32_t)len);
  WPA_PUT_LE32(out + 12, (uint32_t)len);
  return 16;
}

// Byte-identical to t2u monitor packets (same radiotapPacket encoder).
static size_t sidecarRadiotap(const struct RxRecord *rx, unsigned channel,
                              uint8_t packet[16419]) {
  if (!rx || !rx->frame) return 0;
  return radiotapPacket(rx, channel, packet);
}

// Returns 0 on write, intentional skip, or already-disabled sidecar; -1 on first write failure.
static int sidecarWriteRecord(struct SidecarState *s, const struct RxRecord *rx,
                              unsigned channel, uint64_t nowWallUs, bool updateTsf) {
  if (!s || s->fd < 0) return -1;
  if (s->failed) return 0;
  if (!rx || !rx->frame || rx->c2h) { s->skipped++; return 0; }
  uint8_t out[16464];
  size_t length = sidecarRadiotap(rx, channel, out + 16);
  if (!length) { s->skipped++; return 0; }
  // Descriptor TSFT is low 32 bits; count wraps with captureRecord's int32 delta rule.
  // Synthesized TX MPDUs have no hardware RX TSFT, so reuse the last RX TSFT without mutating it.
  uint64_t tsft = s->haveTsf ? s->tsfExt : 0;
  if (updateTsf) {
    if (!s->haveTsf) {
      tsft = (uint64_t)rx->tsf;
      s->tsfExt = tsft;
      s->haveTsf = true;
    } else {
      int32_t diff = (int32_t)(rx->tsf - (uint32_t)s->tsfExt);
      if (diff > 0) s->tsfExt += (uint64_t)(uint32_t)diff;
      tsft = s->tsfExt;
    }
  }
  WPA_PUT_LE64(out + 16 + 8, tsft);
  sidecarPcapRecordHeader(nowWallUs, length, out);
  if (sidecarWriteAll(s->fd, out, length + 16)) {
    s->writeErrors++;
    s->failed = true;
    fputs("sidecar: capture write failed; disabling further writes\n", stderr);
    return -1;
  }
  s->saved++;
  return 0;
}

static int sidecarRecordRx(struct SidecarState *s, const struct RxRecord *rx,
                           unsigned channel, uint64_t nowWallUs) {
  return sidecarWriteRecord(s, rx, channel, nowWallUs, true);
}

// Skip RX records already decrypted in hardware (Protected bit still set, payload plaintext/MIC stripped).
static void sidecarTapRx(struct SidecarState *s, const struct RxRecord *rx,
                         bool hwCryptoActive, unsigned channel) {
  if (!s || s->fd < 0 || s->failed) return;
  if (hwCryptoActive && rx && rx->hwDecrypted) { s->skipped++; return; }
  (void)sidecarRecordRx(s, rx, channel, sidecarNowWallUs());
}

// Record our own transmitted MPDU (EAPOL M2/M4 or SW-encrypted data) with a computed FCS so
// Wireshark sees both directions of the 4-way handshake and data traffic. TX MPDUs carry no
// FCS in memory, so append a CRC32 FCS in a stack copy before encoding radiotap.
static int sidecarRecordTxMpdu(struct SidecarState *s, const uint8_t *frame,
                               size_t length, unsigned channel, uint64_t nowWallUs) {
  if (!s || s->fd < 0) return -1;
  if (s->failed) return 0;
  uint8_t mpdu[4100];
  if (!frame || length < 14 || length + 4 > sizeof(mpdu)) { s->skipped++; return 0; }
  memcpy(mpdu, frame, length);
  WPA_PUT_LE32(mpdu + length, (uint32_t)crc32(0, mpdu, (uInt)length));
  struct RxRecord tx = {.frame=mpdu, .length=length + 4, .rate=4}; // 12 Mbps OFDM, FCS valid.
  return sidecarWriteRecord(s, &tx, channel, nowWallUs, false);
}

static size_t sidecarKeylogPmkLine(const uint8_t pmk32[32], char line[256]) {
  static const char hex[] = "0123456789abcdef";
  const char prefix[] = SIDECAR_KEYLOG_PREFIX, suffix[] = SIDECAR_KEYLOG_SUFFIX;
  size_t pos = 0;
  for (const char *p = prefix; *p; p++) line[pos++] = *p;
  for (unsigned i = 0; i < 32; i++) {
    line[pos++] = hex[pmk32[i] >> 4];
    line[pos++] = hex[pmk32[i] & 15];
  }
  for (const char *p = suffix; *p; p++) line[pos++] = *p;
  line[pos] = 0;
  return pos;
}

// Writes the own-session PMK line once per session to the 0600 keylog fd (never to stdout/stderr)
// and always scrubs the formatted stack buffer before returning.
static int sidecarKeylogWritePmk(const uint8_t pmk32[32]) {
  if (sidecarKeylogFd < 0 || sidecarKeylogWritten || sidecarKeylogFailed) return 0;
  if (!pmk32) return -1;
  char line[256];
  size_t n = sidecarKeylogPmkLine(pmk32, line);
  int rc = sidecarWriteAll(sidecarKeylogFd, (const uint8_t *)line, n);
  forced_memzero(line, sizeof(line));
  if (rc) {
    sidecarKeylogFailed = true;
    fputs("sidecar: keylog write failed; disabling keylog export\n", stderr);
    return -1;
  }
  sidecarKeylogWritten = true;
  return 0;
}

static int sidecarClose(struct SidecarState *s) {
  if (!s || s->fd < 0) return 0;
  int fd = s->fd;
  s->fd = -1;
  s->haveTsf = false;
  s->tsfExt = 0;
  s->failed = false;
  return close(fd);
}

static void sidecarKeylogClose(void) {
  if (sidecarKeylogFd >= 0) { close(sidecarKeylogFd); sidecarKeylogFd = -1; }
  sidecarKeylogWritten = false;
  sidecarKeylogFailed = false;
}

// Pure memory checks plus temp-file round trips covering format, TSFT, TX FCS,
// open flags (0600, O_NOFOLLOW, O_TRUNC, FIFO rejection), keylog, and write errors.
static int sidecarSelftest(void) {
  uint8_t global[24];
  static const uint8_t expectedGlobal[24] = {
    0xd4,0xc3,0xb2,0xa1, 0x02,0x00, 0x04,0x00, 0,0,0,0, 0,0,0,0,
    0xff,0xff,0x00,0x00, 0x7f,0x00,0x00,0x00};
  if (sidecarPcapGlobalHeader(global) != 24 || memcmp(global, expectedGlobal, 24))
    return 1;
  uint8_t recHdr[16];
  if (sidecarPcapRecordHeader(1700000000123456ULL, 123, recHdr) != 16 ||
      WPA_GET_LE32(recHdr) != 1700000000u || WPA_GET_LE32(recHdr + 4) != 123456u ||
      WPA_GET_LE32(recHdr + 8) != 123 || WPA_GET_LE32(recHdr + 12) != 123) return 1;
  if (sidecarNowWallUs() < 1000000000000000ULL) return 1;

  uint8_t frame[128];
  memset(frame, 0x5a, sizeof(frame));
  frame[0] = 0x08; frame[1] = 0x41; // Data frame with Protected bit set.
  WPA_PUT_LE32(frame + sizeof(frame) - 4, (uint32_t)crc32(0, frame, sizeof(frame) - 4));
  const struct { uint8_t rate, bw, coding; bool signal; int8_t dbm; } variants[] = {
    {0, 0, 0, false, 0}, {4, 0, 0, true, -55}, {8, 0, 0, true, -70},
    {20, 1, 3, true, -61}, {35, 2, 0, false, 0}, {46, 1, 1, true, -48}, {51, 2, 2, true, -80},
  };
  uint8_t expected[16419], got[16419];
  for (size_t i = 0; i < COUNT(variants); i++) {
    struct RxRecord rx = {.frame=frame, .length=sizeof(frame), .tsf=0x1000u + (uint32_t)i,
      .rate=variants[i].rate, .bandwidth=variants[i].bw, .codingFlags=variants[i].coding,
      .hasSignal=variants[i].signal, .signalDbm=variants[i].dbm};
    size_t a = radiotapPacket(&rx, 36, expected);
    size_t b = sidecarRadiotap(&rx, 36, got);
    if (!a || a != b || memcmp(expected, got, a)) return 1;
    size_t hdrOff = WPA_GET_LE16(got + 2);
    if ((hdrOff + sizeof(frame)) != a || !(got[16] & 0x04) || (got[16] & 0x40)) return 1;
  }
  // Bad FCS sets 0x40; c2h, NULL frame, bad length, and bad channel return 0.
  {
    struct RxRecord bad = {.frame=frame, .length=sizeof(frame), .rate=4, .crcError=true};
    struct RxRecord c2h = {.frame=frame, .length=sizeof(frame), .rate=4, .c2h=true};
    struct RxRecord noFrame = {.frame=NULL, .length=sizeof(frame), .rate=4};
    struct RxRecord truncFrame = {.frame=frame, .length=10, .rate=4};
    if (!radiotapPacket(&bad, 1, expected) || !(expected[16] & 0x40)) return 1;
    if (sidecarRadiotap(&c2h, 1, got) || sidecarRadiotap(&bad, 999, got) ||
        sidecarRadiotap(&noFrame, 1, got) || sidecarRadiotap(&truncFrame, 1, got)) return 1;
  }

  // Closed/NULL state rejects cleanly without dereferencing.
  {
    struct SidecarState closed = {.fd = -1};
    if (sidecarRecordRx(NULL, NULL, 1, 0) != -1 ||
        sidecarRecordRx(&closed, NULL, 1, 0) != -1 ||
        sidecarRecordTxMpdu(NULL, frame, 40, 1, 0) != -1 ||
        sidecarRecordTxMpdu(&closed, frame, 40, 1, 0) != -1) return 1;
  }

  int rc = 1;
  char tempPath[] = "/tmp/t2u-sidecar.XXXXXX";
  char keyPath[] = "/tmp/t2u-sidecar-key.XXXXXX";
  char linkPath[64] = {0}, dangPath[64] = {0}, dangTarget[64] = {0}, fifoPath[64] = {0};
  int fd = mkstemp(tempPath);
  if (fd < 0) return 1;
  close(fd);
  int kfd = mkstemp(keyPath);
  if (kfd < 0) { unlink(tempPath); return 1; }
  close(kfd);
  snprintf(linkPath, sizeof(linkPath), "%s.lnk", tempPath);
  snprintf(dangPath, sizeof(dangPath), "%s.dng", tempPath);
  snprintf(dangTarget, sizeof(dangTarget), "%s.tgt", tempPath);
  snprintf(fifoPath, sizeof(fifoPath), "%s.fifo", tempPath);

  struct SidecarState st = {.fd = -1};
  int roFd = -1;
  if (chmod(tempPath, 0644) || chmod(keyPath, 0644)) goto out;
  // Write sentinel data to verify O_TRUNC clears pre-existing content and fchmod locks mode to 0600.
  {
    int prep = open(tempPath, O_WRONLY);
    if (prep < 0 || write(prep, "old", 3) != 3) { if (prep >= 0) close(prep); goto out; }
    close(prep);
  }
  if (sidecarOpenOutput("") >= 0 || sidecarOpenOutput("-") >= 0) goto out;
  if (symlink(tempPath, linkPath) || symlink(dangTarget, dangPath) || mkfifo(fifoPath, 0600)) goto out;
  if (sidecarOpenOutput(linkPath) >= 0 || errno != ELOOP) goto out;
  if (sidecarOpenOutput(dangPath) >= 0 || errno != ELOOP) goto out;
  struct stat stCheck;
  if (lstat(dangTarget, &stCheck) == 0) goto out; // Dangling symlink target must not be created.
  if (sidecarOpenOutput(fifoPath) >= 0) goto out;

  fd = sidecarOpenOutput(tempPath);
  if (fd < 0 || fstat(fd, &stCheck) || (stCheck.st_mode & 0777) != 0600 || stCheck.st_size != 0) goto out;
  st.fd = fd;
  if (sidecarPcapInitFd(fd)) goto out;

  struct RxRecord r1 = {.frame=frame, .length=sizeof(frame), .rate=4, .tsf=0xfffffffeu};
  struct RxRecord r2 = {.frame=frame, .length=sizeof(frame), .rate=20, .tsf=5u, .bandwidth=1};
  struct RxRecord r3 = {.frame=frame, .length=sizeof(frame), .rate=4, .tsf=0x70000000u};
  struct RxRecord c2h = {.frame=frame, .length=sizeof(frame), .rate=4, .c2h=true, .tsf=9u};
  struct RxRecord truncRx = {.frame=frame, .length=8, .rate=4, .tsf=0x12345678u};
  struct RxRecord hwRx = {.frame=frame, .length=sizeof(frame), .rate=4, .tsf=0x77777777u, .hwDecrypted=true};

  if (sidecarRecordRx(&st, &r1, 1, 1700000000000001ULL) ||
      sidecarRecordRx(&st, &c2h, 1, 1700000000000002ULL) ||
      sidecarRecordRx(&st, &truncRx, 1, 1700000000000002ULL) ||
      sidecarRecordRx(&st, NULL, 1, 1700000000000002ULL) ||
      sidecarRecordRx(&st, &r2, 1, 1700000000000003ULL) ||
      sidecarRecordTxMpdu(&st, frame, 40, 1, 1700000000000004ULL) ||
      sidecarRecordTxMpdu(&st, NULL, 40, 1, 1700000000000004ULL) ||
      sidecarRecordTxMpdu(&st, frame, 10, 1, 1700000000000004ULL) ||
      sidecarRecordRx(&st, &r2, 1, 1700000000000005ULL) || // consecutive same TSF: delta 0
      sidecarRecordRx(&st, &r3, 1, 1700000000000006ULL) || // high bit set
      sidecarRecordTxMpdu(&st, frame, 40, 1, 1700000000000007ULL)) goto out; // must NOT jump tsfExt
  // hwDecrypted skipped only when hwCryptoActive is true.
  sidecarTapRx(&st, &hwRx, true, 1);
  if (st.saved != 6 || st.skipped != 6 || st.writeErrors != 0 ||
      st.tsfExt != 0x170000000ULL) goto out;
  if (sidecarClose(&st) || sidecarClose(&st) || st.fd != -1) goto out;

  int readFd = open(tempPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (readFd < 0) goto out;
  uint8_t buf[65536];
  ssize_t n;
  size_t total = 0;
  while ((n = read(readFd, buf + total, sizeof(buf) - total)) > 0) total += (size_t)n;
  close(readFd);
  size_t l1 = radiotapPacket(&r1, 1, expected);
  size_t l2 = radiotapPacket(&r2, 1, expected);
  size_t l3 = radiotapPacket(&r3, 1, expected);
  uint8_t txFrame[44];
  memcpy(txFrame, frame, 40);
  uint32_t txFcs = (uint32_t)crc32(0, txFrame, 40);
  WPA_PUT_LE32(txFrame + 40, txFcs);
  struct RxRecord tx = {.frame=txFrame, .length=44, .rate=4};
  size_t lt = radiotapPacket(&tx, 1, expected);
  if (total != 24 + (16 + l1) + (16 + l2) + (16 + lt) + (16 + l2) + (16 + l3) + (16 + lt)) goto out;
  if (memcmp(buf, expectedGlobal, 24)) goto out;
  size_t off = 24;
  uint64_t expectedTsft[6] = {
    0xfffffffeULL, 0x100000005ULL, 0x100000005ULL,
    0x100000005ULL, 0x170000000ULL, 0x170000000ULL
  };
  size_t expectedLen[6] = {l1, l2, lt, l2, l3, lt};
  for (unsigned i = 0; i < 6; i++) {
    if (WPA_GET_LE32(buf + off + 8) != expectedLen[i] ||
        WPA_GET_LE64(buf + off + 16 + 8) != expectedTsft[i]) goto out;
    size_t hdrOff = WPA_GET_LE16(buf + off + 16 + 2);
    const uint8_t *mpdu = buf + off + 16 + hdrOff;
    if (i == 2 || i == 5) {
      if (buf[off + 16 + 16] & 0x40) goto out; // TX FCS must be valid
      if (memcmp(mpdu, txFrame, sizeof(txFrame))) goto out;
    } else if (memcmp(mpdu, frame, sizeof(frame))) goto out;
    off += 16 + expectedLen[i];
  }

  // Write failure disables further writes cleanly after counting one error.
  roFd = open(tempPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (roFd < 0) goto out;
  struct SidecarState failing = {.fd = roFd};
  if (sidecarRecordRx(&failing, &r1, 1, 1700000000000001ULL) != -1 ||
      !failing.failed || failing.writeErrors != 1) goto out;
  if (sidecarRecordRx(&failing, &r1, 1, 1700000000000002ULL) != 0 ||
      sidecarRecordTxMpdu(&failing, frame, 40, 1, 1700000000000003ULL) != 0 ||
      failing.writeErrors != 1) goto out;
  (void)sidecarClose(&failing);
  roFd = -1;

  // Keylog open (0600, truncated), format, write-once-per-session, and close reset.
  uint8_t pmk[32];
  for (unsigned i = 0; i < sizeof(pmk); i++) pmk[i] = (uint8_t)(i * 7u + 3u);
  char keyLine[256];
  size_t keyLen = sidecarKeylogPmkLine(pmk, keyLine);
  // 11-byte prefix + 64 lowercase hex + 2-byte suffix = 77 bytes plus NUL.
  if (keyLen != 77 || strcmp(keyLine + 75, SIDECAR_KEYLOG_SUFFIX) != 0 ||
      strncmp(keyLine, SIDECAR_KEYLOG_PREFIX, 11) != 0) goto out;
  for (unsigned i = 0; i < 32; i++) {
    if (keyLine[11 + i * 2] != "0123456789abcdef"[pmk[i] >> 4] ||
        keyLine[12 + i * 2] != "0123456789abcdef"[pmk[i] & 15]) goto out;
  }
  sidecarKeylogFd = sidecarOpenOutput(keyPath);
  if (sidecarKeylogFd < 0 || fstat(sidecarKeylogFd, &stCheck) ||
      (stCheck.st_mode & 0777) != 0600) goto out;
  if (sidecarKeylogWritePmk(pmk) || !sidecarKeylogWritten ||
      sidecarKeylogWritePmk(pmk)) goto out; // second write in same session is a no-op
  sidecarKeylogClose();
  if (sidecarKeylogFd != -1 || sidecarKeylogWritten || sidecarKeylogFailed) goto out;
  int keyRead = open(keyPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (keyRead < 0) goto out;
  char keyGot[256] = {0};
  ssize_t kn = read(keyRead, keyGot, sizeof(keyGot));
  close(keyRead);
  if (kn != 77 || memcmp(keyGot, keyLine, 77)) goto out;
  forced_memzero(pmk, sizeof(pmk));
  forced_memzero(keyLine, sizeof(keyLine));
  forced_memzero(keyGot, sizeof(keyGot));
  rc = 0;
out:
  if (sidecarClose(&st)) rc = 1;
  if (roFd >= 0) close(roFd);
  sidecarKeylogClose();
  unlink(fifoPath);
  unlink(dangPath);
  unlink(linkPath);
  unlink(keyPath);
  unlink(tempPath);
  if (rc) return 1;
  puts("PASS: sidecar radiotap identity, PCAP headers/records, TSFT wrap/TX stability, 0600/O_NOFOLLOW/O_TRUNC/FIFO, write-error guard, keylog PMK");
  return 0;
}

#endif // T2U_SIDECAR_H
