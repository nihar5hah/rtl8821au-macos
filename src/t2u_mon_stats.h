#ifndef T2U_MON_STATS_H
#define T2U_MON_STATS_H

// Pure monitor measurement helpers: Radiotap layout, TSF wrap tracking,
// capture-loss accounting and channel-survey estimates. No USB calls.

struct MonTsfClock {
  uint64_t tsft;          // Extended 64-bit hardware TSF (microseconds).
  uint64_t wraps;         // Count of 32-bit counter rollovers observed.
  bool initialized;
};

// Extend a 32-bit microsecond TSF to 64 bits. Signed 32-bit delta is standard for
// wraps (rtw/mac80211 style). Only advance `tsft` forward so out-of-order or
// backward timestamps (per-frame TSFT is set at RX start, aggregate arrival order
// can differ slightly) never break monotonicity. Count wrap crossings via
// forward rollover detection.
static uint64_t monTsfExtend(struct MonTsfClock *clock, uint32_t low) {
  if (!clock->initialized) {
    clock->tsft = low;
    clock->initialized = true;
    return clock->tsft;
  }
  uint32_t prevLow = (uint32_t)clock->tsft;
  int32_t delta = (int32_t)(low - prevLow);
  if (delta >= 0) {
    if (low < prevLow) clock->wraps++; // Forward 32-bit microsecond rollover (~71 min).
    clock->tsft += (uint64_t)(uint32_t)delta;
  }
  // Backward steps (out-of-order aggregate RX start times or clock jumps) leave
  // clock->tsft unchanged so the extended TSFT stays non-decreasing.
  return clock->tsft;
}

// Radiotap field offsets computed strictly from it_present and spec align/size.
// Spec (radiotap.h / wpa_supplicant utils/radiotap.c / radiotap.org):
//   bit0 TSFT(align8,size8), bit1 FLAGS(1,1), bit2 RATE(1,1), bit3 CHANNEL(2,4),
//   bit5 DBM_ANTSIGNAL(1,1), bit19 MCS(1,3), bit21 VHT(2,12).
struct RadiotapOffsets {
  size_t length;
  size_t tsft, flags, rate, channel, signal, mcs, vht;
};

static size_t radiotapFieldOffset(size_t *pos, unsigned present, unsigned bit,
                                 size_t align, size_t size) {
  if (!(present & (1u << bit))) return SIZE_MAX;
  *pos = (*pos + align - 1) & ~(align - 1);
  size_t offset = *pos;
  *pos += size;
  return offset;
}

static struct RadiotapOffsets radiotapLayout(uint32_t present) {
  struct RadiotapOffsets o;
  size_t pos = 8;
  o.tsft = radiotapFieldOffset(&pos, present, 0, 8, 8);
  o.flags = radiotapFieldOffset(&pos, present, 1, 1, 1);
  o.rate = radiotapFieldOffset(&pos, present, 2, 1, 1);
  o.channel = radiotapFieldOffset(&pos, present, 3, 2, 4);
  o.signal = radiotapFieldOffset(&pos, present, 5, 1, 1);
  o.mcs = radiotapFieldOffset(&pos, present, 19, 1, 3);
  o.vht = radiotapFieldOffset(&pos, present, 21, 2, 12);
  o.length = pos;
  return o;
}

// Pure capture-loss reconciliation for monitor captureRecord outcomes.
// Non-C2H decoded records: frames = saved + filtered + unencodable.
static bool monLossIdentityHolds(uint64_t frames, uint64_t saved,
                                 uint64_t filtered, uint64_t unencodable) {
  return frames == saved + filtered + unencodable;
}

// Pure channel busy estimate (0..100 percent) from a CCA/event delta and dwell time.
// `ccaDelta` is the total CCA assertion count delta over `dwellMs` (or, for a
// pure CCA-count proxy without CCA-duration units, events scaled per dwell).
// Without a CCA duration-per-assertion unit from rtw88, busy% from CCA count alone
// is NOT exact RF duty cycle; we report CCA count and FA rate directly, and compute
// busy_pct from `activeTicks` against `totalTicks` when a time-unit counter is
// available (0 when not).
static unsigned monBusyPercent(uint64_t activeTicks, uint64_t totalTicks) {
  if (!totalTicks) return 0;
  uint64_t pct = activeTicks >= totalTicks ? 100 : (activeTicks * 100 + totalTicks / 2) / totalTicks;
  return pct > 100 ? 100 : (unsigned)pct;
}

struct SurveySample {
  uint16_t ofdmFa, cckFa;
  uint16_t ofdmCca, cckCca;
  uint8_t igi, cckEnable;
};

// Pure survey metric calculation (testable offline without hardware).
static void surveyCompute(const struct SurveySample *a, const struct SurveySample *b,
                          unsigned dwellMs, uint64_t signalSum, unsigned signalCount,
                          int rssiOffsetDbm, unsigned *busyPct, uint32_t *faDelta,
                          uint32_t *ccaDelta, int *rssiDbm, bool *hasRssi,
                          int *noiseDbm, double *faRate) {
  uint32_t faO = (uint16_t)(b->ofdmFa - a->ofdmFa);
  uint32_t faC = b->cckEnable && a->cckEnable ? (uint16_t)(b->cckFa - a->cckFa) : 0;
  uint32_t ccO = (uint16_t)(b->ofdmCca - a->ofdmCca);
  uint32_t ccC = b->cckEnable && a->cckEnable ? (uint16_t)(b->cckCca - a->cckCca) : 0;
  *faDelta = faO + faC;
  *ccaDelta = ccO + ccC;
  *faRate = dwellMs ? (double)*faDelta * 1000.0 / (double)dwellMs : 0;
  uint64_t ccaPerSec = dwellMs ? (uint64_t)(*ccaDelta) * 1000ull / dwellMs : 0;
  *busyPct = monBusyPercent(ccaPerSec, 20000);
  if (signalCount) {
    int dbm = (int)(signalSum / signalCount) - 120 + rssiOffsetDbm;
    *rssiDbm = dbm < -110 ? -110 : dbm > 17 ? 17 : dbm;
    *hasRssi = true;
  } else {
    *rssiDbm = 0;
    *hasRssi = false;
  }
  *noiseDbm = (int)b->igi - 110;
}

// Pure selftest for measurement foundations (called from monitorSelftest).
static int monStatsSelftest(void) {
  struct MonTsfClock c = {0};
  if (monTsfExtend(&c, 0u) != 0u || !c.initialized || c.wraps) return 1;
  if (monTsfExtend(&c, 0xfffffff0u) != 0u || c.tsft != 0u || c.wraps) return 1; // Jump >= 2^31 is treated as backward, never a wrap.
  c = (struct MonTsfClock){0};
  if (monTsfExtend(&c, 0xfffffff0u) != 0xfffffff0u || c.wraps) return 1;
  if (monTsfExtend(&c, 0xfffffff8u) != 0xfffffff8u || c.wraps) return 1;
  if (monTsfExtend(&c, 0x10u) != 0x100000010ull || c.wraps != 1) return 1;
  // Small backward step inside one RX buffer must not decrease TSFT or count a wrap.
  if (monTsfExtend(&c, 0x08u) != 0x100000010ull || c.wraps != 1) return 1;
  if (monTsfExtend(&c, 0x80000000u) != 0x180000000ull || c.wraps != 1) return 1;
  if (monTsfExtend(&c, 0xffffffffu) != 0x1ffffffffull || c.wraps != 1) return 1;
  if (monTsfExtend(&c, 0u) != 0x200000000ull || c.wraps != 2) return 1;

  uint32_t present = (1u << 0) | (1u << 1) | (1u << 3) | (1u << 19);
  struct RadiotapOffsets o = radiotapLayout(present);
  if (o.tsft != 8 || o.flags != 16 || o.channel != 18 || o.mcs != 22 || o.length != 25) return 1;
  present |= (1u << 5) | (1u << 2);
  o = radiotapLayout(present);
  if (o.tsft != 8 || o.flags != 16 || o.rate != 17 || o.channel != 18 ||
      o.signal != 22 || o.mcs != 23 || o.length != 26) return 1;
  if (monBusyPercent(0, 0) != 0 || monBusyPercent(25, 100) != 25 ||
      monBusyPercent(200, 100) != 100 || monBusyPercent(1, 3) != 33) return 1;
  if (!monLossIdentityHolds(10, 4, 5, 1) || monLossIdentityHolds(10, 4, 5, 2)) return 1;

  struct SurveySample s0 = {.ofdmFa=0xfff0u, .cckFa=0xfff0u, .ofdmCca=0xff00u, .cckCca=0xff00u, .igi=40, .cckEnable=1};
  struct SurveySample s1 = {.ofdmFa=0x0010u, .cckFa=0x0008u, .ofdmCca=0x0100u, .cckCca=0x0010u, .igi=42, .cckEnable=1};
  unsigned bPct = 0; uint32_t faD = 0, ccD = 0; int rD = 0, nD = 0; bool hasR = true; double fRate = 0;
  surveyCompute(&s0, &s1, 500, 0, 0, -60, &bPct, &faD, &ccD, &rD, &hasR, &nD, &fRate);
  if (faD != 56 || ccD != 784 || hasR || rD != 0 || nD != -68) return 1;
  // cckEnable transition (0 -> 1) ignores CCK counters; RSSI clamps to [-110, 17].
  s0.cckEnable = 0;
  surveyCompute(&s0, &s1, 500, 12, 1, -60, &bPct, &faD, &ccD, &rD, &hasR, &nD, &fRate);
  if (faD != 32 || ccD != 512 || !hasR || rD != -110) return 1;
  surveyCompute(&s0, &s1, 500, 130, 1, 60, &bPct, &faD, &ccD, &rD, &hasR, &nD, &fRate);
  if (!hasR || rD != 17) return 1;
  return 0;
}

#endif
