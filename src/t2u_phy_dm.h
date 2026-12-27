#if !defined(T2U_PHY_DM_RADIO) && !defined(T2U_PHY_DM_CORE_H)
#define T2U_PHY_DM_CORE_H

// Adaptive RTL8821A PHY Dynamic Management (DIG + CCK PD + Thermal TX Power Tracking)
// and custom MAC address override (--mac random|XX:XX:XX:XX:XX:XX).
// Register addresses, masks, and tables match references/rtw88/{phy.c,rtw88xxa.c,rtw8821a.c,rtw8821a_table.c}.

static struct {
  bool customMac;
  bool randomMac;
  uint8_t mac[6];
} macOverride;

static const uint8_t *activeOwnMac(const uint8_t efuse[512]) {
  return macOverride.customMac ? macOverride.mac : (efuse + 0x107);
}

static bool parseMacOption(const char *arg) {
  if (!arg || !*arg) return false;
  if (!strcmp(arg, "random")) {
    if (os_get_random(macOverride.mac, 6)) return false;
    macOverride.mac[0] = (uint8_t)((macOverride.mac[0] | 0x02u) & ~0x01u); // Locally administered unicast
    macOverride.customMac = true;
    macOverride.randomMac = true;
    return true;
  }
  uint8_t m[6];
  if (strlen(arg) != 17 || hwaddr_aton(arg, m) || !unicastMac(m)) return false;
  memcpy(macOverride.mac, m, 6);
  macOverride.customMac = true;
  macOverride.randomMac = false;
  return true;
}

struct PhyDmState {
  // DIG state
  uint8_t curIgi;
  uint8_t preMinRssi;
  uint8_t igiHistory[4];
  uint32_t faHistory[4];
  uint8_t igiBitmap;
  bool damping;
  uint8_t dampingRssi;
  unsigned dampingCnt;
  uint32_t cckFaAvg;
  uint8_t cckPdLevel;
  uint32_t lastTotalFa, lastOfdmFa, lastCckFa;
  // Thermal tracking state
  uint8_t efuseThermal;
  uint8_t thermalAvg;
  uint8_t thermalIqk;
  bool thermalInitialized;
  bool thermalTriggered;
  uint8_t defaultOfdmIdx;
  uint8_t curOfdmIdx;
  // Tracked for telemetry/pending HW TXAGC/IQK hookup; phyDmTick currently updates BB swing only.
  int8_t remnantOfdm;
  int8_t remnantCck;
  bool needIqk;
  uint64_t nextTickMs;
};
static struct PhyDmState activePhyDm;

// rtw88xxa_txscale_tbl[37] (0.5 dB/step; idx 24 = 0x200 unity)
static const uint16_t rtw8821aTxScaleTbl[37] = {
  0x081,0x088,0x090,0x099,0x0a2,0x0ac,0x0b6,0x0c0,0x0cc,0x0d8,0x0e5,0x0f2,
  0x101,0x110,0x120,0x131,0x143,0x156,0x16a,0x180,0x197,0x1af,0x1c8,0x1e3,
  0x200,0x21e,0x23e,0x261,0x285,0x2ab,0x2d3,0x2fe,0x32b,0x35c,0x38e,0x3c4,0x3fe
};

// rtw8821a_table.c delta swing tables (size 30)
static const uint8_t rtw8821aDelta5g[30] = {
  0,0,1,2,3,3,4,5,6,6,7,8,9,9,10,11,12,12,13,14,15,15,16,16,16,16,16,16,16,16
};
static const uint8_t rtw8821aDelta2gP[30] = {
  0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,12,12,12,12
};
static const uint8_t rtw8821aDelta2gN[30] = {
  0,1,1,2,2,2,3,3,3,4,4,4,5,5,5,6,6,6,7,7,7,8,8,8,9,9,9,10,10,10
};

static void phyDmInit(struct PhyDmState *dm, const uint8_t efuse[512], unsigned channel, uint64_t now) {
  memset(dm, 0, sizeof(*dm));
  dm->curIgi = 0x20;
  for (unsigned i = 0; i < 4; i++) dm->igiHistory[i] = 0x20;
  dm->cckPdLevel = 1;
  dm->efuseThermal = efuse ? efuse[0xba] : 0xff; // Logical EFUSE 0xba = thermal_meter
  dm->thermalAvg = dm->efuseThermal;
  dm->thermalIqk = dm->efuseThermal;
  static const uint8_t defIdx[4] = {24, 18, 12, 6};
  uint8_t swingBits = efuse ? (band24(channel) ? (efuse[0xc6] & 3u) : (efuse[0xc7] & 3u)) : 0u;
  dm->defaultOfdmIdx = defIdx[swingBits];
  dm->curOfdmIdx = dm->defaultOfdmIdx;
  dm->nextTickMs = now + 2000;
}

static uint8_t phyDmClampU8(int v, uint8_t lo, uint8_t hi) {
  if (v < (int)lo) return lo;
  if (v > (int)hi) return hi;
  return (uint8_t)v;
}

// Pure DIG step calculation (references/rtw88/phy.c: rtw_phy_dig + damping).
static uint8_t phyDmComputeDig(struct PhyDmState *dm, bool linked, uint8_t minRssi,
                               uint32_t totalFa) {
  static const uint32_t thLinked[3]   = {750, 500, 250};
  static const uint32_t thUnlinked[3] = {5000, 4000, 2000};
  const uint32_t *faTh = linked ? thLinked : thUnlinked;
  uint8_t digMax = linked ? 0x5a : 0x2a;
  uint8_t digMid = linked ? 0x40 : 0x26;
  uint8_t digMin = linked ? 0x20 : 0x1c;
  uint8_t effRssi = (linked && minRssi > digMin) ? minRssi : digMin;
  uint8_t capMax = (effRssi + 15u < digMax) ? (uint8_t)(effRssi + 15u) : digMax;
  uint8_t lower = phyDmClampU8(effRssi, digMin, digMid);
  uint8_t upper = phyDmClampU8((int)lower + 15, digMin, capMax);

  // Release damping if RSSI shifted > 3 or freeze window elapsed.
  if (dm->damping) {
    int diff = (int)effRssi - (int)dm->dampingRssi;
    if (diff < 0) diff = -diff;
    if (diff > 3 || ++dm->dampingCnt > 20) {
      dm->damping = false;
      dm->dampingCnt = 0;
    } else {
      return dm->curIgi;
    }
  }

  const uint8_t stepFast[3] = {6, 4, 2};
  const uint8_t stepNorm[3] = {4, 3, 2};
  const uint8_t *step = (linked && dm->preMinRssi > effRssi) ? stepFast : stepNorm;
  int next = (int)dm->curIgi;
  for (unsigned lvl = 0; lvl < 3; lvl++) {
    if (totalFa > faTh[lvl]) { next += step[lvl]; break; }
  }
  next -= 2; // Net: +2/+4 (>extra_high), +1/+2 (>high), 0 (>low), -2 (<=low)
  uint8_t out = phyDmClampU8(next, lower, upper);

  // Shift 4-sample history & check oscillation damping (0101 or 1001).
  bool up = out > dm->igiHistory[0];
  dm->igiBitmap = (uint8_t)(((dm->igiBitmap << 1) | (up ? 1u : 0u)) & 0x0fu);
  for (int i = 3; i > 0; i--) {
    dm->igiHistory[i] = dm->igiHistory[i - 1];
    dm->faHistory[i] = dm->faHistory[i - 1];
  }
  dm->igiHistory[0] = out;
  dm->faHistory[0] = totalFa;
  if ((dm->igiBitmap == 5 &&
       dm->igiHistory[0] >= dm->igiHistory[1] + 2 &&
       dm->igiHistory[2] >= dm->igiHistory[3] + 2 &&
       dm->faHistory[0] > 500 && dm->faHistory[2] > 500 &&
       dm->faHistory[1] < 250 && dm->faHistory[3] < 250) ||
      (dm->igiBitmap == 9 &&
       dm->igiHistory[0] >= dm->igiHistory[1] + 4 &&
       dm->igiHistory[3] >= dm->igiHistory[2] + 2 &&
       dm->faHistory[0] > 500 && dm->faHistory[3] > 500 &&
       dm->faHistory[1] < 250 && dm->faHistory[2] < 250)) {
    dm->damping = true;
    dm->dampingRssi = effRssi;
    dm->dampingCnt = 0;
  }
  dm->preMinRssi = effRssi;
  dm->curIgi = out;
  return out;
}

static uint8_t phyDmCckPdLevel(struct PhyDmState *dm, bool linked, uint8_t minRssi, uint32_t cckFa) {
  dm->cckFaAvg = dm->cckFaAvg ? ((dm->cckFaAvg * 3u + cckFa) >> 2) : cckFa;
  uint8_t lvl = dm->cckPdLevel;
  if (linked) {
    if (minRssi > 60) lvl = 3;
    else if (minRssi > 35) lvl = 2;
    else if (minRssi > 20) {
      if (dm->cckFaAvg > 500) lvl = 2;
      else if (dm->cckFaAvg < 250) lvl = 1;
    } else lvl = 1;
  } else {
    if (dm->cckFaAvg > 1000) lvl = 1;
    else if (dm->cckFaAvg < 500) lvl = 0;
  }
  if (lvl != dm->cckPdLevel) { dm->cckPdLevel = lvl; dm->cckFaAvg = 0; }
  return lvl;
}

// Pure thermal power tracking computation (references/rtw88/{phy.c,rtw88xxa.c,rtw8821a_table.c}).
// Returns true if BB swing index or TXAGC remnant changed.
static bool phyDmComputeThermal(struct PhyDmState *dm, unsigned channel, uint8_t rawSample,
                                uint8_t pwrLimitIdx) {
  if (dm->efuseThermal == 0xff || rawSample == 0 || rawSample == 0x3f) return false;
  if (!dm->thermalInitialized) {
    dm->thermalAvg = rawSample;
    dm->thermalInitialized = true;
  } else {
    dm->thermalAvg = (uint8_t)((dm->thermalAvg * 3u + rawSample + 2u) / 4u);
  }
  int diff = (int)dm->thermalAvg - (int)dm->efuseThermal;
  unsigned delta = (unsigned)(diff < 0 ? -diff : diff);
  if (delta > 29) delta = 29;
  int deltaPwr = 0;
  if (band24(channel))
    deltaPwr = diff > 0 ? (int)rtw8821aDelta2gP[delta] : -(int)rtw8821aDelta2gN[delta];
  else
    deltaPwr = diff > 0 ? (int)rtw8821aDelta5g[delta] : -(int)rtw8821aDelta5g[delta];

  // Signed computation prevents rtw88xxa.c u8 underflow bug when defaultOfdmIdx + deltaPwr < 0.
  int ofdmIdx = (int)dm->defaultOfdmIdx + deltaPwr;
  int remOfdm = 0, remCck = 0;
  if (ofdmIdx > (int)pwrLimitIdx) {
    remOfdm = ofdmIdx - (int)pwrLimitIdx;
    remCck = ofdmIdx - (int)pwrLimitIdx;
    ofdmIdx = (int)pwrLimitIdx;
  } else if (ofdmIdx < 0) {
    remOfdm = ofdmIdx;
    remCck = ofdmIdx;
    ofdmIdx = 0;
  }
  if (ofdmIdx > 36) ofdmIdx = 36;
  if (remOfdm > 15) remOfdm = 15;
  if (remOfdm < -15) remOfdm = -15;
  if (remCck > 15) remCck = 15;
  if (remCck < -15) remCck = -15;

  int iqkDiff = (int)dm->thermalAvg - (int)dm->thermalIqk;
  if (iqkDiff < 0) iqkDiff = -iqkDiff;
  if (iqkDiff >= 8) { dm->needIqk = true; dm->thermalIqk = dm->thermalAvg; }

  bool changed = (uint8_t)ofdmIdx != dm->curOfdmIdx ||
                 (int8_t)remOfdm != dm->remnantOfdm ||
                 (int8_t)remCck != dm->remnantCck;
  dm->curOfdmIdx = (uint8_t)ofdmIdx;
  dm->remnantOfdm = (int8_t)remOfdm;
  dm->remnantCck = (int8_t)remCck;
  return changed;
}

static int phyDmSelftest(void) {
#define DM_CHECK(c) do { if (!(c)) { fprintf(stderr, "phyDmSelftest failed: %s\n", #c); return 1; } } while (0)
  uint8_t efuse[512] = {0};
  efuse[0xba] = 0x20; // thermal_meter = 32
  efuse[0xc6] = 0x00; // default swing idx 24 (0x200 unity)
  efuse[0xc7] = 0x00;

  // 1. DIG bounds, step-up on high FA, step-down on low FA, and unlinked coverage clamp.
  struct PhyDmState dm;
  phyDmInit(&dm, efuse, 36, 1000);
  DM_CHECK(dm.curIgi == 0x20 && dm.defaultOfdmIdx == 24 && rtw8821aTxScaleTbl[24] == 0x200);
  uint8_t igi1 = phyDmComputeDig(&dm, true, 50, 900); // >750 => +4 - 2 = +2 -> clamped to lower=50(0x32)
  DM_CHECK(igi1 == 50);
  uint8_t igi2 = phyDmComputeDig(&dm, true, 50, 900); // 50 + 2 = 52
  DM_CHECK(igi2 == 52);
  uint8_t igi3 = phyDmComputeDig(&dm, true, 50, 100); // <=250 => -2 -> 50
  DM_CHECK(igi3 == 50);
  // Unlinked monitor mode drops down to 0x1c on quiet channel.
  phyDmInit(&dm, efuse, 36, 1000);
  uint8_t monIgi = phyDmComputeDig(&dm, false, 0, 10);
  DM_CHECK(monIgi == 0x1e);
  monIgi = phyDmComputeDig(&dm, false, 0, 10);
  DM_CHECK(monIgi == 0x1c);

  // 2. CCK PD levels on 2.4G.
  DM_CHECK(phyDmCckPdLevel(&dm, true, 65, 100) == 3);
  DM_CHECK(phyDmCckPdLevel(&dm, true, 40, 100) == 2);
  DM_CHECK(phyDmCckPdLevel(&dm, true, 15, 100) == 1);

  // 3. Thermal tracking: hotter chip increases BB swing index & overflows cleanly to TXAGC remnant.
  phyDmInit(&dm, efuse, 36, 1000);
  DM_CHECK(phyDmComputeThermal(&dm, 36, 0x2a, 28)); // diff=+10 -> 5G delta=7 -> 24+7=31 > 28 => idx=28, rem=+3
  DM_CHECK(dm.curOfdmIdx == 28 && dm.remnantOfdm == 3 && dm.remnantCck == 3 && dm.needIqk);
  // Cooler chip lowers swing safely without u8 wraparound.
  phyDmInit(&dm, efuse, 6, 1000);
  dm.defaultOfdmIdx = 6;
  DM_CHECK(phyDmComputeThermal(&dm, 6, 0x06, 28)); // diff=-26 -> 2G_n[26]=9 -> 6-9=-3 => idx=0, rem=-3
  DM_CHECK(dm.curOfdmIdx == 0 && dm.remnantOfdm == -3 && dm.remnantCck == -3);

  // 4. Custom MAC parser validation (reject multicast/zero, accept valid unicast & random).
  DM_CHECK(!parseMacOption("01:00:00:00:00:01"));
  DM_CHECK(!parseMacOption("00:00:00:00:00:00"));
  DM_CHECK(parseMacOption("02:aa:bb:cc:dd:ee") && macOverride.customMac && macOverride.mac[5] == 0xee);
  DM_CHECK(parseMacOption("random") && unicastMac(macOverride.mac) && (macOverride.mac[0] & 2));
  memset(&macOverride, 0, sizeof(macOverride));
#undef DM_CHECK
  puts("PASS: RTL8821A DIG, CCK PD, thermal TX power tracking and custom MAC validation");
  return 0;
}

#endif // !T2U_PHY_DM_RADIO && !T2U_PHY_DM_CORE_H

#if defined(T2U_PHY_DM_RADIO) && !defined(T2U_PHY_DM_RADIO_H)
#define T2U_PHY_DM_RADIO_H

// Read 8821A false-alarm counters and reset them (rtw88xxa_false_alarm_statistics).
static int phyDmReadFa(libusb_device_handle *usb, uint32_t *totalFa, uint32_t *ofdmFa, uint32_t *cckFa) {
  uint32_t rxpsel = 0, ofdm = 0, cck = 0;
  TRY(readReg(usb, 0x0808, 4, &rxpsel));
  TRY(readReg(usb, 0x0f48, 2, &ofdm));
  if (rxpsel & (1u << 28)) TRY(readReg(usb, 0x0a5c, 2, &cck));
  // Reset FA/CRC/CCA counters: 0x9a4[17] 1->0, 0xa2c[15] 0->1, 0xb58[0] 1->0.
  TRY(updateReg(usb, 0x09a4, 4, 1u << 17, 1u << 17));
  TRY(updateReg(usb, 0x09a4, 4, 1u << 17, 0));
  TRY(updateReg(usb, 0x0a2c, 2, 1u << 15, 0));
  TRY(updateReg(usb, 0x0a2c, 2, 1u << 15, 1u << 15));
  TRY(updateReg(usb, 0x0b58, 1, 1u, 1u));
  TRY(updateReg(usb, 0x0b58, 1, 1u, 0));
  if (ofdmFa) *ofdmFa = ofdm & 0xffffu;
  if (cckFa) *cckFa = cck & 0xffffu;
  if (totalFa) *totalFa = (ofdm & 0xffffu) + (cck & 0xffffu);
  return 0;
}

// Program TX power training register 0x0c54[23:0] (rtw88xxa_tx_power_training).
static int phyDmWriteTxPwrTraining(libusb_device_handle *usb, int mcs7Index) {
  int a = mcs7Index - 10; if (a < 2) a = 2; if (a > 63) a = 63;
  int b = a - 8;          if (b < 2) b = 2;
  int c = b - 6;          if (c < 2) c = 2;
  uint32_t val = (uint32_t)a | ((uint32_t)b << 8) | ((uint32_t)c << 16);
  return updateReg(usb, 0x0c54, 4, 0x00ffffffu, val);
}

// Periodic 2-second watchdog for DIG, 2.4G CCK PD, and alternating RF 0x42 thermal tracking.
static int phyDmTick(libusb_device_handle *usb, struct PhyDmState *dm, unsigned channel,
                     bool linked, uint8_t minRssi, bool allowTxTrack, uint64_t now) {
  if (!usb || !dm || now < dm->nextTickMs) return 0;
  dm->nextTickMs = now + 2000;
  uint32_t totalFa = 0, ofdmFa = 0, cckFa = 0;
  if (phyDmReadFa(usb, &totalFa, &ofdmFa, &cckFa) == 0) {
    dm->lastTotalFa = totalFa; dm->lastOfdmFa = ofdmFa; dm->lastCckFa = cckFa;
    uint8_t prevIgi = dm->curIgi;
    uint8_t nextIgi = phyDmComputeDig(dm, linked, minRssi, totalFa);
    if (nextIgi != prevIgi)
      (void)updateReg(usb, 0x0c50, 1, 0x7fu, nextIgi);
    if (band24(channel)) {
      static const uint8_t pdVals[5] = {0x40, 0x83, 0xcd, 0xdd, 0xed};
      uint8_t prevPd = dm->cckPdLevel;
      uint8_t nextPd = phyDmCckPdLevel(dm, linked, minRssi, cckFa);
      if (nextPd != prevPd && nextPd < 5)
        (void)writeReg(usb, 0x0a0a, 1, pdVals[nextPd]);
    }
  }
  if (allowTxTrack && dm->efuseThermal != 0xff) {
    if (!dm->thermalTriggered) {
      // Trigger RF 0x42 thermal meter measurement (read on next 2s tick).
      if (writeRf(usb, 0x42, 0x30000u, 0x30000u) == 0)
        dm->thermalTriggered = true;
    } else {
      dm->thermalTriggered = false;
      uint32_t raw = 0;
      if (readRf(usb, 0x42, &raw) == 0) {
        uint8_t sample = (uint8_t)((raw & 0xfc00u) >> 10);
        if (phyDmComputeThermal(dm, channel, sample, 28)) {
          uint32_t scale = (uint32_t)rtw8821aTxScaleTbl[dm->curOfdmIdx] << 21;
          (void)updateReg(usb, 0x0c1c, 4, 0xffe00000u, scale);
        }
      }
    }
  }
  return 0;
}

#endif // T2U_PHY_DM_RADIO && !T2U_PHY_DM_RADIO_H
