"""Read-only check of this driver's PCAP output; never print packet payloads.

Usage: python3 tests/verify-monitor.py CAPTURE.pcap|- [--require-data] [--require-ht-data] [--require-vht-data] [--channel N [--width 20|40|80]]
Uses an independent stdlib parser, not libpcap's Radiotap/BPF interpretation.
"""
import collections
import contextlib
import argparse
import struct
import sys
import zlib


def verify(path, require_data=False, expected_channel=None, require_ht_data=False,
           require_vht_data=False, width=20):
    if sys.flags.optimize:
        raise RuntimeError("capture verification requires Python assertions enabled")
    if expected_channel is not None and not 1 <= expected_channel <= 165:
        raise ValueError("expected channel is outside this verifier's 2.4/5 GHz range")
    if expected_channel is not None:  # At 40/80 MHz a frame may use any 20 MHz part of the channel.
        allowed = [expected_channel]
        if width > 20:
            if expected_channel <= 13 and width == 40:
                allowed = list(range(max(1, expected_channel - 4), min(13, expected_channel + 4) + 1))
            else:
                first, step = 149 if expected_channel >= 149 else 100 if expected_channel >= 100 else 36, width // 5
                lowest = first + (expected_channel - first) // step * step
                allowed = range(lowest, lowest + step, 4)
        expected_frequencies = {2484 if c == 14 else (2407 if c < 14 else 5000) + 5 * c for c in allowed}
    counts = collections.Counter()
    with (contextlib.nullcontext(sys.stdin.buffer) if path == "-" else open(path, "rb")) as stream:
        header = stream.read(24)
        assert len(header) == 24, "missing PCAP header"
        endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(header[:4])
        assert endian, "expected microsecond PCAP"
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHIIII", header[4:])
        assert (major, minor, linktype) == (2, 4, 127), "wrong PCAP format/link type"
        while record := stream.read(16):
            assert len(record) == 16, "truncated packet header"
            seconds, micros, captured, original = struct.unpack(endian + "IIII", record)
            assert seconds > 0 and micros < 1_000_000, "invalid host timestamp"
            assert 28 <= captured == original <= min(snaplen, 16419), "invalid packet size"
            packet = stream.read(captured)
            assert len(packet) == captured, "truncated packet"
            version, pad, length, present = struct.unpack_from("<BBHI", packet)
            assert (version, pad) == (0, 0), "unexpected Radiotap version"
            if present & 1:  # TSFT: 8 bytes before every other field. Drop it, then check the rest.
                assert length >= 22, "truncated TSFT"
                counts["hardware_timestamps"] += 1
                packet = packet[:8] + packet[16:]
                length, present = length - 8, present & ~1
            signal = bool(present & (1 << 5))
            vht = bool(present & (1 << 21))
            if vht:
                assert (length, present) == (28 if signal else 26,
                    10 | (1 << 21) | (32 if signal else 0)), "unexpected VHT layout"
                offset = 16 if signal else 14
                if signal:
                    assert packet[15] == 0, "nonzero VHT alignment pad"
                known, flags, bw, user0, user1, user2, user3, coding, group, aid = struct.unpack_from(
                    "<HBBBBBBBBH", packet, offset)
                assert known in (5, 0x45) and not flags & ~5, "unsupported VHT flags"
                assert bw in ((0, 1, 4) if known & 0x40 else (0,)), "invalid VHT bandwidth"
                assert user0 >> 4 <= 9 and 1 <= (user0 & 15) <= 4, "invalid VHT MCS/NSS"
                assert not (user1 or user2 or user3 or group or aid), "unsupported VHT fields"
                assert coding in (0, 1), "unsupported VHT coding"
                counts[f"vht_mcs_{user0 >> 4}_nss_{user0 & 15}"] += 1
            else:
                assert (length - signal, present & ~(1 << 5)) in (
                    (14, 10), (14, 14), (17, 10 | (1 << 19))), "unexpected Radiotap layout"
            if signal:
                dbm = struct.unpack_from("b", packet, 14)[0]
                assert -110 <= dbm <= 17, "invalid signal estimate"
                counts["signal_samples"] += 1
                counts["bad_fcs_signal_samples"] += bool(packet[8] & 64)
            assert packet[8] & 16, "missing FCS metadata"
            if present & (1 << 19):
                known, flags, mcs = packet[14 + signal:17 + signal]
                assert known in (2, 3, 0x16, 0x17) and mcs <= 31, "invalid HT MCS metadata"
                assert not flags & ~(0x15 if known & 4 else 1), "unsupported HT flags"
                assert flags & 3 in ((0, 1) if known & 1 else (0,)), "invalid HT bandwidth"
                counts[f"ht_mcs_{mcs}"] += 1
                if known & 1:
                    counts[f"ht_bandwidth_{40 if flags & 3 else 20}"] += 1
                if known & 4:
                    counts[f"ht_gi_{'short' if flags & 4 else 'long'}"] += 1
                if known & 16:
                    counts[f"ht_fec_{'ldpc' if flags & 16 else 'bcc'}"] += 1
            frequency, channel_flags = struct.unpack_from("<HH", packet, 10)
            if expected_channel is not None:
                assert frequency in expected_frequencies, "unexpected capture channel"
            assert 2412 <= frequency <= 5825, "invalid channel frequency"
            assert channel_flags & (0x80 if frequency < 3000 else 0x100), "wrong band"
            frame = packet[length:]
            assert len(frame) >= 14, "truncated 802.11 frame"
            frame_type = (frame[0] >> 2) & 3
            good_crc = zlib.crc32(frame[:-4]) == struct.unpack("<I", frame[-4:])[0]
            marked_bad = bool(packet[8] & 64)
            assert good_crc or marked_bad, "corrupt FCS not marked bad"
            counts["packets"] += 1
            counts[f"frequency_{frequency}"] += 1
            counts[("management", "control", "data", "extension")[frame_type]] += 1
            if good_crc and not marked_bad:
                counts["valid_fcs"] += 1
                if frame_type == 1:
                    counts["valid_control"] += 1
                if frame_type == 2 and not frame[0] & 64:
                    header_length = 24 + (6 if frame[1] & 3 == 3 else 0)
                    if frame[0] & 128:  # QoS, optionally followed by HT Control.
                        header_length += 2 + (4 if frame[1] & 128 else 0)
                    if len(frame) > header_length + 4:  # Exclude header and FCS.
                        counts["valid_data_payload_frames"] += 1
                        if present & (1 << 19):
                            counts["valid_ht_data_payload_frames"] += 1
                        if vht:
                            counts["valid_vht_data_payload_frames"] += 1
            else:
                counts["bad_fcs"] += 1
    assert counts["packets"], "capture has no packets"
    assert counts["valid_fcs"], "capture has no valid FCS frames"
    if require_data:
        assert counts["valid_control"], "no valid control frames"
        assert counts["valid_data_payload_frames"], "no valid non-null data frames"
    if require_ht_data:
        assert counts["valid_ht_data_payload_frames"], "no valid HT non-null data payload frames"
    if require_vht_data:
        assert counts["valid_vht_data_payload_frames"], "no valid VHT non-null data payload frames"
    print("PASS:", dict(sorted(counts.items())))
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture")
    parser.add_argument("--require-data", action="store_true")
    parser.add_argument("--require-ht-data", action="store_true")
    parser.add_argument("--require-vht-data", action="store_true")
    parser.add_argument("--channel", type=int)
    parser.add_argument("--width", type=int, choices=(20, 40, 80), default=20)
    arguments = parser.parse_args()
    verify(arguments.capture, arguments.require_data, arguments.channel,
           arguments.require_ht_data, arguments.require_vht_data, arguments.width)
