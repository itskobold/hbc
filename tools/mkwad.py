#!/usr/bin/env python3
"""Pack the channel into an installable, fakesigned WAD (Python 3; replaces the Python 2
pywii steps of channel/title/Makefile).

    tools/mkwad.py --banner BANNER.app --dol channel/channelapp/channelapp-channel.dol \\
        --title FMHB --ios 58 --out out/channel.wad

Contents: 0 = banner (footer + IMET), 1 = the channel DOL (boot index), as upstream.
The ticket and TMD start from channel/title/cetk.template and tmd.template; the title ID,
IOS and version are set, the title key is re-encrypted for the new title ID, and both are
fakesigned (install with a WAD manager that accepts fakesigned WADs, e.g. yawmME).

--banner takes a channel banner content (0x40-byte footer, then the IMET header); the
names in it get --name-suffix appended and its MD5 is recomputed. The Wii common key is
read from ~/.wii/common-key (16 bytes, as upstream's README asks) or --common-key.
"""
import argparse
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TITLE_DIR = ROOT / "channel" / "title"

PAYLOAD = 0x140
TIK_TITLE_KEY = 0x1BF
TIK_TITLE_ID = 0x1DC
TIK_TITLE_VERSION = 0x1E6
TIK_JUNK = 0x262
TMD_IOS = 0x184
TMD_TITLE_ID = 0x18C
TMD_TITLE_VERSION = 0x1DC
TMD_NUM_CONTENTS = 0x1DE
TMD_JUNK = 0x1E2
TMD_CONTENTS = 0x1E4
CONTENT_RECORD = 0x24

# IMET header in a banner content: names (10 languages, 0x54 bytes of UTF-16BE each), MD5
# over 0x40..0x640 with its own 16 bytes zeroed
IMET_NAMES, IMET_NAME_LEN, IMET_LANGS = 0x9C, 0x54, 10
IMET_MD5_START, IMET_MD5_END, IMET_MD5 = 0x40, 0x640, 0x630


def align(n, a=0x40):
    return (n + a - 1) & ~(a - 1)


def pad(b, a=0x40):
    return b + b"\0" * (align(len(b), a) - len(b))


def aes_cbc(key, iv, data, encrypt):
    assert len(data) % 16 == 0
    return subprocess.run(["openssl", "enc", "-aes-128-cbc", "-e" if encrypt else "-d", "-nopad",
                           "-K", key.hex(), "-iv", iv.hex()],
                          input=data, stdout=subprocess.PIPE, check=True).stdout


def fakesign(blob, junk):
    blob = bytearray(blob)
    blob[4:PAYLOAD] = b"\0" * (PAYLOAD - 4)
    for i in range(0x10000):
        blob[junk:junk + 2] = struct.pack(">H", i)
        if hashlib.sha1(blob[PAYLOAD:]).digest()[0] == 0:
            return bytes(blob)
    sys.exit("fakesign: no collision found")


def rename_banner(banner, suffix):
    b = bytearray(banner)
    if b[0x80:0x84] != b"IMET":
        sys.exit("--banner: no IMET header at 0x80")
    h = bytearray(b[IMET_MD5_START:IMET_MD5_END])
    h[IMET_MD5 - IMET_MD5_START:IMET_MD5 - IMET_MD5_START + 16] = bytes(16)
    if hashlib.md5(h).digest() != bytes(b[IMET_MD5:IMET_MD5 + 16]):
        sys.exit("--banner: its IMET MD5 doesn't match")
    for i in range(IMET_LANGS):
        o = IMET_NAMES + i * IMET_NAME_LEN
        name = b[o:o + IMET_NAME_LEN].decode("utf-16-be").rstrip("\0")
        if name:
            name = (name + suffix)[:IMET_NAME_LEN // 2 - 1]
            b[o:o + IMET_NAME_LEN] = name.encode("utf-16-be").ljust(IMET_NAME_LEN, b"\0")
    h = bytearray(b[IMET_MD5_START:IMET_MD5_END])
    h[IMET_MD5 - IMET_MD5_START:IMET_MD5 - IMET_MD5_START + 16] = bytes(16)
    b[IMET_MD5:IMET_MD5 + 16] = hashlib.md5(h).digest()
    return bytes(b)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--banner", required=True, help="banner content (footer + IMET)")
    ap.add_argument("--name-suffix", default="", help="appended to the banner's channel names")
    ap.add_argument("--dol", required=True, help="channelapp-channel.dol")
    ap.add_argument("--title", required=True, help="4-character title ID (00010001-XXXX)")
    ap.add_argument("--ios", type=int, required=True, help="IOS the channel runs on")
    ap.add_argument("--version", type=lambda s: int(s, 0), default=0x0102, help="title version")
    ap.add_argument("--out", required=True)
    ap.add_argument("--common-key", default=Path.home() / ".wii" / "common-key")
    args = ap.parse_args()
    if len(args.title) != 4:
        sys.exit("--title must be 4 characters")
    common_key = Path(args.common_key).read_bytes()[:16]

    tid = 0x0001000100000000 | struct.unpack(">I", args.title.encode("ascii"))[0]
    tik = bytearray((TITLE_DIR / "cetk.template").read_bytes())
    tmd = bytearray((TITLE_DIR / "tmd.template").read_bytes())
    certs = (TITLE_DIR / "retail" / "certs").read_bytes()
    contents = [rename_banner(Path(args.banner).read_bytes(), args.name_suffix), Path(args.dol).read_bytes()]

    # The title key, encrypted under the template's title ID: again under ours
    key = aes_cbc(common_key, tik[TIK_TITLE_ID:TIK_TITLE_ID + 8] + b"\0" * 8,
                  bytes(tik[TIK_TITLE_KEY:TIK_TITLE_KEY + 16]), False)
    tik[TIK_TITLE_KEY:TIK_TITLE_KEY + 16] = aes_cbc(common_key, struct.pack(">Q", tid) + b"\0" * 8, key, True)
    tik[TIK_TITLE_ID:TIK_TITLE_ID + 8] = struct.pack(">Q", tid)
    tik[TIK_TITLE_VERSION:TIK_TITLE_VERSION + 2] = struct.pack(">H", args.version)

    if struct.unpack(">H", tmd[TMD_NUM_CONTENTS:TMD_NUM_CONTENTS + 2])[0] != len(contents):
        sys.exit("tmd.template doesn't have 2 contents")
    tmd[TMD_IOS:TMD_IOS + 8] = struct.pack(">Q", 0x0000000100000000 | args.ios)
    tmd[TMD_TITLE_ID:TMD_TITLE_ID + 8] = struct.pack(">Q", tid)
    tmd[TMD_TITLE_VERSION:TMD_TITLE_VERSION + 2] = struct.pack(">H", args.version)
    for i, data in enumerate(contents):
        r = TMD_CONTENTS + i * CONTENT_RECORD
        tmd[r + 8:r + 16] = struct.pack(">Q", len(data))
        tmd[r + 16:r + 36] = hashlib.sha1(data).digest()
    tmd = fakesign(bytes(tmd[:TMD_CONTENTS + len(contents) * CONTENT_RECORD]), TMD_JUNK)
    tik = fakesign(bytes(tik), TIK_JUNK)

    body = b""
    for i, data in enumerate(contents):
        idx = struct.unpack(">H", tmd[TMD_CONTENTS + i * CONTENT_RECORD + 4:TMD_CONTENTS + i * CONTENT_RECORD + 6])[0]
        body += pad(aes_cbc(key, struct.pack(">H", idx) + b"\0" * 14, pad(data, 16), True))
    header = struct.pack(">I2s2xIIIIII", 0x20, b"Is", len(certs), 0, len(tik), len(tmd), len(body), 0)
    wad = pad(header) + pad(certs) + pad(tik) + pad(tmd) + body
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_bytes(wad)
    print(f"{args.out}: title {tid:016x} ({args.title}), IOS{args.ios}, version 0x{args.version:04x}, "
          f"{len(wad)} bytes")


if __name__ == "__main__":
    main()
