#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Builds a small synthetic FFU (same layout as the public format) and checks ffu_extract reads it back."""
import contextlib
import io
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ffu_extract as fx  # noqa: E402

CHUNK, BS, SECTOR = 4096, 4096, 512

# A minimal 7-Zip stand-in: it "lists" and "extracts" the files recorded in the synthetic partition, so
# extract_dlls runs its real code path without the firmware or the real 7-Zip.
FAKE_7Z = '''#!/usr/bin/env python3
"""Minimal 7-Zip stand-in that reads the FAKE7Z file table in the synthetic image."""
import os
import sys

MARK = b"FAKE7Z\\n"
args = sys.argv[1:]


def entries(path):
    data = open(path, "rb").read()
    at = data.find(MARK)
    if at < 0:
        return []
    text = data[at + len(MARK):].split(b"\\0", 1)[0].decode()
    out = []
    for line in text.splitlines():
        name, _, content = line.partition(" ")
        out.append((name, bytes.fromhex(content)))
    return out


if args[0] == "l":
    for name, _ in entries(args[-1]):
        print("Path = " + name)
elif args[0] == "e":
    outdir = next(a[2:] for a in args if a.startswith("-o"))
    for name, content in entries(args[-2]):
        if name == args[-1]:
            with open(os.path.join(outdir, os.path.basename(name)), "wb") as f:
                f.write(content)
'''


def pad(b, a):
    return b + bytes(fx.align(len(b), a) - len(b))


def fixture_table():
    """The files the synthetic Windows/System32 holds, one line each: image path and hex content."""
    lines = [b"FAKE7Z\n"]
    for name in fx.DLLS:
        win = "WINDOWS/SYSTEM32/" + name.upper()
        lines.append(("%s %s\n" % (win, ("fake " + name).encode().hex())).encode())
    return b"".join(lines)


def extract_with_fake_7z(img, d):
    bindir = os.path.join(d, "bin")
    os.makedirs(bindir, exist_ok=True)
    sz = os.path.join(bindir, "7zz")
    with open(sz, "w") as f:
        f.write(FAKE_7Z)
    os.chmod(sz, 0o755)
    out = os.path.join(d, "dlls")
    old = os.environ.get("PATH", "")
    os.environ["PATH"] = bindir + os.pathsep + old
    try:
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            fx.extract_dlls(img, out)
    finally:
        os.environ["PATH"] = old
    for name in fx.DLLS:
        p = os.path.join(out, name)  # "config/SYSTEM" lands in the config/ subdirectory
        assert os.path.isfile(p), "missing after extraction: " + name
        assert open(p, "rb").read() == ("fake " + name).encode(), name
    for name in ("csrsrv.dll", "basesrv.dll", "winsrv.dll", "conkbd.dll"):
        assert name in printed.getvalue(), "not extracted: " + name
    return out


def build(hdr_len):
    # Disk: GPT at LBA1 with entries at LBA2, a "MainOS" partition at blocks 8..11, a hole at block 10.
    part = [bytes([0x40 + i]) * BS for i in range(4)]
    part[0] = pad(fixture_table(), BS)  # block 8 of the disk; the fake 7-Zip finds it here
    gpt_hdr = bytearray(SECTOR)
    gpt_hdr[:8] = b"EFI PART"
    struct.pack_into("<QII", gpt_hdr, 72, 2, 128, 128)
    entries = bytearray(128 * 128)
    name = "MainOS".encode("utf-16le")
    struct.pack_into("<16s16sQQQ", entries, 0, b"\1" * 16, b"\2" * 16, 8 * BS // SECTOR, 12 * BS // SECTOR - 1, 0)
    entries[56:56 + len(name)] = name
    disk0 = bytes(SECTOR) + bytes(gpt_hdr) + bytes(entries)
    disk0 = pad(disk0, BS)
    # data blocks in file order; descriptor 1 = block 0.. (GPT), descriptor 2 = partition blocks 8,9,11 (block 10 stays a hole)
    blocks0 = [disk0[i:i + BS] for i in range(0, len(disk0), BS)]
    data = b"".join(blocks0) + part[0] + part[1] + part[3]
    wd = struct.pack("<II", 1, len(blocks0)) + struct.pack("<II", 0, 0)
    wd += struct.pack("<II", 1, 2) + struct.pack("<II", 0, 8)
    wd += struct.pack("<II", 1, 1) + struct.pack("<II", 0, 11)
    wd += struct.pack("<II", 2, 1) + struct.pack("<II", 1, 0) + struct.pack("<II", 0, 40)  # one end-relative location (ignored)
    data += part[2]  # extra block for the last descriptor
    count = 4
    store = struct.pack("<IHHHH", 0, 1, 0, 1, 0) + bytes(192) + struct.pack("<5I", BS, count, len(wd), 0, 0)
    store += struct.pack("<6I", 0, 0, 0, 0, 0, 0)
    store += bytes(hdr_len - len(store))
    sec = struct.pack("<I12sIIII", 32, b"SignedImage ", CHUNK // 1024, 0, 16, 16) + bytes(32)
    img = struct.pack("<I12sII", 24, b"ImageFlash  ", 10, CHUNK // 1024) + bytes(10)
    return pad(sec, CHUNK) + pad(img, CHUNK) + pad(store + wd, CHUNK) + data, part


def main():
    for hdr_len in (248, 264):  # v1 and a later, longer store header
        blob, part = build(hdr_len)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.ffu")
            open(p, "wb").write(blob)
            ffu = fx.Ffu(p)
            parts = ffu.partitions()
            assert [x[0] for x in parts] == ["MainOS"], parts
            _, off, size = parts[0]
            assert (off, size) == (8 * BS, 4 * BS), (off, size)
            out = os.path.join(d, "m.img")
            ffu.write_range(off, size, out)
            got = open(out, "rb").read()
            assert got[:2 * BS] == part[0] + part[1], "partition content"
            assert got[2 * BS:3 * BS] == bytes(BS), "hole must read as zero"
            assert got[3 * BS:] == part[3], "block 11"
            extract_with_fake_7z(out, d)
            # Corrupt: wrong signature and truncation must be rejected.
            bad = bytearray(blob)
            bad[4] = ord("X")
            open(p, "wb").write(bad)
            try:
                fx.Ffu(p)
                raise AssertionError("bad signature accepted")
            except fx.FfuError:
                pass
            open(p, "wb").write(blob[:-1])
            try:
                fx.Ffu(p)
                raise AssertionError("truncated file accepted")
            except fx.FfuError:
                pass
    print("ok: ffu_extract synthetic tests")


if __name__ == "__main__":
    main()
