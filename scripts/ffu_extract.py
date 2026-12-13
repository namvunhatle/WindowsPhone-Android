#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read a Windows Phone FFU (full flash update) image without Windows.

  ffu_extract.py image.ffu --list                      # partitions from the GPT
  ffu_extract.py image.ffu -o firmware/mainos.img      # write the MainOS partition (sparse)
  ffu_extract.py image.ffu --dlls firmware/dlls        # also pull ntdll.dll etc. out with 7-Zip (7zz/7z)

Layout (public FFU format): security header + catalog + hash table, image header + manifest, store header,
validation and write descriptors, then the data blocks, each part padded to the chunk size. Write
descriptors map runs of data blocks to disk block indexes; only "from the start of the disk" locations are used.
The output is a raw partition image. It contains Microsoft code: keep it out of git (firmware/ is ignored).
"""
import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys

DLLS = ["ntdll.dll", "kernelbase.dll", "kernel32.dll", "smss.exe", "csrss.exe", "cmd.exe",
        "csrsrv.dll",                                # csrss.exe imports it
        "basesrv.dll", "winsrv.dll", "conkbd.dll",  # the subsystem DLLs smss loads to start a session
        "sechost.dll", "kernel32legacy.dll", "advapi32legacy.dll",  # wininit loads these through RPCRT4 and the API sets (not static imports of the files above)
        "dwminit.dll",                               # wininit loads it (the shell compositor start); --deps pulls what it imports
        "wininit.exe",                               # the session manager's initial command (it searches System32 for it)
        "services.exe", "lsass.exe",                 # wininit starts them; it talks to LSA over RPC first
        "procthreadexthost.dll",                     # wininit/kernelbase delay-load it (\\KnownDlls\\procthreadexthost.dll not found in the phone log; not a static import, so --deps misses it)
        "combase.dll", "coml2.dll", "kernel.appcore.dll", "ntmarta.dll",  # procthreadexthost loads them through API sets (api-ms-win-core-com, ...), which --deps does not follow
        "lsasrv.dll", "samsrv.dll", "samlib.dll", "efslsaext.dll", "msv1_0.dll", "SspiSrv.dll",  # lsass.exe loads them (LSA server, SAM server, EFS extension, the NTLM package, the SSPI server); --deps follows their imports
        "apisetschema.dll",                          # the API set schema ntdll resolves api-ms-win-* imports with
        "locale.nls",                                # locale data the kernel maps for NtInitializeNlsFiles
        "c_1252.nls", "c_437.nls", "l_intl.nls",  # the NLS tables ntdll expects the kernel to map (code pages and casing)
        "config/SYSTEM",                           # the SYSTEM registry hive, read by smss (goes to <dir>/config/)
        "config/SAM", "config/SECURITY",           # the hives lsasrv/samsrv open (HKLM\\SAM, HKLM\\SECURITY)
        "config/SOFTWARE"]                         # the SOFTWARE hive, read by the session subsystem DLLs


class FfuError(Exception):
    pass


def align(n, a):
    return (n + a - 1) // a * a


class Ffu:
    def __init__(self, path):
        self.path = path
        self.f = open(path, "rb")
        self.size = os.fstat(self.f.fileno()).st_size
        self._parse()

    def _read(self, off, n):
        self.f.seek(off)
        b = self.f.read(n)
        if len(b) != n:
            raise FfuError("truncated file at offset %d" % off)
        return b

    def _parse(self):
        sec = self._read(0, 32)
        size, sig, chunk_kb, _alg, cat, tbl = struct.unpack("<I12sIIII", sec)
        if sig != b"SignedImage ":
            raise FfuError("not an FFU (missing SignedImage header)")
        self.chunk = chunk_kb * 1024
        off = align(size + cat + tbl, self.chunk)
        img = self._read(off, 24)
        isize, isig, manifest, chunk2 = struct.unpack("<I12sII", img)
        if isig != b"ImageFlash  " or chunk2 * 1024 != self.chunk:
            raise FfuError("bad image header")
        off = align(off + isize + manifest, self.chunk)
        self.store_off = off
        last = None
        for hdr_len in range(248, 512, 4):  # store header v1 is 248 bytes; later versions append fields
            try:
                self._try_store(off, hdr_len)
                return
            except FfuError as e:
                last = e
        raise FfuError("cannot parse store header: %s" % last)

    def _try_store(self, off, hdr_len):
        h = self._read(off, 248)
        (_utype, _maj, _min, _fmaj, _fmin) = struct.unpack_from("<IHHHH", h, 0)
        bs, wcount, wlen, vcount, vlen = struct.unpack_from("<5I", h, 204)
        if bs == 0 or bs & (bs - 1) or wcount > 1 << 24 or wlen > 1 << 30:
            raise FfuError("implausible store header")
        wd = self._read(off + hdr_len + vlen, wlen)
        extents, pos, blocks = [], 0, 0
        for _ in range(wcount):
            if pos + 8 > wlen:
                raise FfuError("write descriptors overrun")
            loc_count, block_count = struct.unpack_from("<II", wd, pos)
            pos += 8
            if pos + 8 * loc_count > wlen:
                raise FfuError("write descriptors overrun")
            locs = [struct.unpack_from("<II", wd, pos + 8 * i) for i in range(loc_count)]
            pos += 8 * loc_count
            extents.append((blocks, block_count, locs))
            blocks += block_count
        if pos != wlen:
            raise FfuError("write descriptors length mismatch")
        data = align(off + hdr_len + vlen + wlen, self.chunk)
        if data + blocks * bs != self.size:
            raise FfuError("data size does not match file size")
        self.block = bs
        self.data_off = data
        self.extents = []  # (disk offset, file offset, length)
        for first, count, locs in extents:
            for method, index in locs:
                if method == 0:
                    self.extents.append((index * bs, data + first * bs, count * bs))
        self.extents.sort()

    def read(self, start, length):
        """Bytes of the reconstructed disk image; blocks never written read as zero."""
        out = bytearray(length)
        end = start + length
        for d, fo, n in self.extents:
            if d >= end or d + n <= start:
                continue
            a, b = max(start, d), min(end, d + n)
            out[a - start:b - start] = self._read(fo + (a - d), b - a)
        return bytes(out)

    def partitions(self):
        for sector in (512, 4096):
            hdr = self.read(sector, 92)
            if hdr[:8] == b"EFI PART":
                break
        else:
            raise FfuError("no GPT found")
        lba, count, esize = struct.unpack_from("<QII", hdr, 72)
        raw = self.read(lba * sector, count * esize)
        parts = []
        for i in range(count):
            e = raw[i * esize:(i + 1) * esize]
            if e[:16] == bytes(16):
                continue
            first, last = struct.unpack_from("<QQ", e, 32)
            name = e[56:128].decode("utf-16le").rstrip("\0")
            parts.append((name, first * sector, (last - first + 1) * sector))
        return parts

    def write_range(self, start, length, out_path):
        with open(out_path, "wb") as o:
            o.truncate(length)
            for d, fo, n in self.extents:
                if d >= start + length or d + n <= start:
                    continue
                a, b = max(start, d), min(start + length, d + n)
                o.seek(a - start)
                o.write(self._read(fo + (a - d), b - a))


def pe_imports(path):
    """Names of the DLLs a PE file imports (empty on anything that is not a well-formed PE)."""
    try:
        d = open(path, "rb").read()
        pe = struct.unpack_from("<I", d, 0x3c)[0]
        if d[pe:pe + 4] != b"PE\0\0":
            return []
        nsec = struct.unpack_from("<H", d, pe + 6)[0]
        osz = struct.unpack_from("<H", d, pe + 20)[0]
        opt = pe + 24
        magic = struct.unpack_from("<H", d, opt)[0]
        imp_rva = struct.unpack_from("<I", d, opt + (96 if magic == 0x10b else 112) + 8)[0]
        secs = [struct.unpack_from("<8sIIII", d, opt + osz + i * 40) for i in range(nsec)]

        def off(r):
            for _, vs, va, rs, rp in secs:
                if va <= r < va + max(vs, rs):
                    return r - va + rp
            return None
        names, o = [], off(imp_rva) if imp_rva else None
        while o is not None and struct.unpack_from("<I", d, o + 12)[0]:
            n = off(struct.unpack_from("<I", d, o + 12)[0])
            names.append(d[n:d.index(b"\0", n)].decode("ascii", "replace"))
            o += 20
        return names
    except (OSError, struct.error, ValueError):
        return []


def extract_dlls(img, outdir, deps=False):
    sz = next((p for p in (shutil.which("7zz"), shutil.which("7z"), shutil.which("7za")) if p), None)
    if not sz:
        raise FfuError("7-Zip not found (macOS: brew install sevenzip)")
    os.makedirs(outdir, exist_ok=True)
    # Names are matched case-insensitively against the image listing (the file is e.g. KernelBase.dll).
    listing = subprocess.run([sz, "l", "-slt", "-ba", img], capture_output=True, text=True, errors="replace").stdout
    paths = {}
    for line in listing.splitlines():
        if line.startswith("Path = "):
            paths[line[7:].replace("\\", "/").lower()] = line[7:]
    for name in DLLS:
        real = paths.get("windows/system32/" + name.lower())
        sub = os.path.dirname(name)                       # "config" for the registry hive, "" for the rest
        where = os.path.join(outdir, sub) if sub else outdir
        base = os.path.basename(name)
        if real:
            os.makedirs(where, exist_ok=True)
            subprocess.run([sz, "e", "-y", "-o" + where, img, real], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p = os.path.join(where, os.path.basename(real)) if real else None
        if p and os.path.exists(p):
            if os.path.basename(p) != base:
                os.replace(p, os.path.join(where, base))
            print("%s  %s" % (hashlib.sha256(open(os.path.join(where, base), "rb").read()).hexdigest(), name))
        else:
            print("missing: %s" % name, file=sys.stderr)
    # --deps: also pull the DLLs the extracted files import (not the api-ms-* names, which the API set schema resolves), until none is left.
    while deps:
        want = set()
        for f in os.listdir(outdir):
            if f.lower().endswith((".dll", ".exe")):
                for n in pe_imports(os.path.join(outdir, f)):
                    low = n.lower()
                    if not low.startswith(("api-ms-", "ext-ms-")) and "windows/system32/" + low in paths and not os.path.exists(os.path.join(outdir, n)):
                        want.add(n)
        if not want:
            break
        for n in sorted(want):
            real = paths["windows/system32/" + n.lower()]
            subprocess.run([sz, "e", "-y", "-o" + outdir, img, real], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            got = os.path.join(outdir, os.path.basename(real))
            if os.path.exists(got):
                if os.path.basename(real) != n:
                    os.replace(got, os.path.join(outdir, n))
                print("%s  %s (import)" % (hashlib.sha256(open(os.path.join(outdir, n), "rb").read()).hexdigest(), n))
            else:
                paths.pop("windows/system32/" + n.lower())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("ffu")
    ap.add_argument("--list", action="store_true", help="list GPT partitions")
    ap.add_argument("--partition", default="MainOS")
    ap.add_argument("-o", "--out", help="write the partition image here")
    ap.add_argument("--dlls", metavar="DIR", help="extract ntdll.dll etc. into DIR (needs 7-Zip)")
    ap.add_argument("--deps", action="store_true", help="with --dlls: also extract every DLL the extracted files import")
    a = ap.parse_args()
    try:
        ffu = Ffu(a.ffu)
        parts = ffu.partitions()
        if a.list or not (a.out or a.dlls):
            print("block size %d, %d write extents" % (ffu.block, len(ffu.extents)))
            for n, off, size in parts:
                print("%-24s offset=%-12d size=%d" % (n, off, size))
        if a.out or a.dlls:
            match = [p for p in parts if p[0].lower() == a.partition.lower()]
            if not match:
                raise FfuError("partition %s not found" % a.partition)
            _, off, size = match[0]
            out = a.out or os.path.join(os.path.dirname(os.path.abspath(a.dlls)), a.partition.lower() + ".img")
            os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
            ffu.write_range(off, size, out)
            print("wrote %s (%d bytes)" % (out, size))
            if a.dlls:
                extract_dlls(out, a.dlls, a.deps)
    except FfuError as e:
        print("ffu_extract: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
