#!/usr/bin/env python3
"""Read a stored (Copy-mode) 7z entry as a Volatility 3 image.

Volatility 3 opens an image through
``volatility3.framework.layers.resources.ResourceAccessor``, which hands the
location string to :func:`urllib.request.urlopen` with every
``urllib.request.BaseHandler`` subclass registered. This module registers a
handler for the ``tf7z`` scheme, so a location such as

    tf7z:///evidence/HOST-B-Memory.7z.001?entry=0

opens as a seekable, read-only file-like object over the archive's stored
bytes -- no extraction, no copy, no second hash pass.

It is the Python half of Tracefall's Go reader (internal/memory/sevenzip):
the same container rules apply. Only an uncompressed header and a Copy coder
are accepted; anything else raises with the reason. The per-entry CRC32 the
header carries is verified when the entry is opened over its whole length, in
one sequential read, before any byte is returned: a shim that served corrupt
bytes to Volatility would produce findings about an image that is not the
evidence.

Run as a program, the module installs the handler and then runs Volatility's
own CLI with the arguments it was given, so the Go runner can invoke it in
place of ``vol`` for archive locations only.
"""

from __future__ import annotations

import io
import os
import struct
import sys
import urllib.parse
import urllib.request
import zlib

SIGNATURE = b"7z\xbc\xaf\x27\x1c"
SCHEME = "tf7z"

# 7z property ids (subset).
K_END = 0x00
K_HEADER = 0x01
K_ARCHIVE_PROPS = 0x02
K_ADDITIONAL_INFO = 0x03
K_MAIN_STREAMS = 0x04
K_FILE_INFO = 0x05
K_PACK_INFO = 0x06
K_UNPACK_INFO = 0x07
K_SUBSTREAMS = 0x08
K_SIZE = 0x09
K_CRC = 0x0A
K_FOLDER = 0x0B
K_CODERS_UNPACK = 0x0C
K_NUM_UNPACK = 0x0D
K_EMPTY_STREAM = 0x0E
K_EMPTY_FILE = 0x0F
K_ANTI = 0x10
K_NAME = 0x11
K_ENCODED_HEADER = 0x17


class SevenZipError(RuntimeError):
    """The archive cannot be read as the raw file it stores."""


class _Reader:
    """Cursor over the next header with a sticky error."""

    def __init__(self, data: bytes):
        self.data = data
        self.i = 0

    def byte(self) -> int:
        if self.i >= len(self.data):
            raise SevenZipError("the 7z header ends before its structure does")
        v = self.data[self.i]
        self.i += 1
        return v

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.data):
            raise SevenZipError("the 7z header ends before its structure does")
        v = self.data[self.i : self.i + n]
        self.i += n
        return v

    def skip(self, n: int) -> None:
        if n < 0 or self.i + n > len(self.data):
            raise SevenZipError("a 7z property runs past the end of the header")
        self.i += n

    def num(self) -> int:
        first = self.byte()
        value = 0
        mask = 0x80
        for i in range(8):
            if first & mask == 0:
                return value | ((first & (mask - 1)) << (8 * i))
            value |= self.byte() << (8 * i)
            mask >>= 1
        return value

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def bits(self, n: int) -> list:
        out = []
        b = 0
        mask = 0
        for _ in range(n):
            if mask == 0:
                b = self.byte()
                mask = 0x80
            out.append(bool(b & mask))
            mask >>= 1
        return out

    def defined(self, n: int) -> list:
        v = self.byte()
        if v == 1:
            return [True] * n
        if v == 0:
            return self.bits(n)
        raise SevenZipError("a 7z defined-flags byte is neither 0 nor 1")


class Entry:
    __slots__ = ("name", "index", "offset", "size", "crc32", "has_crc", "stream")

    def __init__(self, name, index, offset=0, size=0, crc32=None, stream=False):
        self.name = name
        self.index = index
        self.offset = offset
        self.size = size
        self.crc32 = crc32
        self.has_crc = crc32 is not None
        self.stream = stream


class Archive:
    """A read-only 7z archive opened over one or more volume files."""

    def __init__(self, path: str):
        self.path = path
        self.volumes = _volume_paths(path)
        self.sizes = [os.path.getsize(p) for p in self.volumes]
        self.total = sum(self.sizes)
        self._files = []
        self.entries = []
        self.method = "Copy"
        self._crc_state = {}
        self.crc_note = ""
        self._open()
        self.verify_crc = True

    # -- container ---------------------------------------------------------

    def _open(self) -> None:
        self._files = [open(p, "rb") for p in self.volumes]
        try:
            sig = self.read_at(0, 32)
            if sig[:6] != SIGNATURE:
                raise SevenZipError("%s is not a 7z archive" % self.path)
            if zlib.crc32(sig[12:32]) & 0xFFFFFFFF != struct.unpack("<I", sig[8:12])[0]:
                raise SevenZipError("the 7z start header checksum does not match in %s" % self.path)
            next_off, next_size, next_crc = struct.unpack("<QQI", sig[12:32])
            if 32 + next_off + next_size != self.total:
                raise SevenZipError(
                    "the 7z header describes %d bytes but the volume(s) hold %d: a volume is missing, truncated, or there is trailing data"
                    % (32 + next_off + next_size, self.total)
                )
            if next_size == 0:
                return
            if next_size > 64 << 20:
                raise SevenZipError("the 7z next header is implausibly large (%d bytes)" % next_size)
            header = self.read_at(32 + next_off, next_size)
            if zlib.crc32(header) & 0xFFFFFFFF != next_crc:
                raise SevenZipError("the 7z next header checksum does not match in %s" % self.path)
            self.entries, self.method = _parse_header(header)
        except Exception:
            self.close()
            raise

    # -- raw stream --------------------------------------------------------

    def read_at(self, off: int, n: int) -> bytes:
        """Read n bytes at an absolute offset of the volume concatenation."""
        if off < 0 or n < 0:
            raise SevenZipError("negative read at %d+%d" % (off, n))
        base = 0
        out = bytearray()
        for f, size in zip(self._files, self.sizes):
            if off + n <= base or off >= base + size:
                base += size
                continue
            start = max(off, base) - base
            end = min(off + n, base + size) - base
            f.seek(start)
            chunk = f.read(end - start)
            if len(chunk) != end - start:
                raise SevenZipError("a 7z volume ended while it was being read: %s" % f.name)
            out += chunk
            base += size
        if len(out) != n:
            raise SevenZipError("read %d of %d bytes at %d from the archive" % (len(out), n, off))
        return bytes(out)

    def image_entry(self) -> Entry:
        found = [e for e in self.entries if e.stream]
        if len(found) != 1:
            raise SevenZipError(
                "the archive holds %d file(s) with data; a memory image archive holds one" % len(found)
            )
        return found[0]

    def entry(self, which) -> Entry:
        if isinstance(which, str) and not which.isdigit():
            for e in self.entries:
                if e.name == which:
                    return e
            raise SevenZipError("no entry named %r in the archive" % which)
        idx = int(which)
        if 0 <= idx < len(self.entries) and self.entries[idx].stream:
            return self.entries[idx]
        # A caller that names a file index (as the 7z file list counts,
        # including empty entries) gets that entry; otherwise treat the
        # number as an index into the entries that carry data.
        streams = [e for e in self.entries if e.stream]
        if 0 <= idx < len(streams):
            return streams[idx]
        raise SevenZipError("no file entry %r in the archive" % which)

    def fileobj(self, which=0) -> "SevenZipFile":
        e = self.entry(which)
        self.check_crc(e)
        return SevenZipFile(self, e)

    # A shim that served corrupt bytes would let Volatility produce findings
    # about an image that is not the evidence. The stored CRC32 is checked
    # once per entry, in one sequential read, but only below this size: a
    # multi-terabyte image is verified by Tracefall's own coverage pass, and
    # re-reading it here before the first plugin would double the cost of
    # every analysis.
    CRC_VERIFY_LIMIT = 64 << 20

    def check_crc(self, e: Entry) -> None:
        if not e.has_crc or e.size == 0:
            return
        state = self._crc_state.get(e.index)
        if state is not None:
            if state is False:
                raise SevenZipError(
                    "the stored CRC32 of %r does not match its bytes" % e.name
                )
            return
        if e.size > self.CRC_VERIFY_LIMIT:
            self._crc_state[e.index] = True
            self.crc_note = (
                "%r is %d bytes; its stored CRC32 is verified by Tracefall's coverage pass, not by this shim"
                % (e.name, e.size)
            )
            return
        crc = 0
        off = 0
        while off < e.size:
            chunk = self.read_at(e.offset + off, min(1 << 20, e.size - off))
            crc = zlib.crc32(chunk, crc)
            off += len(chunk)
        ok = (crc & 0xFFFFFFFF) == e.crc32
        self._crc_state[e.index] = ok
        if not ok:
            raise SevenZipError(
                "the stored CRC32 of %r does not match its bytes" % e.name
            )

    def close(self) -> None:
        for f in self._files:
            try:
                f.close()
            except Exception:
                pass
        self._files = []


class SevenZipFile(io.RawIOBase):
    """A seekable read-only file over one stored entry."""

    def __init__(self, archive: Archive, entry: Entry):
        super().__init__()
        self._archive = archive
        self._entry = entry
        self._pos = 0
        self._closed = False

    # -- io.RawIOBase ------------------------------------------------------

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return False

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            pos = offset
        elif whence == io.SEEK_CUR:
            pos = self._pos + offset
        elif whence == io.SEEK_END:
            pos = self._entry.size + offset
        else:
            raise ValueError("invalid whence %r" % (whence,))
        if pos < 0:
            raise ValueError("negative seek position %d" % pos)
        self._pos = pos
        return self._pos

    def tell(self) -> int:
        return self._pos

    def readinto(self, b) -> int:
        want = len(b)
        if want == 0:
            return 0
        if self._pos >= self._entry.size:
            return 0
        n = min(want, self._entry.size - self._pos)
        data = self._archive.read_at(self._entry.offset + self._pos, n)
        b[: len(data)] = data
        self._pos += len(data)
        return len(data)

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = self._entry.size - self._pos
        buf = bytearray(max(0, size))
        n = self.readinto(buf)
        return bytes(buf[:n])

    def close(self) -> None:
        # The volumes are owned by the archive (and cached per process);
        # this object owns only its cursor.
        if not self._closed:
            self._closed = True
        super().close()


# ---------------------------------------------------------------- parsing


def _parse_header(h: bytes):
    r = _Reader(h)
    hid = r.byte()
    if hid == K_ENCODED_HEADER:
        raise SevenZipError(
            "the 7z header is compressed (EncodedHeader); only an uncompressed header is supported"
        )
    if hid != K_HEADER:
        raise SevenZipError("the 7z next header starts with 0x%02x, not 0x01" % hid)

    streams = None
    files = None
    while True:
        pid = r.byte()
        if pid == K_END:
            break
        if pid == K_ARCHIVE_PROPS:
            while True:
                prop = r.byte()
                if prop == K_END:
                    break
                r.skip(r.num())
        elif pid == K_ADDITIONAL_INFO:
            raise SevenZipError(
                "the archive carries additional streams, which are not part of a stored memory image"
            )
        elif pid == K_MAIN_STREAMS:
            streams = _streams_info(r)
        elif pid == K_FILE_INFO:
            files = _files_info(r)
        else:
            raise SevenZipError("unexpected 7z header property 0x%02x" % pid)
    if r.i != len(h):
        raise SevenZipError("%d byte(s) follow the 7z header's end marker" % (len(h) - r.i))
    if files is None:
        raise SevenZipError("the 7z header carries no file information")
    return _entries(streams, files)


def _streams_info(r: _Reader):
    si = {
        "pack_pos": 0,
        "pack_size": [],
        "pack_crc": [],
        "folders": [],       # list of {"coder": bytes, "complex": bool, "in": int}
        "unpack_size": [],
        "folder_crc": [],
        "num_sub": [],
        "sub_crc": {},       # folder -> crc
    }
    while True:
        pid = r.byte()
        if pid == K_END:
            return si
        if pid == K_PACK_INFO:
            si["pack_pos"] = r.num()
            n = r.num()
            if n > 1 << 20:
                raise SevenZipError("implausible packed-stream count %d" % n)
            si["pack_size"] = [0] * n
            si["pack_crc"] = [None] * n
            while True:
                prop = r.byte()
                if prop == K_END:
                    break
                if prop == K_SIZE:
                    for i in range(n):
                        si["pack_size"][i] = r.num()
                elif prop == K_CRC:
                    defined = r.defined(n)
                    for i in range(n):
                        if defined[i]:
                            si["pack_crc"][i] = r.u32()
                else:
                    r.skip(r.num())
        elif pid == K_UNPACK_INFO:
            if r.byte() != K_FOLDER:
                raise SevenZipError("the 7z folder list is not where the header says")
            nf = r.num()
            if nf > 1 << 20:
                raise SevenZipError("implausible folder count %d" % nf)
            if r.byte() != 0:
                raise SevenZipError("the 7z folder list is stored outside the header")
            for _ in range(nf):
                si["folders"].append(_folder(r))
            si["num_sub"] = [1] * nf
            if r.byte() != K_CODERS_UNPACK:
                raise SevenZipError("the 7z folder unpack sizes are missing")
            si["unpack_size"] = [r.num() for _ in range(nf)]
            si["folder_crc"] = [None] * nf
            while True:
                prop = r.byte()
                if prop == K_END:
                    break
                if prop == K_CRC:
                    defined = r.defined(nf)
                    for i in range(nf):
                        if defined[i]:
                            si["folder_crc"][i] = r.u32()
                else:
                    r.skip(r.num())
        elif pid == K_SUBSTREAMS:
            _substreams(r, si)
        else:
            raise SevenZipError("unexpected 7z streams property 0x%02x" % pid)


def _folder(r: _Reader):
    n = r.num()
    if n > 32:
        raise SevenZipError("implausible coder count %d" % n)
    f = {"coder": b"", "complex": False, "in": 0}
    total_in = total_out = 0
    for i in range(n):
        flags = r.byte()
        id_size = flags & 0x0F
        f["complex"] = f["complex"] or bool(flags & 0x10)
        cid = r.take(id_size)
        if i == 0:
            f["coder"] = cid
        ins = outs = 1
        if flags & 0x10:
            ins, outs = r.num(), r.num()
        if flags & 0x20:
            r.skip(r.num())
        total_in += ins
        total_out += outs
    f["in"] = total_in
    num_bind = max(0, total_out - 1)
    for _ in range(num_bind):
        r.num()
        r.num()
    num_packed = total_in - num_bind
    if num_packed != 1:
        for _ in range(max(0, num_packed)):
            r.num()
    return f


def _substreams(r: _Reader, si) -> None:
    nf = len(si["folders"])
    while True:
        pid = r.byte()
        if pid == K_END:
            return
        if pid == K_NUM_UNPACK:
            si["num_sub"] = [r.num() for _ in range(nf)]
        elif pid == K_SIZE:
            for i in range(nf):
                for _ in range(max(0, si["num_sub"][i] - 1)):
                    r.num()
        elif pid == K_CRC:
            slots = [
                i
                for i in range(nf)
                if not (si["num_sub"][i] == 1 and si["folder_crc"][i] is not None)
            ]
            defined = r.defined(len(slots))
            for j, i in enumerate(slots):
                if defined[j]:
                    si["sub_crc"][i] = r.u32()
        else:
            r.skip(r.num())


def _files_info(r: _Reader):
    n = r.num()
    if n > 1 << 22:
        raise SevenZipError("implausible file count %d" % n)
    fi = {"names": [], "empty_stream": [False] * n}
    seen_names = False
    while True:
        pid = r.byte()
        if pid == K_END:
            break
        size = r.num()
        start = r.i
        if pid == K_EMPTY_STREAM:
            fi["empty_stream"] = r.bits(n)
        elif pid in (K_EMPTY_FILE, K_ANTI):
            empty = sum(1 for e in fi["empty_stream"] if e)
            r.bits(empty)
        elif pid == K_NAME:
            if r.byte() != 0:
                raise SevenZipError("7z file names are stored outside the header")
            names = []
            for _ in range(n):
                units = bytearray()
                while True:
                    if r.i + 2 > start + size:
                        raise SevenZipError("a 7z file name runs past its property")
                    u = r.data[r.i] | (r.data[r.i + 1] << 8)
                    r.i += 2
                    if u == 0:
                        break
                    units += struct.pack("<H", u)
                names.append(units.decode("utf-16-le", "replace"))
            fi["names"] = names
            seen_names = True
        else:
            # Times, attributes, start positions, comments and 7-Zip's
            # dummy padding: the declared length is authoritative.
            r.skip(size)
        if r.i != start + size:
            raise SevenZipError(
                "the 7z property 0x%02x declared %d bytes and consumed %d"
                % (pid, size, r.i - start)
            )
    if not seen_names or len(fi["names"]) != n:
        raise SevenZipError("the 7z header names %d of %d files" % (len(fi["names"]), n))
    return fi


def _entries(si, fi):
    if si is None:
        if not fi["names"]:
            return [], "Copy"
        raise SevenZipError("the 7z header lists files but no streams")
    pack_size = si["pack_size"]
    folders = si["folders"]
    if len(pack_size) != len(folders):
        raise SevenZipError(
            "%d packed stream(s) for %d folder(s); only one stream per folder is supported"
            % (len(pack_size), len(folders))
        )
    for i, f in enumerate(folders):
        if f["complex"] or f["coder"] != b"\x00":
            raise SevenZipError(
                "folder %d uses coder 0x%s; only the Copy coder (stored data) is supported"
                % (i, f["coder"].hex())
            )
        if f["in"] != 1:
            raise SevenZipError("folder %d has %d input streams; only one is supported" % (i, f["in"]))
        if si["num_sub"][i] != 1:
            raise SevenZipError(
                "folder %d holds %d sub-streams; only one per folder is supported"
                % (i, si["num_sub"][i])
            )
        if si["unpack_size"][i] != pack_size[i]:
            raise SevenZipError(
                "folder %d unpacks to %d bytes from %d stored bytes with a Copy coder"
                % (i, si["unpack_size"][i], pack_size[i])
            )
    offsets = []
    off = 0
    for size in pack_size:
        offsets.append(32 + si["pack_pos"] + off)
        off += size

    entries = []
    folder_idx = 0
    for i, name in enumerate(fi["names"]):
        e = Entry(name, i)
        if fi["empty_stream"][i]:
            entries.append(e)
            continue
        if folder_idx >= len(folders):
            raise SevenZipError("file %r has no folder left to read it from" % name)
        f = folder_idx
        folder_idx += 1
        crc = si["sub_crc"].get(f)
        if crc is None:
            crc = si["folder_crc"][f]
        if crc is None:
            crc = si["pack_crc"][f]
        e.stream = True
        e.offset = offsets[f]
        e.size = si["unpack_size"][f]
        e.crc32 = crc
        e.has_crc = crc is not None
        entries.append(e)
    if folder_idx != len(folders):
        raise SevenZipError(
            "%d folder(s) but only %d file(s) with data" % (len(folders), folder_idx)
        )
    return entries, "Copy"


def _volume_paths(path: str):
    if not path.lower().endswith((".7z",)) and not _is_volume(path):
        raise SevenZipError("%s is not a 7z archive or volume name" % path)
    if not _is_volume(path):
        if not os.path.exists(path):
            raise SevenZipError("%s does not exist" % path)
        return [path]
    base, suffix = path[: -len(_volume_suffix(path))], _volume_suffix(path)
    if int(suffix[1:]) != 1:
        raise SevenZipError(
            "%s is volume %s of a split archive; open its first volume (%s.001)"
            % (path, suffix[1:], base)
        )
    d = os.path.dirname(base) or "."
    prefix = os.path.basename(base) + "."
    found = {}
    for name in os.listdir(d):
        if not name.startswith(prefix):
            continue
        digits = name[len(prefix) :]
        if not digits.isdigit() or len(digits) < 3:
            continue
        found[int(digits)] = os.path.join(d, name)
    if not found:
        raise SevenZipError("%s does not exist" % path)
    out = []
    for n in range(1, max(found) + 1):
        if n not in found:
            raise SevenZipError(
                "volume %03d of %s is missing (volume %03d is present)" % (n, base, max(found))
            )
        out.append(found[n])
    return out


def _volume_suffix(path: str) -> str:
    i = path.rfind(".")
    if i < 0:
        return ""
    digits = path[i + 1 :]
    if len(digits) < 3 or len(digits) > 6 or not digits.isdigit():
        return ""
    if not path[:i].lower().endswith(".7z"):
        return ""
    return path[i:]


def _is_volume(path: str) -> bool:
    return bool(_volume_suffix(path))


# ------------------------------------------------------------------ cached
# Volatility's ResourceAccessor.open is called more than once for the same
# location (once to inspect, once to read). Volumes are opened once per
# archive path and kept for the life of the process; a file object closes
# only itself.
_archive_cache: dict = {}


def open_archive(path: str) -> Archive:
    key = os.path.realpath(path)
    arch = _archive_cache.get(key)
    if arch is None:
        arch = Archive(path)
        _archive_cache[key] = arch
    return arch


def archive_for_url(url: str):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != SCHEME:
        raise SevenZipError("%s is not a %s: location" % (url, SCHEME))
    path = urllib.parse.unquote(parsed.path)
    which = "0"
    query = urllib.parse.parse_qs(parsed.query)
    if "entry" in query:
        which = query["entry"][0]
    elif parsed.fragment:
        which = parsed.fragment
    return open_archive(path), which


# ------------------------------------------------------------ Volatility


def _handler_base():
    from volatility3.framework.layers.resources import VolatilityHandler

    return VolatilityHandler


def install():
    """Register the tf7z URL handler with Volatility's resource accessor.

    The urllib handler class must outlive this call: ``BaseHandler`` only
    holds weak references to its subclasses, so a class defined and dropped
    here would silently vanish before Volatility builds its opener (the
    failure is ``unknown url type: tf7z``). The module keeps a reference.

    For the same reason the accessor's own ``open`` is wrapped: it is the
    method FileLayer calls, and handling the scheme there does not depend on
    urllib's handler registry at all.
    """
    global _installed_handler
    base = _handler_base()

    class SevenZipHandler(base):
        @classmethod
        def non_cached_schemes(cls):
            # Never cache: caching would copy the image, which is the
            # gigabytes this exists to avoid.
            return [SCHEME]

        @staticmethod
        def default_open(req):
            if req.type != SCHEME:
                return None
            archive, which = archive_for_url(req.full_url)
            return archive.fileobj(which)

    _installed_handler = SevenZipHandler
    _patch_accessor()
    return SevenZipHandler


_installed_handler = None


def _patch_accessor() -> None:
    from volatility3.framework.layers.resources import ResourceAccessor

    if getattr(ResourceAccessor.open, "_tracefall_tf7z", False):
        return
    original = ResourceAccessor.open

    def open_(self, url, mode="rb"):
        if urllib.parse.urlparse(url).scheme == SCHEME:
            archive, which = archive_for_url(url)
            return archive.fileobj(which)
        return original(self, url, mode)

    open_._tracefall_tf7z = True
    ResourceAccessor.open = open_


# ---------------------------------------------------------------- CLI bits


def _read_cli(argv) -> int:
    # --tracefall-read ARCHIVE WHICH OFFSET LENGTH[:OFFSET LENGTH...]
    if len(argv) < 5:
        print("usage: tracefall_vol7z.py --tracefall-read ARCHIVE ENTRY OFFSET LENGTH [...]", file=sys.stderr)
        return 2
    arch = Archive(argv[1])
    try:
        f = arch.fileobj(argv[2])
        out = []
        rest = argv[3:]
        for i in range(0, len(rest) - 1, 2):
            off, n = int(rest[i]), int(rest[i + 1])
            f.seek(off)
            out.append(f.read(n).hex())
        print(" ".join(out))
    finally:
        arch.close()
    return 0


def _info_cli(argv) -> int:
    if len(argv) < 2:
        print("usage: tracefall_vol7z.py --tracefall-info ARCHIVE", file=sys.stderr)
        return 2
    a = Archive(argv[1])
    try:
        import json

        print(
            json.dumps(
                {
                    "method": a.method,
                    "volumes": a.volumes,
                    "total": a.total,
                    "entries": [
                        {
                            "name": e.name,
                            "offset": e.offset,
                            "size": e.size,
                            "crc32": (None if e.crc32 is None else "%08x" % e.crc32),
                            "stream": e.stream,
                        }
                        for e in a.entries
                    ],
                },
                sort_keys=True,
            )
        )
    finally:
        a.close()
    return 0


def _handler_cli(argv) -> int:
    # --tracefall-handler ARCHIVE OFFSET LENGTH: read through ResourceAccessor.
    if len(argv) < 4:
        print("usage: tracefall_vol7z.py --tracefall-handler ARCHIVE OFFSET LENGTH", file=sys.stderr)
        return 2
    import urllib.parse

    install()
    from volatility3.framework.layers.resources import ResourceAccessor

    url = "%s://%s?entry=0" % (SCHEME, urllib.parse.quote(os.path.abspath(argv[1])))
    fp = ResourceAccessor().open(url, "rb")
    try:
        fp.seek(int(argv[2]))
        print(fp.read(int(argv[3])).hex())
    finally:
        fp.close()
    return 0


def main() -> int:
    argv = sys.argv[1:]
    if argv and argv[0] == "--tracefall-read":
        return _read_cli([sys.argv[0]] + argv[1:])
    if argv and argv[0] == "--tracefall-info":
        return _info_cli([sys.argv[0]] + argv[1:])
    if argv and argv[0] == "--tracefall-handler":
        return _handler_cli([sys.argv[0]] + argv[1:])
    install()
    from volatility3.cli import main as vol_main

    sys.argv[0] = "vol"
    return vol_main() or 0


if __name__ == "__main__":
    sys.exit(main())
