"""Bounded in-memory SQLite WAL replay, without opening source files in SQLite."""
import os
import stat
import struct

MAX_BYTES = 64 * 1024 * 1024


def require(ok):
    if not ok:
        raise ValueError("WAL snapshot refused")


def checksum(data, order, seed=(0, 0)):
    require(len(data) % 8 == 0)
    a, b = seed
    for x, y in struct.iter_unpack(order + "II", data):
        a = (a + x + b) & 0xffffffff
        b = (b + y + a) & 0xffffffff
    return a, b


def replay(db, wal):
    require(100 <= len(db) <= MAX_BYTES and 32 <= len(wal) <= MAX_BYTES)
    require(db[:16] == b"SQLite format 3\x00" and db[18:20] == b"\x02\x02")
    magic, version, page_size, _, salt1, salt2, c1, c2 = struct.unpack(">8I", wal[:32])
    require(magic in (0x377f0682, 0x377f0683) and version == 3007000)
    order = "<" if magic == 0x377f0682 else ">"
    require(page_size in (512,1024,2048,4096,8192,16384,32768,65536))
    require((int.from_bytes(db[16:18], "big") or 0) == (1 if page_size == 65536 else page_size))
    require(len(db) % page_size == 0)
    seed = checksum(wal[:24], order)
    require(seed == (c1,c2))
    frame_size = 24 + page_size
    require((len(wal)-32) % frame_size == 0)
    image = bytearray(db)
    pending = {}
    commits = 0
    for offset in range(32, len(wal), frame_size):
        frame = wal[offset:offset+frame_size]
        page, size, s1, s2, c1, c2 = struct.unpack(">6I", frame[:24])
        require((s1,s2) == (salt1,salt2) and 0 < page <= MAX_BYTES // page_size)
        seed = checksum(frame[:8] + frame[24:], order, seed)
        require(seed == (c1,c2))
        pending[page] = frame[24:]
        if size:
            require(size <= MAX_BYTES // page_size)
            old_pages = len(image)//page_size
            # New pages must be present in this committed transaction.
            require(all(p in pending for p in range(old_pages+1,size+1)))
            if len(image) < size*page_size:
                image.extend(bytes(size*page_size-len(image)))
            for p, payload in pending.items():
                if p <= size:
                    image[(p-1)*page_size:p*page_size] = payload
            del image[size*page_size:]
            pending.clear()
            commits += 1
    require(commits > 0 and image[:16] == db[:16] and image[16:18] == db[16:18])
    require(image[18:20] == b"\x02\x02")
    image[18:20] = b"\x01\x01"
    return bytes(image)


def wal_bytes(path):
    """Require a stopped writer; double-read all files, never write or checkpoint."""
    paths = [path, path.with_name(path.name+"-wal"), path.with_name(path.name+"-shm")]
    def metadata(p):
        s = p.lstat()
        require(stat.S_ISREG(s.st_mode) and not getattr(s,"st_file_attributes",0)&0x400)
        require(0 < s.st_size <= MAX_BYTES)
        return s.st_size, s.st_mtime_ns, s.st_ino, s.st_dev
    def state():
        require(not os.path.lexists(str(path)+"-journal"))
        return tuple(metadata(p) for p in paths)
    def read(p):
        with p.open("rb") as f:
            return f.read(MAX_BYTES+1)
    before = state()
    data = tuple(read(p) for p in paths)
    require(tuple(map(len,data)) == tuple(s[0] for s in before))
    require(state() == before and tuple(read(p) for p in paths) == data and state() == before)
    # SHM is a transient index; never trust it for recovery.
    return replay(data[0],data[1])
