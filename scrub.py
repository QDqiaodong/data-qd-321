"""Check cold storage objects under a resumable, item-bounded scrub pass.

On Linux the scrubber can also publish small online patches to a regular
object.  A patch body lives in a sidecar file inside the object directory;
SQLite stores metadata only.  Readers pin one version with open file
descriptors, so a reader never holds a private copy of the whole object.
"""
import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
from contextlib import closing, contextmanager
from pathlib import Path


NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}')
DIGEST = re.compile(r'[0-9a-f]{64}')
BLOCK = 65536
MIN_OBJECT = 1024 * 1024
MAX_OBJECT = 256 * 1024 * 1024
SIDECAR = '.scrub-patch-'
MAX_EXTRA = 512 * 1024


class PatchDigestMismatch(ValueError):
    """The composed new version does not have the requested digest."""


class PatchBusy(RuntimeError):
    """A handle from a superseded version is still open."""


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        count = os.write(fd, view)
        if not count:
            raise OSError('short write')
        view = view[count:]


def _pwrite_all(fd, data, offset):
    view = memoryview(data)
    while view:
        count = os.pwrite(fd, view, offset)
        if not count:
            raise OSError('short write')
        view = view[count:]
        offset += count


def _fsync_directory(directory):
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _signature(blocks):
    """Content fingerprint of a block patch, using metadata only."""
    return json.dumps([[index, hashlib.sha256(blocks[index]).hexdigest()]
                       for index in sorted(blocks)], separators=(',', ':'))


def _layout_encode(layout):
    return json.dumps([[index, position, length] for index, position, length in layout],
                      separators=(',', ':'))


def _layout_decode(text):
    try:
        layout = json.loads(text)
        return tuple((int(i), int(p), int(n)) for i, p, n in layout)
    except (TypeError, ValueError):
        raise ValueError('corrupt patch metadata') from None


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _hash_version(base_path, layout, overlay_path):
    """Hash the base file with the given sidecar blocks substituted."""
    digest = hashlib.sha256()
    with open(base_path, 'rb') as base, open(overlay_path, 'rb') as overlay:
        index = 0
        for chunk in iter(lambda: base.read(BLOCK), b''):
            for block, position, length in layout:
                if block == index:
                    data = os.pread(overlay.fileno(), length, position)
                    if len(data) != length or length != len(chunk):
                        raise ValueError('patch does not fit object')
                    chunk = data
                    break
            digest.update(chunk)
            index += 1
    return digest.hexdigest()


class _ObjectHandle:
    """A version-pinned reader; it can read any range in any order."""

    def __init__(self, owner, name, reader_id, generation, base_fd, size,
                 overlay_fd, layout):
        self._owner = owner
        self._name = name
        self._reader_id = reader_id
        self._generation = generation
        self._base_fd = base_fd
        self._size = size
        self._overlay_fd = overlay_fd
        self._blocks = {block: (position, length) for block, position, length
                        in layout}
        self._closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()

    def read(self, offset, length):
        if self._closed:
            raise ValueError('handle is closed')
        if type(offset) is not int or offset < 0:
            raise ValueError('expected a nonnegative integer offset')
        if type(length) is not int or not 0 <= length <= 65536:
            raise ValueError('expected a 0..65536 integer length')
        if length == 0 or offset >= self._size:
            return b''
        end = min(offset + length, self._size)
        pieces = []
        position = offset
        while position < end:
            index = position // BLOCK
            within = position % BLOCK
            want = min(end - position, BLOCK - within)
            if index in self._blocks:
                patch_position, patch_length = self._blocks[index]
                if within >= patch_length:
                    data = b''
                else:
                    data = os.pread(self._overlay_fd, min(want, patch_length - within),
                                    patch_position + within)
            else:
                data = os.pread(self._base_fd, want, position)
            if not data:
                break
            pieces.append(data)
            position += len(data)
        return b''.join(pieces)

    def close(self):
        if self._closed:
            return
        self._closed = True
        for fd in (self._base_fd, self._overlay_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        try:
            self._owner._release(self._reader_id)
        except sqlite3.Error:
            pass


class Scrubber:
    def __init__(self, directory, database):
        self.directory = Path(directory)
        self.database = database
        with self._db(write=True) as db:
            db.execute('CREATE TABLE IF NOT EXISTS objects (name TEXT PRIMARY KEY, digest TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS pass (id INTEGER PRIMARY KEY CHECK(id=1), '
                       'cycle INTEGER NOT NULL, cursor TEXT, done INTEGER NOT NULL)')
            db.execute('INSERT OR IGNORE INTO pass VALUES (1,0,NULL,1)')
            db.execute('CREATE TABLE IF NOT EXISTS results (cycle INTEGER, name TEXT, status TEXT, '
                       'PRIMARY KEY(cycle,name))')
            db.execute('CREATE TABLE IF NOT EXISTS patches (token TEXT PRIMARY KEY, object TEXT NOT NULL, '
                       'generation INTEGER NOT NULL, base TEXT NOT NULL, next TEXT NOT NULL, '
                       'signature TEXT NOT NULL, layout TEXT NOT NULL, size INTEGER NOT NULL, '
                       'pid INTEGER, committed INTEGER NOT NULL DEFAULT 0)')
            db.execute('CREATE TABLE IF NOT EXISTS active (object TEXT PRIMARY KEY, token TEXT NOT NULL, '
                       'digest TEXT NOT NULL, generation INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS readers (reader TEXT PRIMARY KEY, object TEXT NOT NULL, '
                       'token TEXT NOT NULL, generation INTEGER NOT NULL, pid INTEGER NOT NULL)')
            self._sweep_orphans(db)

    @contextmanager
    def _db(self, *, write=False):
        with closing(sqlite3.connect(self.database, timeout=3)) as db, db:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db

    def _sidecar(self, token):
        return self.directory / (SIDECAR + token)

    def _sidecar_bytes(self):
        total = 0
        try:
            entries = os.listdir(self.directory)
        except OSError:
            return 0
        for entry in entries:
            if entry.startswith(SIDECAR):
                try:
                    total += os.stat(self.directory / entry).st_size
                except FileNotFoundError:
                    pass
        return total

    def _sweep_orphans(self, db):
        """Remove preparations and sidecar files left by a dead process."""
        for token, pid in db.execute(
                'SELECT token, pid FROM patches WHERE committed=0').fetchall():
            if pid is None or not _pid_alive(pid):
                db.execute('DELETE FROM patches WHERE token=? AND committed=0', (token,))
        known = {row[0] for row in db.execute('SELECT token FROM patches')}
        try:
            entries = os.listdir(self.directory)
        except OSError:
            return
        for entry in entries:
            if entry.startswith(SIDECAR) and entry[len(SIDECAR):] not in known:
                try:
                    os.unlink(self.directory / entry)
                except FileNotFoundError:
                    pass

    def _prune_readers(self, db, object):
        rows = db.execute('SELECT reader, pid FROM readers WHERE object=?', (object,)).fetchall()
        for reader, pid in rows:
            if not _pid_alive(pid):
                db.execute('DELETE FROM readers WHERE reader=?', (reader,))

    def _remove_patch(self, db, token):
        db.execute('DELETE FROM patches WHERE token=?', (token,))
        if db.execute('SELECT COUNT(*) FROM readers WHERE token=?', (token,)).fetchone()[0] == 0:
            try:
                os.unlink(self._sidecar(token))
            except FileNotFoundError:
                pass

    def _sweep(self, db, name):
        """Drop committed sidecars that are no longer the pinned version."""
        active = db.execute('SELECT token FROM active WHERE object=?', (name,)).fetchone()
        pinned = None if active is None else active[0]
        for (token,) in db.execute(
                'SELECT token FROM patches WHERE object=? AND committed=1', (name,)).fetchall():
            if token == pinned:
                continue
            if db.execute('SELECT COUNT(*) FROM readers WHERE token=?', (token,)).fetchone()[0] == 0:
                self._remove_patch(db, token)

    def _stale_preparations(self, db, name):
        for token, pid in db.execute(
                'SELECT token, pid FROM patches WHERE object=? AND committed=0', (name,)).fetchall():
            if pid is None or not _pid_alive(pid):
                self._remove_patch(db, token)
            else:
                raise PatchBusy('a patch for this object is already being prepared')

    def _file_digest(self, name):
        digest = hashlib.sha256()
        with (self.directory / name).open('rb') as stream:
            for chunk in iter(lambda: stream.read(BLOCK), b''):
                digest.update(chunk)
        return digest.hexdigest()

    def begin(self, manifest):
        entries = tuple(manifest.items())
        if not entries or any(not isinstance(name, str) or not NAME.fullmatch(name)
                              or not isinstance(digest, str) or not DIGEST.fullmatch(digest)
                              for name, digest in entries):
            raise ValueError('expected a nonempty flat name-to-SHA256 manifest')
        with self._db(write=True) as db:
            cycle, done = db.execute('SELECT cycle, done FROM pass').fetchone()
            if not done:
                raise ValueError('a scrub pass is still in progress')
            db.execute('DELETE FROM objects')
            db.executemany('INSERT INTO objects VALUES (?,?)', entries)
            db.execute('UPDATE pass SET cycle=?, cursor=NULL, done=0', (cycle + 1,))
        return cycle + 1

    def _effective_blocks(self, db, name, blocks):
        """The overlay the new version needs: new blocks plus prior ones."""
        effective = dict(blocks)
        active = db.execute('SELECT token FROM active WHERE object=?', (name,)).fetchone()
        if active:
            row = db.execute('SELECT layout FROM patches WHERE token=?', (active[0],)).fetchone()
            if row is None:
                raise ValueError('object metadata is inconsistent')
            path = self._sidecar(active[0])
            with open(path, 'rb') as overlay:
                for index, position, length in _layout_decode(row[0]):
                    if index in blocks:
                        continue
                    overlay.seek(position)
                    effective[index] = overlay.read(length)
                    if len(effective[index]) != length:
                        raise ValueError('patch data is truncated')
        return effective

    def _layout(self, effective):
        layout = []
        position = 0
        for index in sorted(effective):
            layout.append((index, position, len(effective[index])))
            position += len(effective[index])
        return tuple(layout)

    def publish_patch(self, name, base_sha, next_sha, blocks, *, checkpoint=None):
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ValueError('expected a valid object name')
        if (not isinstance(base_sha, str) or not DIGEST.fullmatch(base_sha)
                or not isinstance(next_sha, str) or not DIGEST.fullmatch(next_sha)):
            raise ValueError('expected two SHA-256 digests')
        if base_sha == next_sha:
            raise ValueError('the base and next digests must differ')
        if not isinstance(blocks, dict) or not 1 <= len(blocks) <= 4:
            raise ValueError('expected 1 to 4 patch blocks')
        for index, data in blocks.items():
            if type(index) is not int or index < 0:
                raise ValueError('expected nonnegative block numbers')
            if not isinstance(data, bytes) or len(data) != BLOCK:
                raise ValueError('each block must be exactly 64 KiB')
        if checkpoint is not None and not callable(checkpoint):
            raise ValueError('checkpoint must be a no-argument callable')

        signature = _signature(blocks)
        token = None
        path = None
        try:
            with self._db(write=True) as db:
                latest = db.execute(
                    'SELECT base, next, signature FROM patches WHERE object=? AND committed=1 '
                    'ORDER BY generation DESC LIMIT 1', (name,)).fetchone()
                if latest is not None and latest == (base_sha, next_sha, signature):
                    return False
                self._sweep_orphans(db)
                self._stale_preparations(db, name)
                cycle, done = db.execute('SELECT cycle, done FROM pass').fetchone()
                if done:
                    raise ValueError('a scrub pass is not in progress')
                entry = db.execute('SELECT digest FROM objects WHERE name=?', (name,)).fetchone()
                if entry is None or entry[0] != base_sha:
                    raise ValueError('base digest does not match the manifest')
                active = db.execute('SELECT token, digest, generation FROM active WHERE object=?',
                                    (name,)).fetchone()
                generation = 0 if active is None else active[2]
                try:
                    if active is not None:
                        if active[1] != base_sha:
                            raise ValueError('base digest does not match the actual old version')
                        prior = db.execute('SELECT layout FROM patches WHERE token=?',
                                           (active[0],)).fetchone()
                        if prior is None:
                            raise ValueError('object metadata is inconsistent')
                        actual = _hash_version(self.directory / name,
                                               _layout_decode(prior[0]),
                                               self._sidecar(active[0]))
                        if actual != base_sha:
                            raise ValueError('base digest does not match the actual old version')
                    elif self._file_digest(name) != base_sha:
                        raise ValueError('base digest does not match the actual old version')
                    info = os.stat(self.directory / name)
                except OSError:
                    raise ValueError('the object is not readable') from None
                except (ValueError, json.JSONDecodeError):
                    raise ValueError('base digest does not match the actual old version') from None
                if not stat.S_ISREG(info.st_mode) or not MIN_OBJECT <= info.st_size <= MAX_OBJECT \
                        or info.st_size % BLOCK:
                    raise ValueError('expected a block-aligned regular object of 1..256 MiB')
                if any(index >= info.st_size // BLOCK for index in blocks):
                    raise ValueError('patch block is outside the object')
                status = db.execute('SELECT status FROM results WHERE cycle=? AND name=?',
                                    (cycle, name)).fetchone()
                if status is None or status[0] != 'ok':
                    raise ValueError('the object has not been checked ok in this pass')
                self._prune_readers(db, name)
                # A handle opened before the previous published version (one
                # generation older) still pins its sidecar.
                if active is not None and db.execute(
                        'SELECT COUNT(*) FROM readers WHERE object=? AND generation<?',
                        (name, generation)).fetchone()[0]:
                    raise PatchBusy('an older version still has open handles')
                self._sweep(db, name)

                effective = self._effective_blocks(db, name, blocks)
                layout = self._layout(effective)
                # During preparation the previous sidecar and the new one coexist
                # in the directory, so both count toward the 512 KiB ceiling.
                if self._sidecar_bytes() + BLOCK * len(effective) > MAX_EXTRA:
                    raise ValueError('patch does not fit in the 512 KiB overhead budget')
                while True:
                    token = secrets.token_hex(20)
                    path = self._sidecar(token)
                    try:
                        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                        break
                    except FileExistsError:
                        continue
                first = min(blocks)
                position = next(pos for index, pos, _ in layout if index == first)
                try:
                    _pwrite_all(fd, blocks[first], position)
                    os.fsync(fd)
                except BaseException:
                    os.close(fd)
                    os.unlink(path)
                    raise
                os.close(fd)
                _fsync_directory(self.directory)
                db.execute('INSERT INTO patches VALUES (?,?,?,?,?,?,?,?,?,0)',
                           (token, name, generation + 1, base_sha, next_sha, signature,
                            _layout_encode(layout), info.st_size, os.getpid()))
            if checkpoint is not None and len(blocks) >= 2:
                checkpoint()
            with self._db(write=True) as db:
                cycle, done = db.execute('SELECT cycle, done FROM pass').fetchone()
                entry = db.execute('SELECT digest FROM objects WHERE name=?', (name,)).fetchone()
                status = db.execute('SELECT status FROM results WHERE cycle=? AND name=?',
                                    (cycle, name)).fetchone()
                if done or entry is None or entry[0] != base_sha \
                        or status is None or status[0] != 'ok':
                    raise ValueError('the object is no longer patching-eligible')
                with open(path, 'r+b') as overlay:
                    for index, position, length in layout:
                        if index != first:
                            overlay.seek(position)
                            _write_all(overlay.fileno(), effective[index])
                    overlay.flush()
                    os.fsync(overlay.fileno())
                composed = _hash_version(self.directory / name, layout, path)
                if composed != next_sha:
                    raise PatchDigestMismatch('patched object does not match next digest')
                db.execute('UPDATE patches SET committed=1, pid=NULL WHERE token=?', (token,))
                old = db.execute('SELECT token FROM active WHERE object=?', (name,)).fetchone()
                db.execute('INSERT OR REPLACE INTO active VALUES (?,?,?,?)',
                           (name, token, next_sha, generation + 1))
                db.execute('UPDATE objects SET digest=? WHERE name=?', (next_sha, name))
                db.execute('DELETE FROM results WHERE cycle=? AND name=?', (cycle, name))
                self._sweep(db, name)
            return True
        except BaseException:
            # A preparation that did not commit is dropped, including one left
            # behind by a checkpoint hook or a failed final verification.
            try:
                self._discard_patch(token)
            except BaseException:
                pass
            raise

    def _discard_patch(self, token):
        if token is None:
            return
        readers = None
        with self._db(write=True) as db:
            row = db.execute('SELECT committed FROM patches WHERE token=?', (token,)).fetchone()
            if row is not None and row[0]:
                return
            db.execute('DELETE FROM patches WHERE token=? AND committed=0', (token,))
            readers = db.execute('SELECT COUNT(*) FROM readers WHERE token=?', (token,)).fetchone()[0]
        if readers == 0:
            try:
                os.unlink(self._sidecar(token))
            except FileNotFoundError:
                pass

    def _read(self, name, expected, token, layout):
        try:
            if token is None:
                return 'ok' if self._file_digest(name) == expected else 'damaged'
            if not (self.directory / name).exists():
                return 'missing'
            if not self._sidecar(token).exists():
                return 'unreadable'
            digest = hashlib.sha256()
            with (self.directory / name).open('rb') as base, self._sidecar(token).open('rb') as overlay:
                patches = {index: (position, length) for index, position, length in layout}
                index = 0
                for chunk in iter(lambda: base.read(BLOCK), b''):
                    if index in patches:
                        position, length = patches[index]
                        overlay.seek(position)
                        data = overlay.read(length)
                        if len(data) != len(chunk):
                            raise ValueError('patch data does not fit the object')
                        chunk = data
                    digest.update(chunk)
                    index += 1
            return 'ok' if digest.hexdigest() == expected else 'damaged'
        except FileNotFoundError:
            return 'missing'
        except (OSError, ValueError):
            return 'unreadable'

    def step(self, budget):
        if type(budget) is not int or not 0 < budget < 2**63 - 1:
            raise ValueError('expected a positive item budget')
        with self._db(write=True) as db:
            cycle, cursor, done = db.execute('SELECT cycle,cursor,done FROM pass').fetchone()
            if done:
                return True, ()
            rows = db.execute(
                'SELECT o.name, o.digest, a.token FROM objects o LEFT JOIN active a ON a.object=o.name '
                'WHERE NOT EXISTS (SELECT 1 FROM results r WHERE r.cycle=? AND r.name=o.name) '
                'ORDER BY o.name LIMIT ?', (cycle, budget + 1)).fetchall()
            done = len(rows) <= budget
            rows = rows[:budget]
            results = []
            for name, digest, token in rows:
                layout = ()
                if token is not None:
                    patch = db.execute('SELECT layout FROM patches WHERE token=?', (token,)).fetchone()
                    layout = _layout_decode(patch[0]) if patch else ()
                results.append((name, self._read(name, digest, token, layout)))
            results = tuple(results)
            db.executemany('INSERT INTO results VALUES (?,?,?)', ((cycle, *row) for row in results))
            if results:
                cursor = max(cursor or '', results[-1][0])
            db.execute('UPDATE pass SET cursor=?,done=?', (cursor, int(done)))
            return done, results

    def open_object(self, name):
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ValueError('expected a valid object name')
        with self._db(write=True) as db:
            self._prune_readers(db, name)
            active = db.execute('SELECT token, generation FROM active WHERE object=?',
                                (name,)).fetchone()
            layout = ()
            token = None
            if active is not None:
                token = active[0]
                row = db.execute('SELECT layout FROM patches WHERE token=?', (token,)).fetchone()
                if row is None:
                    raise ValueError('object metadata is inconsistent')
                layout = _layout_decode(row[0])
            try:
                base_fd = os.open(self.directory / name, os.O_RDONLY)
            except FileNotFoundError:
                raise FileNotFoundError(name) from None
            except OSError:
                raise ValueError('object is not readable') from None
            try:
                info = os.fstat(base_fd)
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError('object is not a regular file')
                overlay_fd = None
                if token is not None:
                    try:
                        overlay_fd = os.open(self._sidecar(token), os.O_RDONLY)
                    except FileNotFoundError:
                        raise ValueError('object patch data is missing') from None
                reader = secrets.token_hex(20)
                db.execute('INSERT INTO readers VALUES (?,?,?,?,?)',
                           (reader, name, token or '', active[1] if active else 0, os.getpid()))
            except BaseException:
                os.close(base_fd)
                raise
        owner = self
        return _ObjectHandle(owner, name, reader, active[1] if active else 0, base_fd,
                             info.st_size, overlay_fd, layout)

    def _release(self, reader):
        with self._db(write=True) as db:
            row = db.execute('SELECT object, token FROM readers WHERE reader=?', (reader,)).fetchone()
            if row is None:
                return
            db.execute('DELETE FROM readers WHERE reader=?', (reader,))
            name, token = row
            if not token:
                return
            active = db.execute('SELECT token FROM active WHERE object=?', (name,)).fetchone()
            if active is not None and active[0] == token:
                return
            self._prune_readers(db, name)
            self._remove_patch(db, token)

    def findings(self, cycle):
        with self._db() as db:
            return tuple(db.execute('SELECT name,status FROM results WHERE cycle=? ORDER BY name', (cycle,)))

