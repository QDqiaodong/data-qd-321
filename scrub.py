"""Check cold storage objects under a resumable, item-bounded scrub pass."""
import hashlib
import re
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path


NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}')
DIGEST = re.compile(r'[0-9a-f]{64}')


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

    @contextmanager
    def _db(self, *, write=False):
        with closing(sqlite3.connect(self.database, timeout=3)) as db, db:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db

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

    def _read(self, name, expected):
        digest = hashlib.sha256()
        try:
            with (self.directory / name).open('rb') as stream:
                for chunk in iter(lambda: stream.read(65536), b''):
                    digest.update(chunk)
        except FileNotFoundError:
            return 'missing'
        except OSError:
            return 'unreadable'
        return 'ok' if digest.hexdigest() == expected else 'damaged'

    def step(self, budget):
        if type(budget) is not int or not 0 < budget < 2**63 - 1:
            raise ValueError('expected a positive item budget')
        with self._db(write=True) as db:
            cycle, cursor, done = db.execute('SELECT cycle,cursor,done FROM pass').fetchone()
            if done:
                return True, ()
            rows = db.execute('SELECT name,digest FROM objects WHERE name>? ORDER BY name LIMIT ?',
                              (cursor or '', budget + 1)).fetchall()
            done = len(rows) <= budget
            results = tuple((name, self._read(name, digest)) for name, digest in rows[:budget])
            db.executemany('INSERT INTO results VALUES (?,?,?)', ((cycle, *row) for row in results))
            db.execute('UPDATE pass SET cursor=?,done=?', (results[-1][0], done))
            return done, results

    def findings(self, cycle):
        with self._db() as db:
            return tuple(db.execute('SELECT name,status FROM results WHERE cycle=? ORDER BY name', (cycle,)))
