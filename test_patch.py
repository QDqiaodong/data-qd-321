import hashlib
import multiprocessing
import os
import signal
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scrub import PatchBusy, PatchDigestMismatch, Scrubber

BLOCK = 65536


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compose(base, blocks):
    body = bytearray(base)
    for index, data in blocks.items():
        body[index * BLOCK:(index + 1) * BLOCK] = data
    return bytes(body)


def _hold_publish(objects, database, name, base, next_sha, blocks, ready, stop):
    scrub = Scrubber(objects, database)

    def checkpoint():
        Path(ready).write_text('ready')
        while not Path(stop).exists():
            time.sleep(0.01)

    scrub.publish_patch(name, base, next_sha, blocks, checkpoint=checkpoint)


class PatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.objects = self.root / 'objects'
        self.objects.mkdir()
        self.database = self.root / 'state.db'
        self.alpha = os.urandom(1024 * 1024)
        self.beta = b'the ordinary object'
        (self.objects / 'alpha').write_bytes(self.alpha)
        (self.objects / 'beta').write_bytes(self.beta)
        self.scrub = Scrubber(self.objects, self.database)
        self.cycle = self.scrub.begin({'alpha': sha(self.alpha), 'beta': sha(self.beta)})
        self.assertEqual(self.scrub.step(1), (False, (('alpha', 'ok'),)))

    def tearDown(self):
        self.temp.cleanup()

    def test_rejections_leave_state_untouched(self):
        blocks = {0: os.urandom(BLOCK), 15: os.urandom(BLOCK)}
        with self.assertRaises(PatchDigestMismatch):
            self.scrub.publish_patch('alpha', sha(self.alpha), sha(b'wrong'), blocks)
        self.assertEqual((self.objects / 'alpha').read_bytes(), self.alpha)
        self.assertEqual(self.scrub.findings(self.cycle), (('alpha', 'ok'),))
        with self.assertRaises(ValueError):
            self.scrub.publish_patch('alpha', sha(b'wrong'), sha(b'other'), blocks)
        with self.assertRaises(ValueError):
            self.scrub.publish_patch('missing', sha(self.alpha), sha(b'other'), blocks)
        with self.assertRaises(ValueError):
            self.scrub.publish_patch('alpha', sha(self.alpha), sha(self.alpha), blocks)
        with self.assertRaises(ValueError):
            self.scrub.publish_patch('alpha', sha(self.alpha), sha(b'x'), {0: b'short'})
        with self.assertRaises(ValueError):
            self.scrub.publish_patch('alpha', sha(self.alpha), sha(b'x'), {16: os.urandom(BLOCK)})
        with self.assertRaises(ValueError):
            self.scrub.publish_patch('alpha', sha(self.alpha), sha(b'x'), {-1: os.urandom(BLOCK)})
        with self.assertRaises(ValueError):
            self.scrub.publish_patch('alpha', sha(self.alpha), sha(b'x'), {})
        with self.assertRaises(ValueError):
            self.scrub.publish_patch('alpha', sha(self.alpha), sha(b'x'), {0: os.urandom(BLOCK)})
        self.assertEqual(self.scrub.findings(self.cycle), (('alpha', 'ok'),))

    def test_checkpoint_crash_recovery_and_readers(self):
        blocks = {0: os.urandom(BLOCK), 15: os.urandom(BLOCK)}
        expected = compose(self.alpha, blocks)
        next_sha = sha(expected)

        old = self.scrub.open_object('alpha')
        self.assertEqual(old.read(0, BLOCK), self.alpha[:BLOCK])

        context = multiprocessing.get_context('fork')
        ready = str(self.root / 'ready')
        stop = str(self.root / 'stop')
        writer = context.Process(target=_hold_publish,
                                 args=(self.objects, self.database, 'alpha',
                                       sha(self.alpha), next_sha, blocks, ready, stop))
        writer.start()
        try:
            deadline = time.monotonic() + 10
            while not Path(ready).exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(Path(ready).exists())
            # Another process can read the old version while the writer waits.
            with Scrubber(self.objects, self.database).open_object('alpha') as fresh:
                self.assertEqual(fresh.read(0, BLOCK), self.alpha[:BLOCK])
                self.assertEqual(fresh.read(BLOCK, BLOCK), self.alpha[BLOCK:2 * BLOCK])
                self.assertEqual(fresh.read(15 * BLOCK, BLOCK), self.alpha[15 * BLOCK:])
            self.assertEqual(old.read(15 * BLOCK, BLOCK), self.alpha[15 * BLOCK:])
            self.assertEqual(self.scrub.findings(self.cycle), (('alpha', 'ok'),))
            os.kill(writer.pid, signal.SIGKILL)
            writer.join(10)
            self.assertEqual(writer.exitcode, -signal.SIGKILL)
        finally:
            Path(stop).touch()
            if writer.is_alive():
                writer.terminate()
                writer.join(10)

        reopened = Scrubber(self.objects, self.database)
        self.assertEqual(reopened.findings(self.cycle), (('alpha', 'ok'),))
        with reopened.open_object('alpha') as fresh:
            self.assertEqual(fresh.read(0, BLOCK), self.alpha[:BLOCK])
        self.assertEqual(old.read(15 * BLOCK, BLOCK), self.alpha[15 * BLOCK:])

        self.assertTrue(reopened.publish_patch('alpha', sha(self.alpha), next_sha, blocks))
        self.assertEqual(old.read(0, BLOCK), self.alpha[:BLOCK])
        self.assertEqual(old.read(15 * BLOCK, BLOCK), self.alpha[15 * BLOCK:])
        with reopened.open_object('alpha') as fresh:
            collected = b''.join(fresh.read(offset, BLOCK)
                                 for offset in range(0, len(expected), BLOCK))
        self.assertEqual(collected, expected)
        self.assertEqual(sha(collected), next_sha)
        old.close()

        original = len(self.alpha) + len(self.beta)
        extra = sum(p.stat().st_size for p in self.objects.iterdir() if p.is_file()) - original
        self.assertLessEqual(extra, 512 * 1024)
        self.assertGreater(extra, 0)

        self.assertEqual(reopened.step(1), (False, (('alpha', 'ok'),)))
        self.assertEqual(reopened.step(1), (True, (('beta', 'ok'),)))
        self.assertEqual(reopened.findings(self.cycle), (('alpha', 'ok'), ('beta', 'ok')))
        self.assertFalse(reopened.publish_patch('alpha', sha(self.alpha), next_sha, blocks))
        self.assertEqual(reopened.findings(self.cycle), (('alpha', 'ok'), ('beta', 'ok')))

    def test_open_handle_blocks_the_next_patch(self):
        blocks = {0: os.urandom(BLOCK), 15: os.urandom(BLOCK)}
        expected = compose(self.alpha, blocks)
        next_sha = sha(expected)
        old = self.scrub.open_object('alpha')
        self.assertEqual(old.read(15 * BLOCK, BLOCK), self.alpha[15 * BLOCK:])
        self.assertTrue(self.scrub.publish_patch('alpha', sha(self.alpha), next_sha, blocks))
        self.assertEqual(old.read(0, BLOCK), self.alpha[:BLOCK])
        self.assertEqual(self.scrub.step(1), (False, (('alpha', 'ok'),)))
        with self.assertRaises(PatchBusy):
            self.scrub.publish_patch('alpha', next_sha, sha(b'z'), {0: os.urandom(BLOCK)})
        self.assertEqual(self.scrub.findings(self.cycle), (('alpha', 'ok'),))
        old.close()
        zeroed = bytearray(expected)
        zeroed[:BLOCK] = b'\0' * BLOCK
        self.assertTrue(self.scrub.publish_patch('alpha', next_sha, sha(bytes(zeroed)),
                                                 {0: b'\0' * BLOCK}))
        self.assertEqual(self.scrub.findings(self.cycle), ())

    def test_checkpoint_hook_error_propagates_and_allows_retry(self):
        blocks = {0: os.urandom(BLOCK), 15: os.urandom(BLOCK)}
        expected = compose(self.alpha, blocks)
        next_sha = sha(expected)

        class HookError(Exception):
            pass

        def explode():
            raise HookError('boom')

        with self.assertRaises(HookError):
            self.scrub.publish_patch('alpha', sha(self.alpha), next_sha, blocks,
                                     checkpoint=explode)
        self.assertEqual((self.objects / 'alpha').read_bytes(), self.alpha)
        self.assertEqual(self.scrub.findings(self.cycle), (('alpha', 'ok'),))
        self.assertTrue(self.scrub.publish_patch('alpha', sha(self.alpha), next_sha, blocks))
        with self.scrub.open_object('alpha') as handle:
            got = b''.join(handle.read(offset, BLOCK)
                           for offset in range(0, len(expected), BLOCK))
        self.assertEqual(got, expected)

    def test_replay_is_false_even_with_a_pending_old_handle(self):
        blocks = {0: os.urandom(BLOCK), 15: os.urandom(BLOCK)}
        expected = compose(self.alpha, blocks)
        next_sha = sha(expected)
        handle = self.scrub.open_object('alpha')
        self.assertTrue(self.scrub.publish_patch('alpha', sha(self.alpha), next_sha, blocks))
        self.assertEqual(self.scrub.findings(self.cycle), ())
        # Both the pending old handle and the replay leave the state alone.
        self.assertFalse(self.scrub.publish_patch('alpha', sha(self.alpha), next_sha, blocks))
        self.assertEqual(self.scrub.findings(self.cycle), ())
        self.assertEqual(self.scrub.step(1), (False, (('alpha', 'ok'),)))
        self.assertFalse(self.scrub.publish_patch('alpha', sha(self.alpha), next_sha, blocks))
        self.assertEqual(self.scrub.findings(self.cycle), (('alpha', 'ok'),))
        handle.close()

    def test_open_object_range_validation(self):
        with self.scrub.open_object('alpha') as handle:
            self.assertEqual(handle.read(len(self.alpha), 1), b'')
            self.assertEqual(handle.read(len(self.alpha) - 1, 10), self.alpha[-1:])
            self.assertEqual(handle.read(0, 0), b'')
            for offset, length in ((-1, 1), (0, -1), (0, 65537), (True, 1), (0, True)):
                with self.assertRaises(ValueError):
                    handle.read(offset, length)
        with self.assertRaises(FileNotFoundError):
            self.scrub.open_object('gamma')
        with self.assertRaises(ValueError):
            self.scrub.open_object('bad name')


if __name__ == '__main__':
    unittest.main()
