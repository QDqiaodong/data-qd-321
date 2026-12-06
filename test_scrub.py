import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from demo import EXPECTED, exercise
from scrub import Scrubber


class ScrubberTests(unittest.TestCase):
    def test_resume_keeps_results_for_damaged_and_missing_objects(self):
        with TemporaryDirectory() as temp:
            self.assertEqual(exercise(Path(temp)), EXPECTED)

    def test_in_progress_manifest_cannot_be_replaced(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            scrub = Scrubber(root, root / 'state.db')
            digest = hashlib.sha256(b'').hexdigest()
            first = scrub.begin({'a': digest})
            with self.assertRaises(ValueError):
                scrub.begin({'b': digest})
            self.assertEqual(scrub.step(1), (True, (('a', 'missing'),)))
            second = scrub.begin({'b': digest})
            (root / 'b').touch()
            self.assertEqual(scrub.step(1), (True, (('b', 'ok'),)))
            self.assertEqual(scrub.findings(first), (('a', 'missing'),))
            self.assertEqual(scrub.findings(second), (('b', 'ok'),))
