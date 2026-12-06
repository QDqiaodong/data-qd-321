import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory

from scrub import Scrubber


def exercise(root):
    for name, body in [('alpha', b'expected'), ('beta', b'wrong')]:
        (root / name).write_bytes(body)
    expected = hashlib.sha256(b'expected').hexdigest()
    scrubber = Scrubber(root, root / 'state.db')
    cycle = scrubber.begin(dict.fromkeys(('alpha', 'beta', 'gamma'), expected))
    assert scrubber.step(1) == (False, (('alpha', 'ok'),))
    scrubber = Scrubber(root, root / 'state.db')
    assert scrubber.step(2) == (True, (('beta', 'damaged'), ('gamma', 'missing')))
    return scrubber.findings(cycle)


EXPECTED = (('alpha', 'ok'), ('beta', 'damaged'), ('gamma', 'missing'))
if __name__ == '__main__':
    with TemporaryDirectory() as temp:
        assert exercise(Path(temp)) == EXPECTED
        print('reopened=true alpha=ok beta=damaged gamma=missing')
