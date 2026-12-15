"""Native test worker for deterministic delayed failure after a pre-authentication banner."""
import base64
import json
from pathlib import Path
import sys
import time


def send(kind, **fields):
    print(json.dumps(dict(type=kind, **fields), separators=(',', ':')), flush=True)


def output(text):
    send('output', data=base64.b64encode((text + '\r\n').encode()).decode())


def main():
    data = Path(sys.argv[1])
    if sys.argv[3:] != ['synthetic', '--loopback-only'] or not (data / 'test-only').is_file():
        raise RuntimeError('This worker is limited to the synthetic test bundle')
    original = data / 'original'
    if original.exists():
        output('UNAUTHENTICATED_BANNER')
        (data / 'banner-seen').touch()
        time.sleep(1.8)
        send('exit', code=255)
        return
    original.touch()
    send('authenticated')
    output('ORIGINAL_SCROLLBACK')
    for row in sys.stdin:
        request = json.loads(row)
        if request['action'] != 'input':
            continue
        command = base64.b64decode(request['data'], validate=True)
        if command != b'proof':
            raise AssertionError('Unexpected synthetic input')
        output('ORIGINAL_ACCEPTED_INPUT')


if __name__ == '__main__':
    main()
