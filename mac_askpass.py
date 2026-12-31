"""Retain the installed helper's Keychain identity and safely relay its one answer."""
import os
import resource
import signal
import subprocess


MAX_ANSWER = 8193


def relay(helper, prompts, output=1):
    # Keep a reader for the unchanged Swift helper until it has exited, even
    # if OpenSSH already closed its own pipe. Never inherit its stderr.
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        with subprocess.Popen([str(helper), 'askpass', *prompts], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
            try:
                answer, _ = child.communicate(timeout=9)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate()
                return 1
            if (child.returncode or not 1 < len(answer) <= MAX_ANSWER or answer[-1:] != b'\n'
                    or any(c in answer[:-1] for c in (0, 10, 13))):
                return 1
            remaining = memoryview(answer)
            while remaining:
                written = os.write(output, remaining)
                if written <= 0:
                    return 1
                remaining = remaining[written:]
            return 0
    except OSError:
        return 1
