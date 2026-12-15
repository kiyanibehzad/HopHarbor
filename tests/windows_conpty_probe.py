"""Check the packaged ConPTY client's standard handles before starting any SSH session."""
import ctypes
from ctypes import wintypes
import os
import shutil
import sys
import threading


def check_handles():
    import msvcrt

    mode = wintypes.DWORD()
    get_mode = ctypes.WinDLL('kernel32').GetConsoleMode
    get_mode.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    failed = 0
    for fd in (0, 1, 2):
        try:
            handle = msvcrt.get_osfhandle(fd)
        except OSError:
            handle = None
        if not get_mode(handle, ctypes.byref(mode)):
            failed |= 1 << fd
    return 40 + failed if failed else 0


def probe():
    # The embedded interpreter's _pth imports Console from the extracted ZIP.
    from windows_conpty import Console

    console = Console([sys.executable, '-B', __file__, '--child'], {'SystemRoot': os.environ['SystemRoot']})
    with console.output, open(os.devnull, 'wb') as sink:
        reader = threading.Thread(target=shutil.copyfileobj, args=(console.output, sink))
        reader.start()
        try:
            return console.process.wait(8)
        finally:
            try:
                console.close()
            finally:
                reader.join()


if __name__ == '__main__':
    sys.exit(check_handles() if sys.argv[1:] == ['--child'] else probe())
