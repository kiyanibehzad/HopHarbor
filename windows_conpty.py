"""Windows pseudoconsole with an independently owned kill-on-close SSH process tree."""
import ctypes
from contextlib import ExitStack
import os
from pathlib import Path
import subprocess

import windows_platform as native


class Coord(ctypes.Structure):
    _fields_ = [('x', ctypes.c_short), ('y', ctypes.c_short)]


class Console:
    def __init__(self, argv, env, cols=80, rows=24):
        import msvcrt

        api = native._api()
        kernel = api.k
        self.api = api
        self.console = native.HANDLE()
        self.process = None
        self.input = self.output = None
        kernel.CreatePseudoConsole.argtypes = [Coord, native.HANDLE, native.HANDLE, native.DWORD,
                                               ctypes.POINTER(native.HANDLE)]
        kernel.CreatePseudoConsole.restype = ctypes.c_int32
        kernel.ResizePseudoConsole.argtypes = [native.HANDLE, Coord]
        kernel.ResizePseudoConsole.restype = ctypes.c_int32
        kernel.ClosePseudoConsole.argtypes = [native.HANDLE]
        kernel.ClosePseudoConsole.restype = None
        with ExitStack() as failed, ExitStack() as temporary:
            def pipe():
                read, write = native.HANDLE(), native.HANDLE()
                api.check(kernel.CreatePipe(ctypes.byref(read), ctypes.byref(write), None, 0), 'Console pipe')
                return read, write

            def file_handle(handle, mode):
                try:
                    fd = msvcrt.open_osfhandle(handle.value, os.O_BINARY | (os.O_WRONLY if mode == 'wb' else os.O_RDONLY))
                except BaseException:
                    kernel.CloseHandle(handle)
                    raise
                stream = os.fdopen(fd, mode, buffering=0)
                failed.callback(stream.close)
                return stream

            input_read, input_write = pipe()
            temporary.callback(kernel.CloseHandle, input_read)
            self.input = file_handle(input_write, 'wb')
            output_read, output_write = pipe()
            temporary.callback(kernel.CloseHandle, output_write)
            self.output = file_handle(output_read, 'rb')
            if kernel.CreatePseudoConsole(Coord(cols, rows), input_read, output_write, 0, ctypes.byref(self.console)) < 0:
                raise OSError('Console creation failed.')
            failed.callback(kernel.ClosePseudoConsole, self.console)
            job = kernel.CreateJobObjectW(None, None)
            api.check(job, 'Console job')
            failed.callback(kernel.CloseHandle, job)
            limits = native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            limits.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
            api.check(kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)), 'Console lifetime')
            # Assign the Job atomically at process creation, including if the UI exits at startup.
            needed = native.SIZE_T()
            kernel.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(needed))
            if not 0 < needed.value < 65536:
                raise OSError('Invalid console attributes.')
            attrs = ctypes.create_string_buffer(needed.value)
            api.check(kernel.InitializeProcThreadAttributeList(attrs, 2, 0, ctypes.byref(needed)), 'Console attributes')
            temporary.callback(kernel.DeleteProcThreadAttributeList, attrs)
            api.check(kernel.UpdateProcThreadAttribute(attrs, 0, 0x00020016, self.console,
                      ctypes.sizeof(native.HANDLE), None, None), 'Bind console')
            jobs = (native.HANDLE * 1)(job)
            api.check(kernel.UpdateProcThreadAttribute(attrs, 0, 0x0002000D, jobs,
                      ctypes.sizeof(jobs), None, None), 'Bind console job')
            startup = native.STARTUPINFOEXW()
            startup.StartupInfo.cb = ctypes.sizeof(startup)
            # With redirected parent streams, Windows can duplicate the worker's JSON
            # pipes into ssh.exe even with bInheritHandles=False. Explicit NULL standard
            # handles let ConPTY supply all three when the console client attaches.
            startup.StartupInfo.dwFlags = subprocess.STARTF_USESTDHANDLES
            startup.lpAttributeList = ctypes.cast(attrs, native.LPVOID)
            info = native.PROCESS_INFORMATION()
            command = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
            environment = ctypes.create_unicode_buffer(native._environment_block(env))
            api.check(kernel.CreateProcessW(argv[0], command, None, None, False, 0x00080000 | 0x00000400,
                      environment, str(Path(argv[0]).parent), ctypes.byref(startup), ctypes.byref(info)), 'Console client')
            temporary.callback(kernel.CloseHandle, info.hThread)
            self.process = native.OwnedProcess(argv, info, job, None)
            failed.pop_all()

    def resize(self, cols, rows):
        if type(cols) is int and type(rows) is int and 2 <= cols <= 512 and 2 <= rows <= 300:
            if self.api.k.ResizePseudoConsole(self.console, Coord(cols, rows)) < 0:
                raise OSError('Console resize failed.')

    def close(self):
        # The reader remains active through ClosePseudoConsole's final frame.
        try:
            self.process.terminate_group()
            self.process.wait(5)
        finally:
            self.process.close()
            self.api.k.ClosePseudoConsole(self.console)
            self.input.close()
