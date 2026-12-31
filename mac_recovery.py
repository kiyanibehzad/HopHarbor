"""macOS forwarding recovery. SSH verifies the peers and the proxy never resolves traffic."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import ctypes
from dataclasses import dataclass
import ipaddress
import socket
import subprocess
import threading
import time


def probe_ssh(path, timeout, owner=None):
    """Check the existing SSH connection without commands, DNS, or remote TCP."""
    base = ['/usr/bin/ssh', '-F', '/dev/null', '-S', str(path), '-o', 'BatchMode=yes',
            '-o', 'ProxyCommand=/usr/bin/false', '-o', 'ControlMaster=no']
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}
    try:
        local = subprocess.run([*base, '-O', 'check', '127.0.0.1'],
                               stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=.7)
        if local.returncode or (owner is not None and f'(pid={owner})'.encode() not in local.stderr):
            return None
        # /dev/null cannot accept a Unix socket connection. A mux refusal from
        # the peer proves an authenticated round trip without contacting a
        # remote service. With the false ProxyCommand, no fallback can connect.
        result = subprocess.run([*base, '-W', '/dev/null', '127.0.0.1'],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, env=env, timeout=timeout)
        if any(marker in result.stderr.lower() for marker in (
                b'stdio forward request failed: session open refused by peer',
                b'stdio forwarding request failed: session open refused by peer')):
            return True
    except subprocess.TimeoutExpired as error:
        return False if '-W' in error.cmd else None
    except OSError:
        pass
    return None


class Reachability:
    """Route hints from SystemConfiguration, without DNS or TCP traffic."""
    def __init__(self):
        self.sc = ctypes.CDLL('/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration')
        self.cf = ctypes.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')
        self.sc.SCNetworkReachabilityCreateWithAddress.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.sc.SCNetworkReachabilityCreateWithAddress.restype = ctypes.c_void_p
        self.sc.SCNetworkReachabilityGetFlags.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        self.sc.SCNetworkReachabilityGetFlags.restype = ctypes.c_bool
        self.cf.CFRelease.argtypes = [ctypes.c_void_p]
        self.cf.CFRelease.restype = None
        self.sc.SCDynamicStoreCopyValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.sc.SCDynamicStoreCopyValue.restype = ctypes.c_void_p
        self.cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        self.cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        self.cf.CFDictionaryGetValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.cf.CFDictionaryGetValue.restype = ctypes.c_void_p
        self.cf.CFStringGetCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32]
        self.cf.CFStringGetCString.restype = ctypes.c_bool
        self.cf.CFGetTypeID.argtypes = [ctypes.c_void_p]
        self.cf.CFGetTypeID.restype = ctypes.c_ulong
        for function in (self.cf.CFStringGetTypeID, self.cf.CFDictionaryGetTypeID):
            function.argtypes = []
            function.restype = ctypes.c_ulong

    def network_stamp(self):
        # Compare default service, interface and router without DNS, opening
        # a socket, or logging the addresses.
        encoding = 0x08000100  # kCFStringEncodingUTF8
        parts = []
        for family in (b'IPv4', b'IPv6'):
            key = self.cf.CFStringCreateWithCString(None, b'State:/Network/Global/' + family, encoding)
            if not key:
                continue
            snapshot = self.sc.SCDynamicStoreCopyValue(None, key)
            self.cf.CFRelease(key)
            if not snapshot:
                continue
            try:
                if self.cf.CFGetTypeID(snapshot) != self.cf.CFDictionaryGetTypeID():
                    continue
                for name in (b'PrimaryService', b'PrimaryInterface', b'Router'):
                    key = self.cf.CFStringCreateWithCString(None, name, encoding)
                    if not key:
                        continue
                    try:
                        entry = self.cf.CFDictionaryGetValue(snapshot, key)
                        value = ctypes.create_string_buffer(128)
                        if (entry and self.cf.CFGetTypeID(entry) == self.cf.CFStringGetTypeID()
                                and self.cf.CFStringGetCString(entry, value, len(value), encoding)):
                            parts.append((family, name, value.value))
                    finally:
                        self.cf.CFRelease(key)
            finally:
                self.cf.CFRelease(snapshot)
        return tuple(parts)

    def address(self, ip):
        if ip.version == 4:
            address = bytes((16, socket.AF_INET)) + b'\0' * 2 + ip.packed + b'\0' * 8
        else:
            address = bytes((28, socket.AF_INET6)) + b'\0' * 6 + ip.packed + b'\0' * 4
        ref = self.sc.SCNetworkReachabilityCreateWithAddress(None, ctypes.create_string_buffer(address))
        if not ref:
            return None
        try:
            flags = ctypes.c_uint32()
            if self.sc.SCNetworkReachabilityGetFlags(ref, ctypes.byref(flags)):
                reachable, connection_required = 1 << 1, 1 << 2
                return bool(flags.value & reachable) and not bool(flags.value & connection_required)
        finally:
            self.cf.CFRelease(ref)

    def __call__(self, host):
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            # With a hostname we only inspect the default routes. OpenSSH still
            # performs resolution using precisely its previous network settings.
            answers = [self.address(ipaddress.ip_address(x)) for x in ('0.0.0.0', '::')]
            return None if all(x is None for x in answers) else any(answers)
        return True if ip.is_loopback else self.address(ip)


class DisplayWake:
    """Read all online displays, including an external display in clamshell mode."""
    def __init__(self):
        cg = ctypes.CDLL('/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics')
        self.list = cg.CGGetOnlineDisplayList
        self.list.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
                             ctypes.POINTER(ctypes.c_uint32)]
        self.list.restype = ctypes.c_int32
        self.asleep = cg.CGDisplayIsAsleep
        self.asleep.argtypes = [ctypes.c_uint32]
        self.asleep.restype = ctypes.c_uint32

    def __call__(self):
        displays = (ctypes.c_uint32 * 16)()
        count = ctypes.c_uint32()
        if self.list(len(displays), displays, ctypes.byref(count)) != 0 or not count.value:
            return None
        awake = any(not self.asleep(display) for display in displays[:count.value])
        return None if not awake and count.value >= len(displays) else awake


class Recovery:
    def __init__(self, route=None, clock=time.monotonic, displays=None, network_stamp=None, notify=None):
        if route is None:
            try:
                route = Reachability()
            except (AttributeError, OSError):
                route = lambda _: None
        if displays is None:
            try:
                displays = DisplayWake()
            except (AttributeError, OSError):
                displays = lambda: None
        self.route, self.clock, self.displays = route, clock, displays
        self.network_stamp = network_stamp or getattr(route, 'network_stamp', lambda: None)
        self.notify = notify
        self.network_state = None
        self.network_sample_at = float('-inf')
        self.network_changed_at = float('-inf')
        self.routes = {}
        self.next_attempt = {}
        self.last_wake = float('-inf')
        self.pending_wake = None
        self.route_resumed = {}
        self.probes = ThreadPoolExecutor(max_workers=12, thread_name_prefix='ssh-wake-proof')

    def wake(self):
        if self.pending_wake is None:
            self.pending_wake = self.clock()

    def promote_wake(self, network_demand=False):
        if self.pending_wake is None:
            return False
        now = self.clock()
        if now - self.last_wake < 2:
            return False
        if (not network_demand and now - self.pending_wake < 75
                and self.displays() is False):
            return False
        self.pending_wake = None
        self.last_wake = now
        return True

    def path(self, host):
        now = self.clock()
        checked, ready, changed = self.routes.get(host, (float('-inf'), None, now))
        if now - checked >= .35:
            result = self.route(host)
            if ready is False and result is not False:
                self.route_resumed[host] = now
            changed = now if result != ready else changed
            checked, ready = now, result
            self.routes[host] = checked, ready, changed
        return ready is not False and (ready is None or now - changed >= .3), changed

    def check_network(self):
        now = self.clock()
        if now - self.network_sample_at < .35:
            return False
        self.network_sample_at = now
        state = self.network_stamp()
        changed = state is not None and self.network_state is not None and state != self.network_state
        if state is not None:
            self.network_state = state
        if changed:
            self.network_changed_at = now
            self.routes.clear()
        return changed

    def admit(self, child, host):
        now = self.clock()
        ready, changed = self.path(host)
        if not ready:
            child.route_waiting = True
            return False
        if getattr(child, 'route_waiting', False):
            child.route_waiting = False
            child.next_start = min(child.next_start, now)
        changed = max(changed, self.network_changed_at)
        if changed > child.last_start and child.failures and now - changed < 2:
            child.next_start = min(child.next_start, now)
        if now < max(child.next_start, self.next_attempt.get(host, 0)):
            return False
        self.next_attempt[host] = now + .18
        return True

    def submit_proof(self, child, horizon, timeout, first_result):
        process = child.proc
        future = self.probes.submit(probe_ssh, child.mac_socket, timeout, process.pid)
        if self.notify:
            future.add_done_callback(lambda _: self.notify())
        child.wake_proof = process, horizon, future, first_result

    def transport_ready(self, child, host, require_proof=False):
        available, _ = self.path(host)
        horizon = max(self.last_wake, self.network_changed_at, self.route_resumed.get(host, float('-inf')))
        if not available:
            return False
        socket_ready = not require_proof or child.mac_socket.is_socket()
        if child.last_start >= horizon and socket_ready:
            return True  # Successful post-transition SSH authentication.
        proc = child.proc
        previous = getattr(child, 'wake_proof', None)
        if previous and previous[0] is proc:
            _, epoch, future, first = previous
            if not future.done():
                return False
            if epoch == horizon:
                result = future.result() if socket_ready else None
                if result is True or (result is None and not require_proof):
                    child.mac_proof_uncertain = False
                    return True
                if first == 'initial':
                    self.submit_proof(child, horizon, 5, result)
                    return False
                if first is False and result is False:
                    child.stop(timeout=.25)
                    child.next_start = 0
                    return False
                # Keep a possibly healthy process (and its established
                # streams), but do not publish an unverified queue member.
                child.mac_proof_uncertain = True
                since = getattr(child, 'wake_retry_after', 0)
                if not since:
                    child.wake_retry_after = self.clock() + 4
                elif self.clock() >= since:
                    child.wake_retry_after = 0
                    self.submit_proof(child, horizon, 3, 'initial')
                return False
        child.wake_retry_after = 0
        child.mac_proof_uncertain = False
        self.submit_proof(child, horizon, 3, 'initial')
        return False


def queue_eligible(tunnel):
    # Fixed HTTP CONNECT carries bytes unchanged. Opaque custom TCP and
    # unspecialized SOCKS (which may be another authenticated protocol) bypass.
    return tunnel['kind'] == 'http' or (
        tunnel['kind'], tunnel.get('probe_type')
    ) in {('socks', 'socks'), ('local', 'http')}


@dataclass(frozen=True)
class Backend:
    port: int
    child: object
    process: object

    def alive(self):
        return self.child.proc is self.process and self.process.poll() is None


class ProxyQueue:
    """Select a verified SSH member for each new GOST upstream stream."""

    def __init__(self, port, pending=192, wait=18, max_active=512, on_failure=None, budget=None):
        self.pending_limit, self.wait, self.max_active = pending, wait, max_active
        self.pending, self.cursor = 0, 0
        self.rejected, self.expired = 0, 0
        self.backends = ()
        self.cooldown = {}
        self.streams = {}
        self.on_failure = on_failure
        self.budget = budget
        self.last_demand = float('-inf')
        self.tasks = set()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self.listener.bind(('127.0.0.1', port))
            self.listener.listen(min(pending * 2, 256))
            self.listener.setblocking(False)
            self.port = self.listener.getsockname()[1]
            self.loop = asyncio.new_event_loop()
            self.loop.run_until_complete(self.start())
        except BaseException:
            self.listener.close()
            if hasattr(self, 'loop'):
                self.loop.close()
            raise
        self.thread = threading.Thread(target=self.loop.run_forever, name='mac-proxy-queue', daemon=True)
        self.thread.start()

    async def start(self):
        self.changed = asyncio.Event()
        self.release = asyncio.Lock()
        self.next_release = 0
        self.server = await asyncio.start_server(self.accept, sock=self.listener, limit=8192)

    @property
    def available(self):
        return any(member.alive() for member in self.backends)

    def set_backends(self, members):
        members = tuple(members)
        if members != self.backends:
            self.backends = members
            self.loop.call_soon_threadsafe(self.membership_changed)

    def membership_changed(self):
        self.cooldown = {member.port: entry for member in self.backends
                         if (entry := self.cooldown.get(member.port)) and entry[0] is member.process}
        self.changed.set()

    def reserve(self):
        if self.pending >= self.pending_limit:
            self.rejected += 1
            return False
        self.pending += 1
        return True

    def candidates(self):
        now = self.loop.time()
        return [member for member in self.backends if member.alive()
                and not ((entry := self.cooldown.get(member.port)) and entry[0] is member.process and entry[1] > now)]

    def using(self, port):
        return bool(self.streams.get(port))

    async def dial(self, deadline, queued):
        try:
            while (left := deadline - self.loop.time()) > 0:
                members = self.candidates()
                if (not members or self.pending) and not queued:
                    if not self.reserve():
                        return None
                    queued = True
                if not members:
                    self.changed.clear()
                    try:
                        await asyncio.wait_for(self.changed.wait(), min(left, .2 if self.backends else left))
                    except asyncio.TimeoutError:
                        pass
                    continue
                if queued:
                    async with self.release:
                        now = self.loop.time()
                        if self.next_release >= deadline or now >= deadline:
                            self.expired += 1
                            return None
                        await asyncio.sleep(max(0, self.next_release - now))
                        self.next_release = self.loop.time() + .016
                    members = self.candidates()
                    if not members:
                        continue
                member = members[self.cursor % len(members)]
                self.cursor += 1
                try:
                    remote = await asyncio.wait_for(
                        asyncio.open_connection('127.0.0.1', member.port, limit=8192),
                        min(.35, max(.001, deadline - self.loop.time())))
                except (OSError, asyncio.TimeoutError):
                    # No client bytes have been written. Quarantine this member
                    # briefly so other waiters do not repeat the failed dial.
                    entry = self.cooldown.get(member.port)
                    if not entry or entry[0] is not member.process or entry[1] <= self.loop.time():
                        self.cooldown[member.port] = member.process, self.loop.time() + .5
                        if self.on_failure:
                            self.on_failure(member.port)
                    continue
                # A wake, route change or child exit may have invalidated the
                # selection while the local socket connect was in flight.
                if member in self.backends and member.alive() and self.loop.time() < deadline:
                    self.streams[member.port] = self.streams.get(member.port, 0) + 1
                    return remote[0], remote[1], member.port
                remote[1].close()
        finally:
            if queued:
                self.pending -= 1
        self.expired += 1
        return None

    async def copy(self, reader, writer):
        while (data := await reader.read(32768)):
            self.last_demand = time.monotonic()
            writer.write(data)
            await writer.drain()
        writer.write_eof()

    async def accept(self, reader, writer):
        if len(self.tasks) >= self.max_active or (self.budget and not self.budget.acquire(blocking=False)):
            self.rejected += 1
            writer.close()
            return
        task = asyncio.current_task()
        self.tasks.add(task)
        upstream, pipes = None, []
        reserved = False
        try:
            if not self.available:
                if not self.reserve():
                    return
                reserved = True
            deadline = self.loop.time() + self.wait
            # GOST's eligible upstream protocols are client-first. An empty
            # probe or a client that leaves before sending data needs no SSH.
            first = await asyncio.wait_for(reader.read(1), self.wait)
            if not first:
                return
            self.last_demand = time.monotonic()
            queued, reserved = reserved, False
            upstream = await self.dial(deadline, queued)
            if upstream is None:
                return
            remote_reader, remote_writer, member_port = upstream
            remote_writer.write(first)
            pipes = [asyncio.create_task(self.copy(reader, remote_writer)),
                     asyncio.create_task(self.copy(remote_reader, writer))]
            await asyncio.gather(*pipes)
        except (OSError, asyncio.TimeoutError):
            return
        finally:
            if reserved:
                self.pending -= 1
            for pipe in pipes:
                pipe.cancel()
            writer.close()
            if upstream is not None:
                upstream[1].close()
                active = self.streams[member_port] - 1
                if active:
                    self.streams[member_port] = active
                else:
                    self.streams.pop(member_port, None)
            try:
                await asyncio.gather(*pipes, return_exceptions=True)
            finally:
                self.tasks.discard(task)
                if self.budget:
                    self.budget.release()

    async def shutdown(self):
        self.server.close()
        await self.server.wait_closed()
        tasks = tuple(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    def close(self):
        if self.loop.is_closed():
            return
        asyncio.run_coroutine_threadsafe(self.shutdown(), self.loop).result(timeout=2)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=2)
        self.loop.close()
