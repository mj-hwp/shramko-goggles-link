"""Deploy the Eyepiece receiver to a rooted DJI Goggles 3 and stream the PC screen.

Assumes ADB root is already enabled (see goggles_usb.enable()). Ports toolya's
natartos install flow (grom-labs/toolya cli/src/natartos.rs, selinux.rs, AGPL-3.0):
SELinux permissive via devmem, remount /vendor rw, push loader + mods + bridge,
enable mods, inject the loader into dji_glasses, start the bridge, adb forward.

Then runs ../eyepiece-pc/eyepiece_pc.py so the monitor appears in the goggles.

Verified live 2026-11-28 on DJI Goggles 3 fw 01.00.1400: ~100 fps, head tracking.
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
# In the dev tree, put the orchestrator and sender dirs on sys.path so the
# imports below (and in-process eyepiece_pc) resolve. Frozen builds find these
# as bundled top-level modules regardless of sys.path.
for _p in (str(HERE), str(REPO / 'eyepiece-pc')):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from _paths import resource_path, bundled_exe  # noqa: E402
import notices

DIST = Path(resource_path('goggles-mods/dist'))
SENDER = REPO / 'eyepiece-pc' / 'eyepiece_pc.py'  # dev reference; frozen calls run() in-process

# Physical address of the kernel's selinux_state per firmware build; the enforcing byte is at +1.
# 01.00.1400: verified live 2026-11-28/29 (table address and the structural search agree).
KNOWN_BUILDS = {'01.00.1400': 0x17b6648}
# Second address of the toolya table (core/src/contract.rs, toolya 0.0.1): neither its git log nor
# ours names the build it belongs to. Table, unverified: it is reported, never written.
UNVERIFIED_ADDRS = [0x17e6888]
# 4 bytes at selinux_state read as a 32-bit word: disabled=0, enforcing=1/0, checkreqprot=0, initialized=1.
SELINUX_ENFORCING = 0x01000100
SELINUX_PERMISSIVE = 0x01000000
# What this process did to SELinux; the watchdog's restore file and the stop's check use it (only the
# watchdog writes enforcing, round 5). 'blocked' is set after a read-back mismatch: from then on this
# process never writes /dev/mem again.
# selinux_wrote: this session owes the restore to enforcing (it wrote permissive, or found the goggles
# already permissive at a checked address). unrestorable: permissive at start, address not checkable.
SESSION = {'selinux_addr': None, 'selinux_wrote': False, 'blocked': False, 'receiver_started': False,
           'unrestorable': False}
EP_PORT = 42420
MODS = ['hook_overlay.so', 'hook_menu.so', 'mod_zuim_eyepiece.so']
BRIDGE_REMOTE = '/vendor/natartos/apps/eyepiece/eyepiece_bridge'


NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
# No mDNS discovery: without it adb opens no network socket, so Windows Firewall has nothing to ask about.
ADB_ENV = dict(os.environ, ADB_MDNS='0')


def wanted_bus_name():
    """Bus name chosen with --goggles <name as --selfcheck prints it> (env SHRAMKO_GOGGLES), or None.

    It is a bus name, not an adb serial: the serial inside it ('Goggles3-753XN9N702FSPF') is not
    what adb reports (987654321ABCDEF, shared with the Integra; G8 run 3, train-1-t1e)."""
    return os.environ.get('SHRAMKO_GOGGLES', '').strip() or None


PNP_LIST = os.name == 'nt'      # winpnp lists the USB bus only on Windows
NAME_NOT_CHECKED = ('Note: --goggles {want} cannot be checked against the USB devices on this system; the one '
                    'DJI Goggles 3 found over adb is used (two would be refused).')
_NAME_UNCHECKED_SAID = set()


def _could_be_goggles3(dev):
    """A bus device that may be a Goggles 3: named one, or a 'goggles' name PnP cannot classify."""
    return dev['verdict'] == 'zv902' or (dev['verdict'] == 'unknown' and dev['kind'] == 'goggles')


def find_adb(explicit=None):
    for c in [explicit, os.environ.get('SHRAMKO_ADB'), bundled_exe('adb.exe'),
              r'C:\dev\_tools\platform-tools\adb.exe', 'adb']:
        if not c:
            continue
        try:
            subprocess.run([c, 'version'], capture_output=True, check=True, env=ADB_ENV, creationflags=NO_WINDOW)
            return c
        except (OSError, subprocess.CalledProcessError):
            continue
    raise SystemExit('adb not found; set SHRAMKO_ADB or install platform-tools')


class Adb:
    """adb pinned to the goggles, so a phone with USB debugging on the same PC does not confuse it."""

    def __init__(self, adb, serial=None):
        self.adb = adb
        self.serial = serial
        self.transport = None       # adb transport id: the Goggles 3 and the Integra share one serial (D9)

    def _target(self):
        if self.transport:
            return ['-t', self.transport]
        return ['-s', self.serial] if self.serial else []

    def _run(self, args, timeout=60, targeted=True):
        cmd = [self.adb] + (self._target() if targeted else []) + list(args)
        try:
            return subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace',
                                  timeout=timeout, env=ADB_ENV, creationflags=NO_WINDOW)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(cmd, 124, '', 'adb timed out after %d s' % timeout)

    def shell(self, cmd, check=False, timeout=60):
        r = self._run(['shell', cmd], timeout=timeout)
        if check and r.returncode:
            raise RuntimeError('adb shell failed: %s\n%s' % (cmd, r.stderr))
        return (r.stdout or '') + (r.stderr or '')

    def push(self, local, remote):
        # local must be a native Windows path; remote stays literal
        r = self._run(['push', str(local), remote], timeout=120)
        if r.returncode:
            raise RuntimeError('push %s -> %s failed: %s' % (local, remote, r.stderr))

    def forward(self, port):
        r = self._run(['forward', 'tcp:%d' % port, 'tcp:%d' % port])
        if r.returncode:
            raise RuntimeError('adb forward failed: %s' % (r.stderr or r.stdout))

    def devices(self):
        """[(serial, state, description)] as adb sees them now."""
        out = self._run(['devices', '-l'], timeout=30, targeted=False).stdout or ''
        rows = []
        for ln in out.splitlines()[1:]:
            parts = ln.split()
            if len(parts) >= 2:
                rows.append((parts[0], parts[1], ' '.join(parts[2:])))
        return rows

    def product_of(self, serial, transport=None):
        """ro.product.device of one adb device (read-only getprop), '' if it does not answer. Asked by
        transport id when adb lists one: a serial two devices share reaches neither (adb: more than
        one device) or the wrong one."""
        target = ['-t', transport] if transport else ['-s', serial]
        r = self._run([*target, 'shell', 'getprop ro.product.device'], timeout=10, targeted=False)
        return (r.stdout or '').strip() if r.returncode == 0 else ''

    @staticmethod
    def _transport_of(desc):
        m = re.search(r'\btransport_id:(\d+)', desc or '')
        return m.group(1) if m else None

    def find_goggles(self):
        """Serial of the Goggles 3 in service mode, or None. Remembers it for the next commands.

        Device-safety rule 2: a serial is taken only if `getprop ro.product.device` is exactly
        e3t_zv902; names in `adb devices -l` and running processes are never a reason (an Integra
        or Goggles 2 in ADB mode answers to 'dji' too). Two Goggles 3 raise
        device_profiles.TwoGoggles. With --goggles <bus name> (SHRAMKO_GOGGLES) see
        _tie_to_bus_name. The USB serial is NOT a way to tell devices apart: the Goggles 3 and the
        Integra report the same serial (G8, train-1-fix D9), so the device is pinned by its adb
        transport id from then on. What was seen stays in self.seen for the waiting message."""
        g3 = []
        self.seen = {'adb': [], 'bus': None, 'want': wanted_bus_name()}
        for s, st, d in self.devices():
            t = self._transport_of(d)
            product = self.product_of(s, t) if st == 'device' else ''
            self.seen['adb'].append((s, st, product))
            if product == GOGGLES3_PRODUCT:
                g3.append((s, t))
        if self.seen['want'] and g3:
            g3 = self._tie_to_bus_name(self.seen['want'], g3)
        if len(g3) > 1:
            import device_profiles
            raise device_profiles.TwoGoggles(f'Goggles3-{s}' for s, _t in g3)
        self.serial, self.transport = g3[0] if g3 else (None, None)
        return self.serial

    def _tie_to_bus_name(self, want, g3):
        """The adb Goggles 3 that is the USB device named `want`, as a list: [] or [(serial, transport)].

        No property readable over adb is proven to carry the serial of the bus name, and the adb
        serial is shared (987654321ABCDEF on a Goggles 3 and an Integra alike), so the tie is by
        exclusion: taken only when exactly one adb device says e3t_zv902, exactly one bus device
        carries the wanted name (matched as winpnp.pick_device does), that one is in ADB mode, and
        no other bus device that could be a Goggles 3 is in ADB mode. Anything ambiguous raises
        device_profiles.TwoGoggles (never a guess); a named device not in ADB mode gives []."""
        import device_profiles
        import winpnp
        if not PNP_LIST:
            # no PnP list here: only the single-zv902 rule holds; two are refused below as before.
            # The name cannot be checked: say so once (adversary review), do not ignore it silently.
            if want not in _NAME_UNCHECKED_SAID:
                _NAME_UNCHECKED_SAID.add(want)
                print(NAME_NOT_CHECKED.format(want=want), flush=True)
            return g3
        devs = [d for d in winpnp.dji_devices() if d['kind'] != 'other']
        in_adb = [d for d in devs if winpnp.mode(d['nodes']) == 'adb']
        self.seen['bus'] = [(d['bus_name'] or d['instance_id'], winpnp.mode(d['nodes'])) for d in devs]
        named = [d for d in devs if winpnp._chosen(d, want, None)]
        rivals = [d for d in in_adb if _could_be_goggles3(d)]
        if len(g3) > 1 or len(named) > 1 or len(rivals) > 1:
            names = [d['bus_name'] or d['instance_id'] for d in (rivals if len(rivals) > 1 else named)]
            raise device_profiles.TwoGoggles(names or [f'Goggles3-{s}' for s, _t in g3])
        return g3 if len(named) == 1 and rivals == named else []

    def online(self):
        return bool(self.find_goggles())

    def exec_out(self, cmd, timeout=120):
        """Raw bytes of a shell command's output (adb exec-out does no line-ending translation)."""
        full = [self.adb] + self._target() + ['exec-out', cmd]
        try:
            return subprocess.run(full, capture_output=True, timeout=timeout, env=ADB_ENV,
                                  creationflags=NO_WINDOW).stdout or b''
        except subprocess.TimeoutExpired:
            return b''

    def kill_server(self):
        self._run(['kill-server'], timeout=20, targeted=False)


def _selinux_is_permissive(adb):
    out = adb.shell('getenforce 2>/dev/null; cat /sys/fs/selinux/enforce 2>/dev/null')
    return 'permissive' in out.lower() or out.strip().endswith('0')


def find_selinux_state(adb):
    """Physical address of the kernel's selinux_state, found by its shape. None unless exactly one fits."""
    found = selinux_candidates(adb)
    return found[0] if len(found) == 1 else None


def selinux_candidates(adb, enforcing=1):
    """Every physical address that has the shape of the kernel's selinux_state (list, maybe empty).

    For firmware not in KNOWN_BUILDS. Read-only: the kernel data area named in
    /proc/iomem is copied out and searched for the one place that looks like
        bool disabled=0, enforcing, checkreqprot, initialized=1, policycap[...], (padding), *avc, *ss
    with two distinct kernel pointers; `enforcing` is the byte expected there (0 when the goggles
    are already permissive: the adopt path of D3). On fw 01.00.1400 this finds 0x17b6648 and nothing else
    (checked 2026-11-29), the same address the table has.
    """
    import re
    import struct
    m = re.search(r'([0-9a-fA-F]+)-([0-9a-fA-F]+)\s*:\s*Kernel data', adb.shell('cat /proc/iomem'))
    if m:
        start = int(m.group(1), 16) & ~0xFFF
        end = (int(m.group(2), 16) + 0x1000) & ~0xFFF
    else:
        # While SELinux is still enforcing /proc/iomem is not readable (seen live 2026-11-29), so
        # take the low memory where this chip's kernel image sits. The read may stop early at a
        # reserved area; what was read before that is still searched.
        start, end = 0x00080000, 0x02000000
    if not 0 < end - start <= (64 << 20) or start == 0:
        return []
    data = adb.exec_out('busybox dd if=/dev/mem bs=4096 skip=%d count=%d 2>/dev/null'
                        % (start // 4096, (end - start) // 4096))
    if len(data) < (4 << 20):
        return []

    def kernel_pointer(v):
        return (v >> 48) == 0xFFFF and (v & 7) == 0 and v < 0xFFFFFFFFFFFFF000

    found = []
    for off in range(0, len(data) - 64, 4):
        b = data[off:off + 4]
        if b[0] != 0 or b[1] != enforcing or b[2] not in (0, 1) or b[3] != 1:      # initialized=1
            continue
        for ncap in range(4, 13):
            if any(c not in (0, 1) for c in data[off + 4:off + 4 + ncap]):
                break
            p = (off + 4 + ncap + 7) & ~7
            if any(data[off + 4 + ncap:p]):
                continue
            avc, ss = struct.unpack_from('<QQ', data, p)
            if kernel_pointer(avc) and kernel_pointer(ss) and avc != ss:
                found.append(start + off)
                break
    return found


class SelinuxWriteMismatch(Exception):
    """The one /dev/mem write did not read back. Not a RuntimeError: callers must not retry."""


def firmware_of(adb):
    """Firmware version like '01.00.1400' from getprop, or None. Read-only.

    Which property carries it on the Goggles 3 is not verified live (no live runs in lanes): any
    property whose name has 'version' and whose value looks like NN.NN.NNNN is taken.
    """
    import re
    for ln in adb.shell('getprop 2>/dev/null', timeout=20).splitlines():
        m = re.match(r'\s*\[([^\]]*)\]:\s*\[([^\]]*)\]', ln)
        if m and 'version' in m.group(1) and re.fullmatch(r'\d{2}\.\d{2}\.\d{4}', m.group(2).strip()):
            return m.group(2).strip()
    return None


def _devmem_read(adb, addr, width):
    """Value read by busybox devmem at a physical address (width 8 or 32), or None. Read-only."""
    out = adb.shell(f'busybox devmem 0x{addr:X} {width} 2>/dev/null').strip()
    try:
        return int(out.split()[-1], 16)
    except (IndexError, ValueError):
        return None


def _report_line(rep):
    return ', '.join(f'{k}={v}' for k, v in rep.items() if v is not None)


def _hex(v, width=0):
    return 'unreadable' if v is None else f'0x{v:0{width}X}'


def _refuse(rep, log, why):
    log(f'      SELinux not touched: {why}')
    log('SELinux report (nothing written): ' + _report_line(rep))


def scan_report(adb, log=print):
    """Read-only SELinux report for volunteers (--scan-report): never writes. Returns the dict."""
    fw = firmware_of(adb)
    found = selinux_candidates(adb)
    rep = {'firmware': fw or 'unknown', 'table': _hex(KNOWN_BUILDS[fw]) if fw in KNOWN_BUILDS else 'none',
           'matches': len(found), 'candidates': ' '.join(_hex(a) for a in found) or 'none'}
    for a in sorted(set(found) | set(KNOWN_BUILDS.values()) | set(UNVERIFIED_ADDRS)):
        rep['read_' + _hex(a)] = _hex(_devmem_read(adb, a, 32), 8)
    log('SELinux scan report (read-only): ' + _report_line(rep))
    return rep


def _selinux_address(adb, log, firmware=None, enforcing=1):
    """(address, report) of selinux_state by rule 4: KNOWN_BUILDS for this firmware, else exactly one
    structural match. (None, report) after a logged refusal. Read-only."""
    fw = firmware if firmware is not None else firmware_of(adb)
    rep = {'firmware': fw or 'unknown', 'source': None, 'matches': None, 'address': None, 'read': None}
    addr = None if os.environ.get('SHRAMKO_SELINUX_SCAN') else KNOWN_BUILDS.get(fw)
    if addr is not None:
        rep['source'] = 'table'
    else:
        found = selinux_candidates(adb, enforcing)
        rep['source'], rep['matches'] = 'search', len(found)
        rep['candidates'] = ' '.join(_hex(a) for a in found)
        if len(found) != 1:
            _refuse(rep, log, f'the search found {len(found)} places that look like the SELinux state, '
                    'need exactly one')
            return None, rep
        addr = found[0]
    rep['address'] = _hex(addr)
    return addr, rep


def _adopt_permissive(adb, log, firmware=None):
    """The goggles were already permissive when this session began. Record the address for
    restore_enforcing if it passes rule 4 and reads SELINUX_PERMISSIVE; else mark the session
    'unrestorable' so every way out prints RECOVERY. Read-only."""
    try:
        addr, rep = _selinux_address(adb, log, firmware, enforcing=0)
        word = None if addr is None else _devmem_read(adb, addr, 32)
    except Exception as e:  # noqa: BLE001 - the run goes on; the end says what to do
        addr, word, rep = None, None, {'error': str(e)}
    if addr is not None and word == SELINUX_PERMISSIVE:
        SESSION['selinux_addr'], SESSION['selinux_wrote'] = addr, True
        log(f'      SELinux was already permissive (an earlier run did not finish); state at {_hex(addr)} '
            'is set back to enforcing when this run ends')
        return True
    SESSION['unrestorable'] = True
    rep['read'] = _hex(word, 8)
    log('SELinux report (already permissive, nothing written): ' + _report_line(rep))
    return False


_ON_OWED = []       # deploy puts write_restore here while it runs (the watchdog gets the restore at once)


def _owed():
    for hook in list(_ON_OWED):
        hook()


def selinux_permissive(adb, wait_s=30.0, log=print, firmware=None):
    """Clear selinux_state.enforcing through /dev/mem, then wait until the kernel sees it.

    The write goes through an uncached /dev/mem mapping while the kernel reads its own cached copy,
    so getenforce can still say Enforcing right after a successful write. Seen live 2026-11-29 on a
    freshly booted Goggles 3: the old one-shot check failed although the byte was already 0, and the
    goggles reported Permissive minutes later. So: check first, write once, then poll, touching a
    few MB of memory between polls so the stale cache line gets evicted.

    Device-safety rule 4: the address comes from KNOWN_BUILDS for this firmware, else the structural
    search must give exactly one match (SHRAMKO_SELINUX_SCAN=1 forces the search). In both cases the
    4 bytes at the address are read right before the write and must be SELINUX_ENFORCING (or
    SELINUX_PERMISSIVE: then nothing is written); else refuse with zero writes. Then exactly one
    single-byte write and a read-back. A read-back mismatch raises SelinuxWriteMismatch and blocks
    every later write in this process. Every refusal logs a read-only report (_refuse).
    _owed() runs as soon as this session owes the restore (deploy hands it to the watchdog at once).
    """
    if _selinux_is_permissive(adb):
        # Left so by an earlier run that never reached its stop (killed, cable pulled). The stock
        # state is enforcing, so this session takes over the restore (D3), but only at an address
        # that passes the same checks as a write; otherwise the end of the run prints RECOVERY.
        if not SESSION['selinux_wrote'] and not SESSION['blocked']:
            if _adopt_permissive(adb, log, firmware):
                _owed()
        return True
    if SESSION['blocked']:
        raise SelinuxWriteMismatch('an earlier SELinux write in this session did not read back; '
                                   'no further writes. Power the goggles off and on.')
    addr, rep = _selinux_address(adb, log, firmware)
    if addr is None:
        return False
    word = _devmem_read(adb, addr, 32)
    rep['read'] = _hex(word, 8)
    if word == SELINUX_PERMISSIVE:
        # getenforce said Enforcing above, so these bytes are not the live state: never record the
        # address for a restore write (review of the fix round)
        _refuse(rep, log, 'the bytes at the SELinux address say permissive but the kernel says enforcing')
        return False
    elif word != SELINUX_ENFORCING:
        _refuse(rep, log, 'the bytes at the SELinux address are not the expected ones')
        return False
    else:
        log(f'      SELinux state at {_hex(addr)} ({rep["source"]}, firmware {rep["firmware"]}): one byte write')
        # Owed from just before the write (round-2 review 3): a close or a pulled cable during the write or
        # its read-back still finds the session active and the restore file in place. Early is harmless:
        # every restore (PC and watchdog) reads the 4 bytes first and writes only on the permissive value.
        SESSION['selinux_addr'], SESSION['selinux_wrote'] = addr, True
        _owed()
        adb.shell(f'busybox devmem {_hex(addr + 1)} 8 0x00')
        back = _devmem_read(adb, addr + 1, 8)
        if back != 0:
            SESSION['blocked'] = True
            _owed()                     # blocked: the restore file goes away (no write after a mismatch)
            try:                        # remembered on the goggles until they restart (round 5, rule B)
                adb.shell(f'echo blocked > {WD_STATE}')
            except Exception:  # noqa: BLE001 - the in-memory flag still blocks this session
                pass
            rep['read_back'] = _hex(back, 2)
            log('SELinux report (read-back mismatch): ' + _report_line(rep))
            log(notices.RECOVERY or 'Power the goggles off and on.')
            raise SelinuxWriteMismatch(f'the SELinux byte did not read back as 0 after the write '
                                       f'({rep["read_back"]}); no second write is made')
    t0 = time.time()
    while time.time() - t0 < wait_s:
        if _selinux_is_permissive(adb):
            log('      permissive after %.1f s' % (time.time() - t0))
            return True
        adb.shell('busybox dd if=/dev/zero of=/dev/null bs=4M count=8 2>/dev/null')
        time.sleep(0.5)
    return False


VENDOR = '/vendor'
GOGGLES3_PRODUCT = 'e3t_zv902'
VENDOR_SPARE_KB = 1024      # free space kept on /vendor above the payload
PAYLOAD = ['natartos_loader.so', *MODS, 'eyepiece_bridge', 'inject.sh', 'natartos_watchdog.sh']
VENDOR_PAYLOAD = [n for n in PAYLOAD if n != 'natartos_watchdog.sh']     # the watchdog goes to /data/local/tmp


class VendorRefused(SystemExit):
    """/vendor must not be made writable (verity, wrong model, no space). Nothing was written."""


def _vendor_mount(mount_out):
    """(device, options) of the /vendor line of `mount` output, or None.

    Accepts the toolbox/busybox form `DEV on /vendor type FS (OPTS)` and the /proc/mounts form
    `DEV /vendor FS OPTS 0 0`."""
    for line in mount_out.splitlines():
        t = line.split()
        if len(t) >= 6 and t[1] == 'on' and t[2] == VENDOR:
            return t[0], t[5].strip('()')
        if len(t) >= 4 and t[1] == VENDOR:
            return t[0], t[3]
    return None


def _is_dm(dev):
    return dev.startswith(('/dev/block/dm-', '/dev/block/mapper/', '/dev/dm-'))


def _vendor_free_kb(df_out):
    """Available KB of /vendor from `df -k /vendor` output, or None if it cannot be parsed."""
    t = df_out.split()
    if VENDOR not in t:
        return None
    i = len(t) - 1 - t[::-1].index(VENDOR)     # last token: the 'Mounted on' column of the data row
    if i < 2:
        return None
    try:
        return int(t[i - 2])                    # ... Available Use% /vendor
    except ValueError:
        return None


def payload_kb():
    """Size of everything deploy pushes to /vendor, in KB (rounded up)."""
    return sum(-(-(DIST / n).stat().st_size // 1024) for n in PAYLOAD)


def model_gate(adb):
    """Device-safety rule 2 on the adb path: the first device command of deploy, uninstall and the stop
    hook. Read-only `getprop ro.product.device`; anything but e3t_zv902 raises VendorRefused."""
    product = adb.shell('getprop ro.product.device').strip()
    if product != GOGGLES3_PRODUCT:
        raise VendorRefused(f'these goggles report ro.product.device={product or "(empty)"}, '
                            f'only {GOGGLES3_PRODUCT} (Goggles 3) is supported; nothing was changed')
    return product


def vendor_gate(adb, need_kb, log=print):
    """Device-safety rule 5: refuse before `remount,rw /vendor` unless all of these hold:
    /vendor is not a device-mapper (dm-verity) device, the goggles report ro.product.device
    e3t_zv902 (Goggles 3), and with need_kb > 0 at least need_kb + 1 MB is free on /vendor.
    need_kb=0 (uninstall) skips the space check. Raises VendorRefused; returns the free KB."""
    m = _vendor_mount(adb.shell('mount'))
    if m is None:
        raise VendorRefused('/vendor not found in the mount table; nothing was changed')
    dev, opts = m
    if _is_dm(dev):
        raise VendorRefused(f'/vendor is a verified (dm) device {dev}; nothing was changed')
    product = adb.shell('getprop ro.product.device').strip()
    if product != GOGGLES3_PRODUCT:
        raise VendorRefused(f'these goggles report ro.product.device={product or "(empty)"}, '
                            f'only {GOGGLES3_PRODUCT} (Goggles 3) is supported; nothing was changed')
    free = _vendor_free_kb(adb.shell(f'df -k {VENDOR}'))
    if need_kb > 0:
        if free is None:
            raise VendorRefused('free space on /vendor not readable; nothing was changed')
        if free < need_kb + VENDOR_SPARE_KB:
            raise VendorRefused(f'/vendor has {free} KB free, {need_kb + VENDOR_SPARE_KB} KB needed; '
                                'nothing was changed')
    log(f'      /vendor gate ok: {dev} ({opts}), {product}, free {free} KB')
    return free


VENDOR_RW_WARNING = ('WARNING: /vendor on the goggles could not be made read-only again; it stays writable '
                     'until the goggles are powered off. Power them off and on before flying.')


def vendor_readonly(adb, log=print, warn=None):
    """After the writes: remount /vendor ro and confirm it with `mount`. Returns True if ro.
    Not confirmed (also when adb fails, e.g. cable pulled): the warning goes to `warn` (the console,
    rule 5) as well as to `log`; never raises (it runs in a finally)."""
    try:
        adb.shell(f'mount -o remount,ro {VENDOR}')
        m = _vendor_mount(adb.shell('mount'))
    except Exception:  # noqa: BLE001 - reported below, must not hide the original error
        m = None
    if m and 'ro' in m[1].split(','):
        log('      /vendor is read-only again')
        return True
    log('      ' + VENDOR_RW_WARNING)
    if warn is not None and warn is not log:
        warn(VENDOR_RW_WARNING)
    return False


OUR_DIRS = ['/vendor/natartos', '/vendor/natartos/mods', '/vendor/natartos/enabled',
            '/vendor/natartos/apps', '/vendor/natartos/apps/eyepiece']
REMOTE = {'natartos_loader.so': '/vendor/natartos/natartos_loader.so',
          **{m: '/vendor/natartos/mods/' + m for m in MODS},
          'eyepiece_bridge': BRIDGE_REMOTE,
          'inject.sh': '/vendor/natartos/inject.sh',
          # the watchdog runs from /data/local/tmp: started before the /vendor pushes, a copy in /vendor would
          # be replaced under it and its open deleted file keeps remount,ro from working (live 01.12 23:02)
          'natartos_watchdog.sh': '/data/local/tmp/natartos_watchdog.sh'}


class DistTampered(SystemExit):
    """A local receiver file does not match SHA256SUMS.txt. Nothing was pushed."""


class PushMismatch(SystemExit):
    """A pushed file has the wrong hash on the goggles. It was not moved into place."""


def _sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 16), b''):
            h.update(block)
    return h.hexdigest()


def verify_dist(names=PAYLOAD, dist=None):
    """Check every file to push against goggles-mods/dist/SHA256SUMS.txt (idea from the IIIEBA fork).
    Returns {name: sha256}; raises DistTampered on a missing entry, missing file or wrong hash."""
    dist = Path(dist or DIST)
    try:
        text = (dist / 'SHA256SUMS.txt').read_text(encoding='utf-8')
    except OSError as e:
        raise DistTampered(f'receiver files: SHA256SUMS.txt not readable ({e}); nothing was pushed') from e
    sums = {}
    for line in text.splitlines():
        t = line.split()
        if len(t) == 2:
            sums[t[1].lstrip('*')] = t[0].lower()
    for n in names:
        if n not in sums:
            raise DistTampered(f'receiver file {n} is not listed in SHA256SUMS.txt; nothing was pushed')
        if not (dist / n).is_file():
            raise DistTampered(f'receiver file {n} is missing; nothing was pushed')
        if _sha256(dist / n) != sums[n]:
            raise DistTampered(f'receiver file {n} does not match SHA256SUMS.txt (damaged or changed); '
                               'nothing was pushed')
    return {n: sums[n] for n in names}


def _remote_sha(adb, path):
    t = adb.shell(f'sha256sum {path} 2>/dev/null').split()
    return t[0].lower() if t else ''


def push_verified(adb, name, remote, want, log=print):
    """Device-safety rule 6: skip if the goggles already have this hash; else push to <remote>.tmp,
    check `sha256sum` on the goggles, then `mv` into place. Mismatch: remove the .tmp, no mv."""
    if _remote_sha(adb, remote) == want:
        log(f'      {name}: already on the goggles, unchanged')
        return False
    tmp = remote + '.tmp'
    adb.push(DIST / name, tmp)
    got = _remote_sha(adb, tmp)
    if got != want:
        adb.shell(f'rm -f {tmp}')
        raise PushMismatch(f'{name} arrived damaged on the goggles (sha256 {got or "not readable"}); '
                           'the old file was left in place')
    adb.shell(f'mv -f {tmp} {remote}')
    return True


def deploy(adb, log=print, warn=None):
    """Install and start the receiver. Order of device commands: read-only model and /vendor checks
    (rules 2 and 5), end the old watchdog and start this session's one (adversary review: the goggles
    are guarded before anything changes), then the one SELinux write (the restore file for the watchdog
    is written at once), then remount,rw. Any failure or Ctrl+C after the SELinux write undoes it
    through stop_receiver (the watchdog does the stop, the PC checks it; stage 7)."""
    sums = verify_dist()
    model_gate(adb)
    need = payload_kb()
    vendor_gate(adb, need, log=log)
    take_guard(adb, sums['natartos_watchdog.sh'], log=log, warn=warn)
    try:
        log('[1/6] SELinux permissive...')
        ok = permissive_guarded(adb, log=log)     # False can follow a write whose effect never showed
        if not ok:
            raise SystemExit('this goggles firmware is not supported yet (its protection could not be '
                             'switched to permissive)')
        st = ui_state(adb)
        if st['loop'] or st['ours']:     # an earlier run's receiver: its mapped files would keep /vendor rw
            log('      an earlier receiver still runs; stopping it first')
            adb.shell('busybox pkill -9 eyepiece_bridge 2>/dev/null')
            restore_stock_ui(adb, log=log, warn=warn)
        log('[2/6] remount /vendor rw + dirs...')
        adb.shell('mount -o remount,rw /vendor')
        try:
            adb.shell(f'mkdir -p {" ".join(OUR_DIRS)} /data/local/tmp; chmod 755 {" ".join(OUR_DIRS)}; '
                      'chmod 777 /data/local/tmp')
            log('[3/6] push loader + mods + bridge + inject (verified)...')
            for name in VENDOR_PAYLOAD:
                push_verified(adb, name, REMOTE[name], sums[name], log=log)
            adb.shell('chmod 644 /vendor/natartos/natartos_loader.so /vendor/natartos/mods/*.so; '
                      f'chmod 755 {BRIDGE_REMOTE} /vendor/natartos/inject.sh')
            log('[4/6] enable mods...')
            adb.shell('for m in %s; do touch /vendor/natartos/enabled/$m; done; sync' % ' '.join(MODS))
        finally:
            vendor_readonly(adb, log=log, warn=warn)
    except BaseException:
        stop_receiver(adb, log=log, warn=warn)   # nothing injected yet: the watchdog sets enforcing back
        raise
    try:
        log('[5/6] inject loader into dji_glasses...')
        SESSION['receiver_started'] = True
        adb.shell('busybox pkill -9 eyepiece_bridge 2>/dev/null; '
                  'rm -f /data/local/tmp/natartos_inject.log /data/local/tmp/fb_stop /data/local/tmp/fb_override; '
                  'setsid sh /vendor/natartos/inject.sh </dev/null >/dev/null 2>&1 &')
        for _ in range(12):
            time.sleep(1)
            # cat inside a case, never tr on /proc (WD_STOP says why); the environment arrives glued
            env = adb.shell('for P in $(pidof dji_glasses); do case "$(cat /proc/$P/environ 2>/dev/null)" in '
                            '*LD_PRELOAD=*natartos_loader.so*) echo loader=$P;; esac; done')
            if 'loader=' in env:
                log('      dji_glasses up with loader')
                break
        else:
            raise SystemExit('dji_glasses did not come up with the loader')
        log('[6/6] start bridge + forward...')
        adb.shell('rm -f /data/local/tmp/eyepiece.lock /data/local/tmp/eyepiece.log; '
                  'setsid sh -c "exec %s -l /data/local/tmp/eyepiece.log" </dev/null >/dev/null 2>&1 &' % BRIDGE_REMOTE)
        time.sleep(3)
        listening = '0100007F:A5B4' in adb.shell('cat /proc/net/tcp')
        if not listening:
            raise SystemExit('bridge not listening on %d; see adb shell cat /data/local/tmp/eyepiece.log' % EP_PORT)
        adb.forward(EP_PORT)
    except BaseException:
        stop_receiver(adb, log=log, warn=warn)   # bridge, stock dji_glasses, enforcing; never raises
        raise
    log('      bridge listening on %d, port forwarded' % EP_PORT)


# Stage 7: stop and uninstall. inject.sh does `stop dji_glasses` (init service from
# /system/etc/init/dji_glasses.rc: `/system/bin/dji_glasses -g -f`, disabled, user root, started on
# dji.glasses_service=1) and runs the same binary with the same arguments in its own respawn loop with
# LD_PRELOAD of our loader. restore_stock_ui undoes exactly that: end the loop, end the dji_glasses that
# has our files mapped, `start dji_glasses` (the init service again, no LD_PRELOAD). Seen on the
# goggles 2026-12-01 (train-1-fix D4): while the injected dji_glasses runs it keeps the deleted loader
# mapped and `remount,ro /vendor` fails; the loop keeps natartos_inject.pid and the loader rewrites
# natartos.log (D5).
# Root ADB and service mode: duml.py knows only the enable packet (0x64, payload 01); no disable is
# documented, so both stay on until power-off (STAYS_ON is printed).
STAYS_ON = ('Root ADB and service mode stay on until the goggles are powered off; the PC driver is undone '
            'with --restore-usb. Files on the goggles are removed with --uninstall; the rest resets on '
            'power-off.')
TMP = '/data/local/tmp'
# Every file our receiver writes in /data/local/tmp (inject.sh, deploy, strings of the .so and the bridge).
# natartos_inject.pid is removed by restore_stock_ui once its inject loop is ended (it guards a second loop).
# eyepiece_fb.log: written by scripts/roundtrip_frame.py (receiver started with -O fb).
OUR_TMP_FILES = ['eyepiece.lock', 'eyepiece.log', 'eyepiece_fb.log', 'fb_shared', 'fb_stop', 'fb_override', 'fb_write.bin',
                 'natartos.log', 'natartos_inject.log', 'natartos_restart', 'screencap.bin', 'screencap.log',
                 'natartos_watchdog.pid', 'natartos_watchdog.log', 'natartos_watchdog.state',
                 'natartos_watchdog.restore', 'natartos_watchdog.stop', 'natartos_watchdog.alive',
                 'natartos_watchdog.sh', 'eyepiece-launcher.log']
# The experimental Mac launcher keeps unique session/cancellation records inside
# this one owned directory; uninstall never expands patterns in the shared tmp folder.
LAUNCHER_TMP_DIR = TMP + '/natartos_sgl'
# Dead-man watchdog (lane t1-d): goggles-mods/dist/natartos_watchdog.sh, started detached by deploy.
WD_REMOTE = TMP + '/natartos_watchdog.sh'
WD_STATE = TMP + '/natartos_watchdog.state'
WD_RESTORE = TMP + '/natartos_watchdog.restore'
WD_STOPF = TMP + '/natartos_watchdog.stop'
WD_STOP_REQUEST = f'touch {WD_STOPF}'
WD_ALIVEF = TMP + '/natartos_watchdog.alive'
# The PC's keep-alive (deadman.KeepAlive, every few seconds while a receiver of this session runs): resets
# the watchdog's idle and stall counters, so encoder probes and pauses without a client never trip it.
# Only while a watchdog runs (its pid file), so no file is left behind after the stop.
WD_ALIVE = f'[ -f {TMP}/natartos_watchdog.pid ] && touch {WD_ALIVEF}'
WD_FINISH_S = 30        # how long the clean stop waits for the watchdog to report 'done'
WD_REACT_S = 5          # a stop request still unanswered ('watching') after this: no living watchdog
# The [g] and [h] keep this command's own shell (and any other copy of this text) from matching itself.
# Never tr on /proc/<pid>/: toybox tr 0.7.6 on the goggles spins forever at ~94 % of a core when the
# process exits between the shell's open and tr's read (live gate 4, 2026-12-02). The command substitution
# of cat drops the NUL bytes, so `sh /data/local/tmp/natartos_watchdog.sh` arrives as one glued word; the
# pattern needs no separator: an argument ending in `sh` glued to our exact path, at the very end. A
# foreign `sh -c 'cat .../natartos_watchdog.sh'` has a space before the path and does not match.
# Glued is not yet checked on the goggles' sh, so `sh?/path` also accepts one separator character (the
# word before it must still end in `sh`, so `sh -c 'cat /path'` stays out).
# W also holds the watchdog's short-lived command-substitution forks (same cmdline); the wait goes on while
# ANY pid in W lives, so one exited fork does not cut an acting watchdog short.
WD_STOP = ('W=; for p in $(pidof sh); do [ "$p" != "$$" ] && case "$(cat /proc/$p/cmdline 2>/dev/null)" '
           f'in *sh{TMP}/natartos_watchdo[g].s[h]|*sh?{TMP}/natartos_watchdo[g].s[h]) W="$W $p";; esac; done; '
           'if [ -n "$W" ]; then i=0; while [ $i -lt 30 ] && [ "$(cat ' + WD_STATE + ' 2>/dev/null)" = acting ]; '
           'do a=; for w in $W; do kill -0 $w 2>/dev/null && a=1; done; [ -n "$a" ] || break; '
           'sleep 1; i=$((i+1)); done; kill -9 $W 2>/dev/null; fi; '
           f'rm -f {TMP}/natartos_watchdog.pid {WD_STOPF} {WD_RESTORE} {WD_ALIVEF}; echo watchdog_stopped')
# WD_STOP leaves the state file (round 5, rule B): a 'blocked' must outlive the session; take_guard reads it
# first and start_watchdog clears it.
INJECT_PID = TMP + '/natartos_inject.pid'
# Read-only: the init service state, our inject loops (the [t] keeps this command from matching its own
# shell) and every dji_glasses as 'ours' (our files mapped) or 'stock'.
# toybox grep finds nothing in /proc/<pid>/cmdline (seen live 2026-12-01), so a shell `case` reads it.
UI_STATE = ('echo svc=$(getprop init.svc.dji_glasses); for p in $(pidof sh); do [ "$p" != "$$" ] && '
            'case "$(cat /proc/$p/cmdline 2>/dev/null)" in *natartos/injec[t].sh*) echo loop=$p;; esac; done; '
            'for p in $(pidof dji_glasses); do grep -q natartos /proc/$p/maps 2>/dev/null && echo ours=$p '
            '|| echo stock=$p; done')


def _recovery(log, warn, text):
    line = text + ' ' + (notices.RECOVERY or 'Power the goggles off and on.')
    log(line)
    if warn is not None and warn is not log:
        warn(line)


def ui_state(adb):
    """{'svc': init.svc.dji_glasses, 'loop': [pid], 'ours': [pid], 'stock': [pid]}. Read-only."""
    st = {'svc': '', 'loop': [], 'ours': [], 'stock': []}
    for ln in adb.shell(UI_STATE).split():
        k, _, v = ln.partition('=')
        if k == 'svc':
            st['svc'] = v
        elif k in st and v.isdigit():
            st[k].append(v)
    return st


def _stock_ok(st):
    return st['svc'] == 'running' and st['stock'] and not st['ours'] and not st['loop']


# Rule E (defect E, live 02.12): under enforcing the PC's root shell (u:r:su:s0) cannot see processes of
# other domains, so pidof finds no dji_glasses at all once the goggles' protection is back; it saw them
# before only while the kernel's access cache still held decisions made while permissive. Then the PC
# takes the verdict of the watchdog, which made the same check while it could still see. These are the
# watchdog's own log lines (goggles-mods/dist/natartos_watchdog.sh); tests/test_blind_stop.py pins them.
WD_LOG = TMP + '/natartos_watchdog.log'
WD_MARK_START = 'watching (pid '
WD_MARK_ACT = 'acting: '
WD_MARK_STOCK_OK = 'the goggles run their own dji_glasses again'
WD_MARK_STOCK_BAD = "WARNING: the goggles' own dji_glasses did not come back"
WD_MARK_SEL_NONE = 'SELinux: no restore file'
WD_MARK_SEL_REPORT = 'SELinux report (nothing written)'
WD_LOG_TAIL = 200
BLIND_OK = ("      the goggles' watchdog confirmed that their own screen program runs again (this PC cannot "
            "see the goggles' processes once their protection is back on)")
BLIND_BAD = "The goggles' watchdog reports that their own screen program did not come back."
BLIND_UNKNOWN = ('The goggles report their screen service running; this PC could not check further. If the '
                 'goggles do not show their own screen, switch them off and on.')


def _nothing_visible(st):
    """Service running and no dji_glasses (ours or theirs) and no inject loop visible to the PC's shell."""
    return st['svc'] == 'running' and not st['stock'] and not st['ours'] and not st['loop']


def _shell_blind(adb):
    """True when the PC's shell cannot be trusted to see other processes: the goggles are enforcing
    (getenforce answers Enforcing) or getenforce itself is denied."""
    out = adb.shell('getenforce 2>&1', timeout=10).lower()
    return 'enforcing' in out or 'denied' in out


def watchdog_stock_verdict(adb):
    """The watchdog's own result of its LAST act: 'ok' (its own dji_glasses again), 'bad' (its WARNING)
    or None (no act of the latest watchdog in the log, or no result line after it). Read-only."""
    lines = adb.shell(f'tail -n {WD_LOG_TAIL} {WD_LOG} 2>/dev/null', timeout=10).splitlines()
    act = max((i for i, ln in enumerate(lines) if WD_MARK_ACT in ln), default=None)
    start = max((i for i, ln in enumerate(lines) if WD_MARK_START in ln), default=None)
    if act is None or (start is not None and start > act):
        return None
    tail = lines[act + 1:]
    # A WARNING counts only from an act made while the goggles were permissive. An act that found no
    # restore file, or a restore it would not write, ran under enforcing (this session never switched
    # SELinux: firmware not supported, write never took effect): its check was as blind as the PC's.
    blind_act = any(WD_MARK_SEL_NONE in ln or WD_MARK_SEL_REPORT in ln for ln in tail)
    for ln in tail:
        if WD_MARK_STOCK_BAD in ln:
            return None if blind_act else 'bad'
        if WD_MARK_STOCK_OK in ln:
            return 'ok'
    return None


def _blind_verdict(adb, log, warn):
    """Rule E: the stop when the PC's shell sees nothing and cannot see (enforcing). No wait."""
    adb.shell(f'rm -f {INJECT_PID}')
    v = watchdog_stock_verdict(adb)
    if v == 'ok':
        log(BLIND_OK)
        return True
    if v == 'bad':
        _recovery(log, warn, BLIND_BAD)
        return False
    log('      ' + BLIND_UNKNOWN)
    if warn is not None and warn is not log:
        warn(BLIND_UNKNOWN)
    return False


def restore_stock_ui(adb, log=print, warn=None):
    """Bring the goggles' own dji_glasses back without a reboot (see the Stage 7 note): kill -9 our
    inject loop (so it cannot respawn) and drop its pid file, end the dji_glasses that has our files
    mapped (TERM, then KILL after 5 s), `start dji_glasses`, then wait up to 10 s for the init service
    with a dji_glasses that maps nothing of ours. True when that is seen; else RECOVERY. Never raises.
    Rule E: when the first read shows the service running and no dji_glasses and no loop at all while
    the goggles are enforcing (or getenforce is denied), the PC's shell is blind: the watchdog's verdict
    decides at once (_blind_verdict), no wait."""
    try:
        st = ui_state(adb)
        if _stock_ok(st):
            adb.shell(f'rm -f {INJECT_PID}')
            return True
        if _nothing_visible(st) and _shell_blind(adb):
            return _blind_verdict(adb, log, warn)
        adb.shell((f'kill -9 {" ".join(st["loop"])} 2>/dev/null; ' if st['loop'] else '') + f'rm -f {INJECT_PID}')
        if st['ours']:
            adb.shell('kill ' + ' '.join(st['ours']))
            for _ in range(5):
                time.sleep(1)
                st = ui_state(adb)
                if not st['ours']:
                    break
            else:
                adb.shell('kill -9 ' + ' '.join(st['ours']))
                time.sleep(1)
        st = ui_state(adb)
        if st['svc'] != 'running':
            adb.shell('start dji_glasses')
        for _ in range(10):
            time.sleep(1)
            st = ui_state(adb)
            if _stock_ok(st):
                log("      the goggles run their own dji_glasses again (nothing of ours loaded)")
                return True
        _recovery(log, warn, f'The goggles did not bring their own screen program back (service '
                  f'{st["svc"] or "unknown"}, ours {len(st["ours"])}, theirs {len(st["stock"])}).')
    except Exception as e:  # noqa: BLE001 - runs in a finally
        _recovery(log, warn, f'Bringing the goggles\' own screen program back failed ({e}).')
    return False


class UninstallFailed(SystemExit):
    """--uninstall finished its commands but `ls` still shows some of our files."""


def restore_enforcing(adb, log=print, warn=None):
    """Check that SELinux is back to enforcing when this session owed it (it wrote permissive, or found
    the goggles already permissive at a checked address, D3). Read only (round-5 review, rule A: one
    restorer): every session that owes the restore started a watchdog first (take_guard), and only the
    watchdog writes enforcing. If the word at the recorded address still reads permissive (the watchdog
    is gone, ended before acting, did not finish in time, or its write did not read back) the session is
    blocked and the RECOVERY text goes to `log` and `warn` (the console); nothing is written. Returns False."""
    addr = SESSION['selinux_addr']
    if not SESSION['selinux_wrote'] or addr is None:
        if SESSION.get('unrestorable'):
            _recovery(log, warn, 'SELinux stays permissive: it was permissive when this run began and its '
                      'state could not be checked well enough to set it back.')
            return False
        log('      SELinux: this session did not change it; nothing written')
        return False
    if SESSION['blocked']:
        _recovery(log, warn, 'SELinux: an earlier write did not read back; nothing written.')
        return False
    word = _devmem_read(adb, addr, 32)
    if word == SELINUX_ENFORCING:
        # Set back already (the watchdog's stop). getenforce can lag behind the uncached write for a while
        # (see selinux_permissive): live 01.12 23:41 it still said Permissive and the console got a false RECOVERY.
        log(f'      SELinux state at {_hex(addr)} reads enforcing; nothing written')
        SESSION['selinux_wrote'] = False
        return False
    if word != SELINUX_PERMISSIVE:
        log(f'SELinux report (nothing written): address={_hex(addr)}, read={_hex(word, 8)}, '
            'expected the permissive value')
        if not _selinux_is_permissive(adb):
            SESSION['selinux_wrote'] = False      # enforcing already: nothing owed
            return False
        _recovery(log, warn, 'SELinux stays permissive: its state did not read as expected, so it was not touched.')
        return False
    SESSION['blocked'] = True
    log(f'SELinux report (nothing written): address={_hex(addr)} still reads permissive after the stop')
    _recovery(log, warn, 'SELinux: the watchdog on the goggles did not set it back; the PC writes nothing.')
    return False


def stop_watchdog(adb):
    """End the watchdog of an earlier or this session (deploy, quit, uninstall). If it is in the middle of
    its own stop ('acting'), wait up to 30 s for it to finish instead of cutting it off half way. Then drop
    its pid, stop request, restore and state files. Returns the shell output ('watchdog_stopped')."""
    return adb.shell(WD_STOP, timeout=60)


def write_restore(adb):
    """The restore file for the watchdog: the SELinux address this session checked and the 4 bytes the
    watchdog must read before its one write; removed when this session owes no restore (the watchdog
    then writes nothing). Called by deploy the moment the restore becomes owed."""
    addr = SESSION['selinux_addr']
    if SESSION['selinux_wrote'] and addr is not None and not SESSION['blocked']:
        adb.shell(f"echo '{_hex(addr)} {_hex(addr + 1)} {_hex(SELINUX_PERMISSIVE, 8)}' > {WD_RESTORE}")
    else:
        adb.shell(f'rm -f {WD_RESTORE}')


def start_watchdog(adb, log=print, warn=None):
    """Start the dead-man watchdog of this session (deploy, before its SELinux step) with the restore
    file as write_restore leaves it. True when the watchdog reports 'watching'; else a console warning
    (the stream still runs)."""
    write_restore(adb)
    adb.shell(f'rm -f {WD_STOPF} {WD_STATE} {WD_ALIVEF}; setsid sh {WD_REMOTE} </dev/null >/dev/null 2>&1 &')
    for _ in range(5):
        time.sleep(1)
        if adb.shell(f'cat {WD_STATE} 2>/dev/null').strip() == 'watching':
            log('      watchdog on the goggles is watching (they return to their own state by themselves '
                'if this PC goes away)')
            return True
    line = ('WARNING: the safety watchdog on the goggles did not start. If this window is closed or the '
            'cable is pulled, the goggles keep the receiver until they are powered off.')
    log('      ' + line)
    if warn is not None and warn is not log:
        warn(line)
    return False


def take_guard(adb, want_sha, log=print, warn=None):
    """Deploy and --uninstall, before their SELinux step: an earlier run's watchdog that still watches
    finishes its own stop first (it owes that run's restore; round-2 review: killing it first left nobody
    owing it), then it is ended and this session's watchdog is pushed (hash-checked) and started.
    Rule B (round 5; round 6: read only after the old watchdog is ended, so its own stop can no longer
    change the state, and before start_watchdog clears it; WD_STOP keeps the state file): 'blocked' (an
    SELinux write of an earlier session did not read back) with SELinux still permissive = the goggles were
    not restarted since: this session writes nothing and stops with the power-cycle text. 'blocked' with
    enforcing = restarted since; start_watchdog clears the stale value."""
    stop_by_watchdog(adb, log=log)
    stop_watchdog(adb)
    if adb.shell(f'cat {WD_STATE} 2>/dev/null', timeout=10).strip() == 'blocked':
        if _selinux_is_permissive(adb):
            SESSION['blocked'] = True
            raise SelinuxWriteMismatch('an earlier SELinux write on these goggles did not read back and they '
                                       'have not been restarted since; nothing was written')
        log('      an earlier SELinux write did not read back, but the goggles were restarted since')
    push_verified(adb, 'natartos_watchdog.sh', WD_REMOTE, want_sha, log=log)
    start_watchdog(adb, log=log, warn=warn)     # its first-client grace covers deploy; the PC keeps it alive


def permissive_guarded(adb, log=print):
    """Deploy and --uninstall, after take_guard: the SELinux step, its restore handed to the watchdog the
    moment it is owed, and again after the step (the restore file matches the session)."""
    _ON_OWED[:] = [lambda: write_restore(adb)]
    try:
        ok = selinux_permissive(adb, log=log)
    finally:
        _ON_OWED.clear()
    if SESSION['selinux_wrote']:
        write_restore(adb)
    return ok


def request_stop(adb, timeout=2.5):
    """The one short command the PC sends when its window is closed (orchestrator/deadman.py): the
    watchdog on the goggles does the stop at once. Raises on adb errors and timeouts."""
    return adb.shell(WD_STOP_REQUEST, timeout=timeout)


def keep_alive(adb, timeout=3.0):
    """The PC's keep-alive for the watchdog (deadman.KeepAlive). Raises on adb errors and timeouts."""
    return adb.shell(WD_ALIVE, timeout=timeout)


def stop_by_watchdog(adb, log=print, wait_s=WD_FINISH_S):
    """The clean stop through the watchdog: the stop request, then up to wait_s for it to report 'done'
    (receiver stopped, stock dji_glasses, /vendor ro, enforcing). The watchdog stays alive all the while,
    so a window closed or a cable pulled during the stop still ends in the stock state. False when no
    watchdog runs or it did not finish."""
    def wd_state():
        return adb.shell(f'cat {WD_STATE} 2>/dev/null', timeout=10).strip()
    if wd_state() not in ('watching', 'acting'):
        return False
    request_stop(adb, timeout=10)
    for i in range(int(wait_s)):
        time.sleep(1)
        st = wd_state()
        if st in ('done', 'blocked'):
            log('      the watchdog on the goggles stopped the receiver and set their own state back' if st == 'done'
                else '      the watchdog on the goggles stopped the receiver; its SELinux write did not read back')
            return True
        if st not in ('watching', 'acting') or (st == 'watching' and i >= WD_REACT_S):
            break       # a living watchdog is 'acting' within 1-2 s; 'watching' left by a power-off is stale
    log('      the watchdog on the goggles did not finish the stop; the PC goes on')
    return False


def stop_receiver(adb, log=print, restore_selinux=True, warn=None, stays_on=True):
    """Stop hook (contract 3): on a verified Goggles 3 only (model_gate first). The watchdog does the stop
    (stop_by_watchdog) while it still guards the goggles, whether or not it acted already on its own timer;
    then it is ended and the PC checks each part and does what is left: stop the bridge, the goggles' own
    dji_glasses (restore_stock_ui), and it reads SELinux (restore_enforcing: never a write; permissive
    still = blocked, RECOVERY).
    receiver_started goes False only after the stop, so a close during the stop still sends the request.
    Never raises (it runs in a finally). Safe to call more than once. Returns 'finished' when every step
    ran and no SELinux restore is still owed (--uninstall removes the watchdog's files only then), else
    'ended' when this stop already ended the watchdog (nobody restores: power cycle), else 'left' (it
    stopped before ending the watchdog, which keeps its files and acts on its own timers)."""
    finished = 'left'
    try:
        model_gate(adb)
        if restore_selinux:
            stop_by_watchdog(adb, log=log)
        stop_watchdog(adb)      # finished or not: from here no watchdog acts beside the PC's checks
        finished = 'ended'      # the watchdog did its stop and exited, or it was ended: nobody acts any more
        adb.shell('busybox pkill -9 eyepiece_bridge 2>/dev/null')
        log('      bridge stopped')
        restore_stock_ui(adb, log=log, warn=warn)
        if restore_selinux:     # one restorer, the watchdog (round 5, rule A): the PC only reads
            restore_enforcing(adb, log=log, warn=warn)
        SESSION['receiver_started'] = False
        if not (restore_selinux and SESSION['selinux_wrote']):
            finished = 'finished'
    except VendorRefused as e:
        SESSION['receiver_started'] = False      # not a Goggles 3: nothing of ours to stop there
        log(f'      receiver not stopped: {e}')
    except Exception as e:  # noqa: BLE001
        _recovery(log, warn, f'Stopping the receiver failed ({e}).')
    if restore_selinux and stays_on:     # the quit path; uninstall prints it once at its end
        log(STAYS_ON)
    return finished


def uninstall(adb, log=print):
    """--uninstall: model and /vendor checks (read-only), then the deploy guard (take_guard: an earlier
    watchdog finishes, this session's starts; permissive_guarded hands it the restore). Stop the bridge and
    bring the stock dji_glasses back (nothing of ours stays mapped, the loop and its pid file are gone),
    remove /vendor/natartos and our /data/local/tmp files except the watchdog's own, remount ro + check.
    Every way out (Ctrl+C included) ends through stop_receiver: the watchdog finishes (ro, enforcing when
    owed), the PC checks, the watchdog is ended. Only then its files go, and ls reads back.
    Order (round-2 review 2): the watchdog acts only on a stop request (sent by stop_receiver after the
    removal, or by the close handler as the process ends) or after 90 s with no keep-alive; the removal
    leaves its pid file in place, so it never exits or acts because of the rm."""
    sums = verify_dist(['natartos_watchdog.sh'])
    model_gate(adb)
    vendor_gate(adb, 0, log=log)
    if OUR_DIRS[0] != '/vendor/natartos' or LAUNCHER_TMP_DIR != '/data/local/tmp/natartos_sgl':
        # The recursive removals below are literal; refuse if their constants drifted.
        raise VendorRefused('internal check failed: unexpected receiver folder; nothing was removed')
    wd_files = [n for n in OUR_TMP_FILES if n.startswith('natartos_watchdog.')]
    take_guard(adb, sums['natartos_watchdog.sh'], log=log)
    stopped = 'left'
    try:
        if not permissive_guarded(adb, log=log):
            raise VendorRefused('the goggles protection could not be switched to permissive; nothing was removed')
        adb.shell('busybox pkill -9 eyepiece_bridge 2>/dev/null')
        restore_stock_ui(adb, log=log)
        adb.shell('mount -o remount,rw /vendor')
        try:
            adb.shell('rm -rf /vendor/natartos')
            adb.shell('rm -rf /data/local/tmp/natartos_sgl')
            adb.shell(f'cd {TMP} && rm -f {" ".join(n for n in OUR_TMP_FILES if n not in wd_files)}')
            adb.shell('sync')
        finally:
            vendor_readonly(adb, log=log)
    finally:
        stopped = stop_receiver(adb, log=log, stays_on=False)       # uninstall's log is the console already
    if stopped == 'left':
        # Round-3 review: the watchdog may still owe the SELinux restore; removing its pid file would make it
        # exit without acting. Its files stay, it acts on its own timers once this process is gone.
        _recovery(log, None, 'The receiver stop did not finish; the watchdog on the goggles was left to finish it.')
        raise UninstallFailed('the receiver stop did not finish; the watchdog files were left on the goggles')
    if stopped == 'ended':
        # Round-4 review: the watchdog was ended already, nobody restores SELinux: only the power cycle helps.
        _recovery(log, None, 'The receiver stop did not finish and no watchdog runs on the goggles any more.')
        raise UninstallFailed('the receiver stop did not finish; the goggles need a power cycle')
    adb.shell(f'cd {TMP} && rm -f {" ".join(wd_files)}')
    left = adb.shell('ls -d /vendor/natartos ' + LAUNCHER_TMP_DIR + ' ' +
                    ' '.join(f'{TMP}/{n}' for n in [*OUR_TMP_FILES, INJECT_PID[len(TMP) + 1:]])
                     + ' 2>/dev/null')
    left = [w for w in left.split() if w.startswith(('/vendor/natartos', TMP))]
    if left:
        raise UninstallFailed('some receiver files are still on the goggles: ' + ' '.join(left))
    log(notices.UNINSTALL_DONE or 'Receiver files removed from the goggles.')
    log(STAYS_ON)


# -- health read (contract 2) -------------------------------------------------------------------
# Thresholds. No live baseline was taken (lanes must not touch the goggles), so HEALTH_BASELINE_C is
# a conservative assumption, not a measurement: warn = baseline + 10 C, stop = baseline + 20 C or the
# lowest thermal trip point the goggles report, whichever is lower. G8 replaces it with a measured one.
HEALTH_BASELINE_C = 50.0
HEALTH_WARN_DELTA_C = 10.0
HEALTH_STOP_DELTA_C = 20.0
BATTERY_WARN_PCT = 15
BATTERY_STOP_PCT = 7
HEALTH_TIMEOUT_S = 2.0
TEMP_RANGE_C = (-20.0, 150.0)     # a reading outside this is a broken sensor, not a temperature
TRIP_MIN_C = 40.0                 # trip points below this are not heat limits (e.g. fan steps, 0)
# One read-only command: zone type and temp, its trip points, power supplies, free space on /vendor.
HEALTH_CMD = ('for z in /sys/class/thermal/thermal_zone*; do '
              'echo "TZ $z $(cat $z/temp 2>/dev/null) $(cat $z/type 2>/dev/null)"; '
              'for t in $z/trip_point_*_temp; do echo "TRIP $(cat $t 2>/dev/null)"; done; done; '
              'for p in /sys/class/power_supply/*; do '
              'echo "PS $p $(cat $p/type 2>/dev/null) $(cat $p/capacity 2>/dev/null)"; done; '
              'df -k /vendor')


def _celsius(raw):
    """Celsius from a sysfs temp (millidegrees, or degrees on some drivers), or None."""
    try:
        v = float(raw)
    except (TypeError, ValueError):
        return None
    if abs(v) >= 1000:
        v /= 1000.0
    return v if TEMP_RANGE_C[0] <= v <= TEMP_RANGE_C[1] else None


def health_limits(trips=()):
    """(warn_c, stop_c) from the baseline, the lowest valid trip point and SHRAMKO_HEALTH_STOP_C."""
    stop = HEALTH_BASELINE_C + HEALTH_STOP_DELTA_C
    valid = [t for t in trips if t is not None and t >= TRIP_MIN_C]
    if valid:
        stop = min(stop, min(valid))
    env = os.environ.get('SHRAMKO_HEALTH_STOP_C', '').strip()
    if env:
        try:
            stop = min(stop, float(env))      # only lowers, never raises the limit
        except ValueError:
            pass
    warn = min(HEALTH_BASELINE_C + HEALTH_WARN_DELTA_C, stop)
    return warn, stop


def parse_health(out):
    """dict of contract 2 from the HEALTH_CMD output. Temperature missing -> state 'unknown'."""
    temps, trips, batt = [], [], None
    for line in out.splitlines():
        t = line.split()
        if not t:
            continue
        if t[0] == 'TZ' and len(t) >= 3:
            c = _celsius(t[2])
            if c is not None:
                temps.append(c)
        elif t[0] == 'TRIP' and len(t) >= 2:
            trips.append(_celsius(t[1]))
        elif t[0] == 'PS' and len(t) >= 4 and t[2].lower() == 'battery' and batt is None:
            try:
                v = int(t[3])
            except ValueError:
                continue
            if 0 <= v <= 100:
                batt = v
    free = _vendor_free_kb(out)
    temp = max(temps) if temps else None
    res = {'temp_c': temp, 'battery_pct': batt, 'free_vendor_kb': free, 'state': 'unknown', 'why': ''}
    if temp is None:
        res['why'] = 'no readable temperature in /sys/class/thermal/thermal_zone*/temp'
        return res
    warn, stop = health_limits(trips)
    notes = [f'{temp:.1f} C (warn {warn:.0f}, stop {stop:.0f})']
    state = 'ok'
    if temp >= stop:
        state = 'stop'
    elif temp >= warn:
        state = 'warn'
    if batt is None:
        notes.append('battery not readable')
    elif batt <= BATTERY_STOP_PCT:
        state = 'stop'
        notes.append(f'battery {batt} %')
    elif batt <= BATTERY_WARN_PCT:
        state = 'warn' if state == 'ok' else state
        notes.append(f'battery {batt} %')
    res['state'] = state
    res['why'] = ', '.join(notes)
    return res


def read_health(adb):
    """Contract 2: temperature, battery and free /vendor space from read-only commands, within 2 s.

    Fails closed: a timeout, an exception or no readable temperature gives state 'unknown' with
    the values None and `why` naming what was not readable; never 'ok'. A missing battery alone does
    not make it unknown (Goggles 3 run from an external battery); `why` then says so."""
    box = {}

    def work():
        try:
            box['out'] = adb.shell(HEALTH_CMD, timeout=HEALTH_TIMEOUT_S)
        except Exception as e:  # noqa: BLE001 - contract 2: any probe failure -> 'unknown'
            box['err'] = f'{type(e).__name__}: {e}'

    th = threading.Thread(target=work, daemon=True)
    th.start()
    th.join(HEALTH_TIMEOUT_S)
    fail = {'temp_c': None, 'battery_pct': None, 'free_vendor_kb': None, 'state': 'unknown'}
    if th.is_alive():
        return dict(fail, why=f'health read timed out after {HEALTH_TIMEOUT_S:.0f} s')
    if 'err' in box:
        return dict(fail, why='health read failed: ' + box['err'][:120])
    try:
        return parse_health(box.get('out') or '')
    except Exception as e:  # noqa: BLE001 - fails closed, never raises into the stream loop
        return dict(fail, why=f'health output not parsable: {type(e).__name__}')


def main():
    p = argparse.ArgumentParser(description='Deploy Eyepiece to Goggles 3 and stream the PC screen.')
    p.add_argument('--adb')
    p.add_argument('--no-stream', action='store_true', help='deploy only, do not start the sender')
    p.add_argument('--source', choices=('desktop', 'test'), default='desktop')
    p.add_argument('--keyframe-seconds', type=int, default=1)
    args, rest = p.parse_known_args()

    adb = Adb(find_adb(args.adb))
    if not adb.online():
        raise SystemExit('no adb device. Enable ADB first: python goggles_usb.py then enable().')
    import deadman                       # the watchdog acts without the keep-alive (defect D, gate 5)
    deadman.install(adb, active=lambda: deadman.session_active(SESSION))
    deploy(adb, log=deadman.marking(print))
    if args.no_stream:
        print('Deployed. Start the stream with: python eyepiece-pc/eyepiece_pc.py', flush=True)
        return
    print('Streaming the desktop to the goggles (Ctrl+C to stop)...', flush=True)
    # In-process so this works both from the dev tree and a frozen build (no
    # python/sys.executable script to relaunch when frozen).
    import eyepiece_pc
    deadman.run_stream(eyepiece_pc, ['--source', args.source, '--keyframe-seconds', str(args.keyframe_seconds),
                                     '--headtrack', *rest])


if __name__ == '__main__':
    main()
