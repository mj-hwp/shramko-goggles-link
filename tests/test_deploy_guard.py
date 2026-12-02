"""Stage 4 SELinux guard (device-safety rule 4) against tests/fake_adb.py. No device is touched."""
import os
import re
import struct
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import deploy_goggles3 as dg
import notices
from fake_adb import FakeAdb

KNOWN_FW = '01.00.1400'
KNOWN_ADDR = dg.KNOWN_BUILDS[KNOWN_FW]
DUMP_START = 0x80000          # where the search reads when /proc/iomem is not readable
ENFORCING = [0x00, 0x01, 0x00, 0x01]
WRONG = [0x00, 0x01, 0x07, 0x01]


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    monkeypatch.delenv('SHRAMKO_SELINUX_SCAN', raising=False)
    monkeypatch.setattr(dg, 'SESSION', {'selinux_addr': None, 'selinux_wrote': False, 'blocked': False})
    monkeypatch.setattr(notices, 'RECOVERY', 'RECOVERY-TEXT power-cycle')
    monkeypatch.setattr(dg.time, 'sleep', lambda s: None)


def mem_at(addr, data):
    return {addr + i: b for i, b in enumerate(data)}


def dump_with(offsets):
    """4 MB of kernel data with a selinux_state-shaped record at each offset (multiple of 8)."""
    blob = bytearray(4 << 20)
    for off in offsets:
        blob[off:off + 8] = bytes([0, 1, 0, 1, 1, 1, 0, 0])
        struct.pack_into('<QQ', blob, off + 8, 0xFFFFFF8000001000, 0xFFFFFF8000002000)
    return bytes(blob)


def run(adb):
    lines = []
    ok = dg.selinux_permissive(adb, wait_s=0.5, log=lines.append)
    return ok, '\n'.join(lines)


def known(mem_bytes, stuck=()):
    return FakeAdb(mem=mem_at(KNOWN_ADDR, mem_bytes), props={'ro.build.version.incremental': KNOWN_FW},
                   stuck=stuck, selinux_addr=KNOWN_ADDR)


def test_zero_matches_no_write():
    adb = FakeAdb(dump=dump_with([]), mem=mem_at(dg.UNVERIFIED_ADDRS[0], ENFORCING))
    ok, log = run(adb)
    assert not ok and adb.devmem_writes() == []
    assert 'matches=0' in log and 'nothing written' in log


def test_two_matches_no_write():
    adb = FakeAdb(dump=dump_with([0x100000, 0x200000]),
                  mem={**mem_at(DUMP_START + 0x100000, ENFORCING), **mem_at(DUMP_START + 0x200000, ENFORCING)})
    ok, log = run(adb)
    assert not ok and adb.devmem_writes() == []
    assert 'matches=2' in log


def test_unknown_build_wrong_preread_no_write():
    addr = DUMP_START + 0x100000
    adb = FakeAdb(dump=dump_with([0x100000]), mem=mem_at(addr, WRONG), props={'ro.x.version': '09.09.9999'})
    ok, log = run(adb)
    assert not ok and adb.devmem_writes() == []
    assert 'read=0x01070100' in log and 'firmware=09.09.9999' in log


def test_known_build_wrong_preread_no_write():
    adb = known(WRONG)
    ok, log = run(adb)
    assert not ok and adb.devmem_writes() == []
    assert 'source=table' in log and f'address=0x{KNOWN_ADDR:X}' in log


def test_known_build_unreadable_no_write():
    adb = FakeAdb(props={'ro.build.version.incremental': KNOWN_FW})
    ok, log = run(adb)
    assert not ok and adb.devmem_writes() == []
    assert 'read=unreadable' in log


def test_readback_mismatch_one_write_then_never_again():
    adb = known(ENFORCING, stuck={KNOWN_ADDR + 1})
    lines = []
    with pytest.raises(dg.SelinuxWriteMismatch):
        dg.selinux_permissive(adb, wait_s=0.5, log=lines.append)
    assert len(adb.devmem_writes()) == 1
    assert 'RECOVERY-TEXT' in '\n'.join(lines)
    assert 'read_back=0x01' in '\n'.join(lines)
    with pytest.raises(dg.SelinuxWriteMismatch):
        dg.selinux_permissive(adb, wait_s=0.5, log=lines.append)
    assert len(adb.devmem_writes()) == 1
    # owed from just before the write (round-2 review 3); blocked: every restore says RECOVERY, writes nothing
    assert dg.SESSION['blocked'] and dg.SESSION['selinux_wrote']
    assert dg.restore_enforcing(adb, log=lines.append) is False and len(adb.devmem_writes()) == 1


def test_known_build_right_bytes_one_write():
    adb = known(ENFORCING)
    ok, _log = run(adb)
    assert ok
    assert adb.devmem_writes() == ['busybox devmem 0x%X 8 0x00' % (KNOWN_ADDR + 1)]
    assert dg.SESSION['selinux_wrote'] and dg.SESSION['selinux_addr'] == KNOWN_ADDR
    assert not any('if=/dev/mem' in c for c in adb.calls)      # table hit: no search needed


def test_unknown_build_single_match_one_write():
    addr = DUMP_START + 0x100000
    adb = FakeAdb(dump=dump_with([0x100000]), mem=mem_at(addr, ENFORCING), selinux_addr=addr)
    ok, _log = run(adb)
    assert ok and adb.devmem_writes() == ['busybox devmem 0x%X 8 0x00' % (addr + 1)]


def test_unverified_table_address_never_written():
    addr = dg.UNVERIFIED_ADDRS[0]
    adb = FakeAdb(dump=dump_with([]), mem=mem_at(addr, ENFORCING), selinux_addr=addr)
    ok, _log = run(adb)
    assert not ok and adb.devmem_writes() == []


def test_already_permissive_bytes_no_write():
    adb = known([0x00, 0x00, 0x00, 0x01])
    ok, _log = run(adb)
    assert ok and adb.devmem_writes() == []
    # D3: a checked address that reads permissive is owed a restore at the end of the run
    assert dg.SESSION['selinux_wrote'] and dg.SESSION['selinux_addr'] == KNOWN_ADDR


def test_permissive_bytes_but_kernel_enforcing_is_refused():
    adb = known([0x00, 0x00, 0x00, 0x01])
    adb.selinux_addr = None                           # getenforce says Enforcing: the bytes are not live
    ok, text = run(adb)
    assert not ok and adb.devmem_writes() == []
    assert not dg.SESSION['selinux_wrote'] and dg.SESSION['selinux_addr'] is None
    assert 'kernel says enforcing' in text
    assert dg.restore_enforcing(adb, log=lambda s: None) is False and adb.devmem_writes() == []


def test_deploy_permissive_bytes_kernel_enforcing_never_writes():
    adb = armed()
    adb.mem.update(mem_at(KNOWN_ADDR, [0x00, 0x00, 0x00, 0x01]))
    adb.selinux_addr = None
    err, _lines = call_deploy(adb)
    assert isinstance(err, SystemExit)
    assert [c for c in adb.calls if re.search(r'busybox devmem 0x[0-9A-Fa-f]+ 8 ', c)] == []
    assert 'mount -o remount,rw /vendor' not in adb.calls


def test_scan_report_never_writes():
    adb = known(ENFORCING)
    adb.handlers.append((r'cat /proc/iomem', lambda m: '01400000-017fffff : Kernel data\n'))
    adb.dump = dump_with([KNOWN_ADDR - 0x1400000])
    lines = []
    rep = dg.scan_report(adb, log=lines.append)
    assert adb.devmem_writes() == []
    assert rep['matches'] == 1 and rep['candidates'] == f'0x{KNOWN_ADDR:X}' == rep['table']
    assert rep[f'read_0x{KNOWN_ADDR:X}'] == '0x01000100'


# -- stage 5: verity, model, space gate before remount (device-safety rule 5) ---------------------

VENDOR_OK = '/dev/block/by-name/vendor on /vendor type ext4 (ro,seclabel,relatime)\n'
VENDOR_DM = '/dev/block/dm-1 on /vendor type ext4 (ro,seclabel,relatime)\n'
DF_HEAD = 'Filesystem 1K-blocks Used Available Use% Mounted on\n'


def vendor_adb(mount=VENDOR_OK, product='e3t_zv902', free_kb=50000):
    """Fake goggles whose `mount` follows remount,rw/ro, with a df answer and a product prop."""
    state = {'mount': mount}

    def remount(m):
        mode = m.group(1)
        state['mount'] = state['mount'].replace('(ro,', f'({mode},').replace('(rw,', f'({mode},')
        return ''

    df = f'{DF_HEAD}/dev/block/by-name/vendor 300000 {300000 - free_kb} {free_kb} 50% /vendor\n'
    handlers = [
        (r'^mount -o remount,(r[ow]) /vendor', remount),
        (r'^mount$', lambda m: state['mount']),
        (r'^df -k /vendor', lambda m: df),
        (r'\*LD_PRELOAD=\*natartos_loader\.so\*\) echo loader=', lambda m: 'loader=901\n'),
        (r'cat /proc/net/tcp', lambda m: '  0: 0100007F:A5B4 00000000:0000 0A\n'),
    ]
    return FakeAdb(props={'ro.product.device': product}, handlers=handlers)


def run_deploy(adb, monkeypatch):
    monkeypatch.setattr(dg, 'selinux_permissive', lambda adb, log=print: True)
    lines = []
    try:
        dg.deploy(adb, log=lines.append)
    except SystemExit as e:
        return e, lines
    return None, lines


def remounts(adb):
    return [c for c in adb.calls if 'remount' in c]


@pytest.mark.parametrize('case', ['dm', 'product', 'space', 'no_vendor'])
def test_deploy_refused_before_remount(case, monkeypatch):
    adb = {'dm': lambda: vendor_adb(mount=VENDOR_DM),
           'product': lambda: vendor_adb(product='e3t_zv900'),
           'space': lambda: vendor_adb(free_kb=dg.payload_kb()),
           'no_vendor': lambda: vendor_adb(mount='/dev/root on / type ext4 (ro)\n')}[case]()
    err, _lines = run_deploy(adb, monkeypatch)
    assert isinstance(err, dg.VendorRefused)
    assert remounts(adb) == [] and not any(c.startswith('push') for c in adb.calls)


@pytest.mark.parametrize('kw', [{'mount': VENDOR_DM}, {'product': 'e3t_zv901'},
                                {'mount': '/dev/block/mapper/vendor /vendor ext4 ro,seclabel 0 0\n'}])
def test_uninstall_gate_refused(kw):
    adb = vendor_adb(**kw)
    with pytest.raises(dg.VendorRefused):
        dg.vendor_gate(adb, 0, log=lambda s: None)
    assert remounts(adb) == []


def test_uninstall_gate_ignores_space():
    adb = vendor_adb(free_kb=0)
    dg.vendor_gate(adb, 0, log=lambda s: None)


def test_deploy_ends_vendor_writes_with_remount_ro_and_check(monkeypatch):
    adb = vendor_adb()
    err, lines = run_deploy(adb, monkeypatch)
    assert err is None, err
    calls = adb.calls
    rw = calls.index('mount -o remount,rw /vendor')
    ro = calls.index('mount -o remount,ro /vendor')
    assert calls.index('mount') < rw < ro                 # gate read the mount table first
    assert calls[ro + 1] == 'mount'                       # ro confirmed by `mount`
    vendor_writes = [i for i, c in enumerate(calls)
                     if c.startswith('push') or 'touch /vendor' in c or 'mkdir -p /vendor' in c]
    assert vendor_writes and max(vendor_writes) < ro
    assert any('read-only again' in s for s in lines)


def test_deploy_warns_when_ro_not_confirmed(monkeypatch):
    adb = vendor_adb()
    adb.handlers.insert(0, (r'^mount -o remount,ro /vendor', lambda m: 'busy\n'))
    err, lines = run_deploy(adb, monkeypatch)
    assert err is None
    assert any('stays writable until the goggles are powered off' in s for s in lines)


# -- stage 6: verified atomic push (device-safety rule 6) ----------------------------------------

def test_manifest_covers_every_pushed_file():
    sums = dg.verify_dist()
    assert sorted(sums) == sorted(dg.PAYLOAD) and 'inject.sh' in sums


def test_tampered_local_file_no_push(tmp_path, monkeypatch):
    for f in dg.DIST.iterdir():
        (tmp_path / f.name).write_bytes(f.read_bytes())
    (tmp_path / 'hook_menu.so').write_bytes((tmp_path / 'hook_menu.so').read_bytes() + b'x')
    monkeypatch.setattr(dg, 'DIST', tmp_path)
    adb = vendor_adb()
    err, _lines = run_deploy(adb, monkeypatch)
    assert isinstance(err, dg.DistTampered) and 'hook_menu.so' in str(err)
    assert adb.calls == []                          # nothing at all reached the goggles


def test_remote_hash_mismatch_no_mv(monkeypatch):
    adb = vendor_adb()
    adb.corrupt.add('eyepiece_bridge')
    err, lines = run_deploy(adb, monkeypatch)
    assert isinstance(err, dg.PushMismatch)
    tmp = dg.BRIDGE_REMOTE + '.tmp'
    assert not any(c.startswith(f'mv -f {tmp}') for c in adb.calls)
    assert f'rm -f {tmp}' in adb.calls and dg.BRIDGE_REMOTE not in adb.files
    ro = adb.calls.index('mount -o remount,ro /vendor')                 # /vendor made ro again
    assert adb.calls[ro + 1] == 'mount' and ro > adb.calls.index(f'rm -f {tmp}')


def test_push_goes_to_tmp_then_mv_and_skips_same_hash(monkeypatch):
    sums = dg.verify_dist()
    loader = dg.REMOTE['natartos_loader.so']
    adb = vendor_adb()
    adb.files[loader] = sums['natartos_loader.so']
    err, _lines = run_deploy(adb, monkeypatch)
    assert err is None, err
    pushes = [c for c in adb.calls if c.startswith('push')]
    assert len(pushes) == len(dg.PAYLOAD) - 1 and not any(loader in p for p in pushes)
    assert all(p.endswith('.tmp') for p in pushes)
    for name, remote in dg.REMOTE.items():
        assert adb.files[remote] == sums[name]
        if name != 'natartos_loader.so':
            assert f'mv -f {remote}.tmp {remote}' in adb.calls


def test_our_dirs_755_not_777(monkeypatch):
    adb = vendor_adb()
    run_deploy(adb, monkeypatch)
    mk = next(c for c in adb.calls if c.startswith('mkdir -p /vendor'))
    assert 'chmod 755 /vendor/natartos ' in mk and 'chmod 777 /vendor' not in mk


# -- stage 7: stop hook and --uninstall ------------------------------------------------------------

TMP_RM = 'cd /data/local/tmp && rm -f ' + ' '.join(dg.OUR_TMP_FILES)
TMP_RM_NOT_WD = 'cd /data/local/tmp && rm -f ' + ' '.join(n for n in dg.OUR_TMP_FILES
                                                         if not n.startswith('natartos_watchdog.'))
TMP_RM_WD = 'cd /data/local/tmp && rm -f ' + ' '.join(n for n in dg.OUR_TMP_FILES if n.startswith('natartos_watchdog.'))
PID_RM = ('P=$(cat /data/local/tmp/natartos_inject.pid 2>/dev/null); [ -n "$P" ] && kill -0 "$P" '
          '2>/dev/null || rm -f /data/local/tmp/natartos_inject.pid')
LS_LEFT = ('ls -d /vendor/natartos /data/local/tmp/natartos_sgl ' + ' '.join(f'/data/local/tmp/{n}' for n in dg.OUR_TMP_FILES)
           + ' /data/local/tmp/natartos_inject.pid 2>/dev/null')


def uninstall_adb(rm_works=True, tmp_rm_works=True, **kw):
    """vendor_adb plus a model of our files: `rm -rf /vendor/natartos` removes them (if rm_works)."""
    adb = vendor_adb(**kw)
    state = {'there': True, 'tmp_there': True}

    def rm(m):
        state['there'] = not rm_works
        return ''

    def rm_tmp(m):
        state['tmp_there'] = not tmp_rm_works
        return ''

    adb.handlers[:0] = [(r'^rm -rf /vendor/natartos$', rm),
                        (r'^rm -rf /data/local/tmp/natartos_sgl$', rm_tmp),
                        (r'^ls -d ', lambda m: ('/vendor/natartos\n' if state['there'] else '') +
                         ('/data/local/tmp/natartos_sgl\n' if state['tmp_there'] else '')),
                        (r'^ls /data/local/tmp/fb_stop', lambda m: '')]
    return adb


def permissive_wrote(adb, log=print):
    """Stand-in for selinux_permissive: this session wrote permissive at the known address."""
    adb.mem.update(mem_at(KNOWN_ADDR, [0x00, 0x00, 0x00, 0x01]))
    adb.selinux_addr = KNOWN_ADDR
    dg.SESSION['selinux_addr'], dg.SESSION['selinux_wrote'] = KNOWN_ADDR, True
    return True


def run_uninstall(adb, monkeypatch, permissive=lambda adb, log=print: True):
    monkeypatch.setattr(dg, 'selinux_permissive', permissive)
    monkeypatch.setattr(notices, 'UNINSTALL_DONE', 'UNINSTALL-DONE-TEXT')
    lines = []
    try:
        dg.uninstall(adb, log=lines.append)
    except SystemExit as e:
        return e, lines
    return None, lines


def test_uninstall_exact_command_list(monkeypatch):
    adb = uninstall_adb()
    err, lines = run_uninstall(adb, monkeypatch)
    assert err is None, err
    wd_state = f'cat {dg.WD_STATE} 2>/dev/null'
    sha = f'sha256sum {dg.WD_REMOTE}'
    calls = [c for c in adb.calls if not c.startswith(('push ', sha, 'mv -f ' + dg.WD_REMOTE))]   # push_verified
    assert calls == [
        'getprop ro.product.device',                                    # model_gate: first command
        'mount', 'getprop ro.product.device', 'df -k /vendor',          # vendor_gate(adb, 0)
        wd_state, dg.WD_STOP,                                           # take_guard: no old watchdog runs; end
        wd_state,                                                       # not 'blocked' (rule B, round 6: after)
        'rm -f ' + dg.WD_RESTORE, next(c for c in calls if 'setsid sh ' + dg.WD_REMOTE in c),
        wd_state,                                                       # ... this session's watchdog watches
        'busybox pkill -9 eyepiece_bridge 2>/dev/null',
        dg.UI_STATE, 'rm -f /data/local/tmp/natartos_inject.pid',       # stock dji_glasses already runs
        'mount -o remount,rw /vendor',
        'rm -rf /vendor/natartos',                                      # literal owned paths only
        'rm -rf /data/local/tmp/natartos_sgl',
        TMP_RM_NOT_WD, 'sync',                                          # the watchdog's files stay meanwhile
        'mount -o remount,ro /vendor', 'mount',                         # ro and its check
        'getprop ro.product.device',                                    # stop_receiver: the watchdog finishes
        wd_state, dg.WD_STOP_REQUEST, wd_state,
        dg.WD_STOP,                                                     # ... is ended
        'busybox pkill -9 eyepiece_bridge 2>/dev/null',                 # ... the PC checks
        dg.UI_STATE, 'rm -f /data/local/tmp/natartos_inject.pid',
        TMP_RM_WD,                                                      # then its files go
        LS_LEFT,
    ]
    assert sorted(TMP_RM_NOT_WD.split()[5:] + TMP_RM_WD.split()[5:]) == sorted(dg.OUR_TMP_FILES)
    assert adb.devmem_writes() == []                # this session never wrote SELinux
    assert lines[-2:] == ['UNINSTALL-DONE-TEXT', dg.STAYS_ON]
    assert 'powered off' in dg.STAYS_ON and '--restore-usb' in dg.STAYS_ON


def test_uninstall_tmp_list_is_literal_and_ours():
    assert all('/' not in n and '*' not in n and n for n in dg.OUR_TMP_FILES)
    assert 'natartos_inject.pid' not in dg.OUR_TMP_FILES   # removed only when its loop is gone
    assert dg.LAUNCHER_TMP_DIR == '/data/local/tmp/natartos_sgl'


def test_uninstall_tmp_list_covers_the_tmp_files_our_scripts_write():
    root =os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    written = set()
    for name in ('roundtrip_frame.py',):
        text = open(os.path.join(root, 'scripts', name), encoding='utf-8').read()
        written |= set(re.findall(r'-l /data/local/tmp/([\w.]+)', text))
    assert 'eyepiece_fb.log' in written
    assert written <= set(dg.OUR_TMP_FILES)


@pytest.mark.parametrize('kw', [{'mount': VENDOR_DM}, {'product': 'e3t_zv901'}])
def test_uninstall_refused_by_gate_no_remount_no_rm(kw, monkeypatch):
    adb = uninstall_adb(**kw)
    err, _lines = run_uninstall(adb, monkeypatch)
    assert isinstance(err, dg.VendorRefused)
    assert remounts(adb) == [] and not any(c.startswith(('rm ', 'cd ')) for c in adb.calls)


def test_uninstall_refused_when_not_permissive(monkeypatch):
    adb = uninstall_adb()
    err, _lines = run_uninstall(adb, monkeypatch, permissive=lambda adb, log=print: False)
    assert isinstance(err, dg.VendorRefused)
    assert remounts(adb) == [] and 'rm -rf /vendor/natartos' not in adb.calls


def test_uninstall_reports_leftovers_and_still_makes_vendor_ro(monkeypatch):
    adb = uninstall_adb(rm_works=False)
    err, lines = run_uninstall(adb, monkeypatch)
    assert isinstance(err, dg.UninstallFailed) and '/vendor/natartos' in str(err)
    assert adb.calls.index('mount -o remount,ro /vendor') < adb.calls.index(LS_LEFT) == len(adb.calls) - 1
    assert 'UNINSTALL-DONE-TEXT' not in lines


def test_uninstall_reports_launcher_directory_leftover(monkeypatch):
    adb = uninstall_adb(tmp_rm_works=False)
    err, lines = run_uninstall(adb, monkeypatch)
    assert isinstance(err, dg.UninstallFailed) and dg.LAUNCHER_TMP_DIR in str(err)
    assert adb.calls.index('mount -o remount,ro /vendor') < adb.calls.index(LS_LEFT)
    assert 'UNINSTALL-DONE-TEXT' not in lines


def test_uninstall_refuses_changed_launcher_directory(monkeypatch):
    adb = uninstall_adb()
    monkeypatch.setattr(dg, 'LAUNCHER_TMP_DIR', '/data/local/tmp')
    err, _lines = run_uninstall(adb, monkeypatch)
    assert isinstance(err, dg.VendorRefused)
    assert not any('rm -rf' in command for command in adb.calls)
    assert not remounts(adb)


def test_uninstall_restores_enforcing_it_wrote_after_ro(monkeypatch):
    adb = uninstall_adb()
    err, _lines = run_uninstall(adb, monkeypatch, permissive=permissive_wrote)
    assert err is None, err
    # the watchdog holds the restore all through and sets enforcing after ro; the PC reads it and writes nothing
    assert adb.devmem_writes() == [] and adb.wd_writes == 1
    assert adb.calls.index(dg.WD_STOP_REQUEST) > adb.calls.index('mount -o remount,ro /vendor')
    assert adb._enforcing() and dg.SESSION['selinux_wrote'] is False


def stopped(adb):
    lines = []
    dg.stop_receiver(adb, log=lines.append)
    return '\n'.join(lines)


def test_stop_without_a_watchdog_writes_nothing_and_says_recovery():
    """Round 5, rule A: only the watchdog restores; with none left the PC reads permissive, writes nothing."""
    adb = uninstall_adb()
    permissive_wrote(adb)
    log = stopped(adb)
    assert adb.devmem_writes() == [] and not adb._enforcing() and dg.SESSION['blocked']
    assert 'RECOVERY-TEXT' in log and dg.STAYS_ON in log
    assert adb.calls[0] == 'getprop ro.product.device'
    assert adb.calls[1] == f'cat {dg.WD_STATE} 2>/dev/null'           # no watchdog runs: the PC stop
    assert adb.calls[2] == dg.WD_STOP
    assert adb.calls[3].startswith('busybox pkill -9 eyepiece_bridge')
    assert 'bridge stopped' in log


def test_stop_no_write_when_session_did_not_write():
    adb = uninstall_adb()
    adb.mem.update(mem_at(KNOWN_ADDR, [0x00, 0x00, 0x00, 0x01]))
    stopped(adb)
    assert adb.devmem_writes() == []


def test_stop_no_write_when_preread_is_not_what_we_wrote():
    adb = uninstall_adb()
    permissive_wrote(adb)
    adb.mem.update(mem_at(KNOWN_ADDR, ENFORCING))
    log = stopped(adb)
    assert adb.devmem_writes() == [] and 'nothing written' in log


def test_stop_after_the_watchdogs_mismatch_no_write_recovery_no_raise():
    adb = uninstall_adb()
    permissive_wrote(adb)
    adb.stuck.add(KNOWN_ADDR + 1)
    adb.watchdog = 'watching'
    dg.write_restore(adb)
    log = stopped(adb)
    assert adb.devmem_writes() == [] and adb.wd_writes == 1 and adb.watchdog == 'blocked'
    assert 'RECOVERY-TEXT' in log and dg.SESSION['blocked']
    stopped(adb)                                    # a second stop never writes either
    assert adb.devmem_writes() == [] and adb.wd_writes == 1


def test_stop_never_raises():
    class Broken:
        def shell(self, *a, **k):
            raise OSError('adb gone')
    log = stopped(Broken())
    assert 'RECOVERY-TEXT' in log and dg.STAYS_ON in log


# -- review fixes: model first, SELinux undone on every way out, adb picks only a zv902 ----------

def armed(product='e3t_zv902', **kw):
    """uninstall_adb with a real SELinux model (known build, enforcing): selinux_permissive not patched."""
    adb = uninstall_adb(product=product, **kw)
    adb.props['ro.build.version.incremental'] = KNOWN_FW
    adb.mem.update(mem_at(KNOWN_ADDR, ENFORCING))
    adb.selinux_addr = KNOWN_ADDR
    return adb


W0 = f'busybox devmem 0x{KNOWN_ADDR + 1:X} 8 0x00'
W1 = f'busybox devmem 0x{KNOWN_ADDR + 1:X} 8 0x01'


def watchdog_restored(adb):
    """The PC wrote permissive once; the watchdog (asked by the clean stop) set enforcing back once."""
    return adb.devmem_writes() == [W0] and getattr(adb, 'wd_writes', 0) == 1 and adb._enforcing()


def call_deploy(adb, warn=None):
    lines = []
    try:
        dg.deploy(adb, log=lines.append, warn=warn)
    except BaseException as e:  # noqa: BLE001 - the test looks at what was raised
        return e, lines
    return None, lines


@pytest.mark.parametrize('kw', [{'product': 'e3t_zv901'}, {'product': 'e3t_zv900'}, {'mount': VENDOR_DM}])
def test_deploy_refusal_makes_zero_devmem_writes(kw):
    adb = armed(**kw)
    err, _lines = call_deploy(adb)
    assert isinstance(err, dg.VendorRefused)
    assert adb.devmem_writes() == [] and adb._enforcing() and remounts(adb) == []


@pytest.mark.parametrize('kw', [{'product': 'e3t_zv901'}, {'mount': VENDOR_DM}])
def test_uninstall_refusal_makes_zero_writes(kw):
    adb = armed(**kw)
    with pytest.raises(dg.VendorRefused):
        dg.uninstall(adb, log=lambda s: None)
    assert adb.devmem_writes() == [] and adb._enforcing()
    assert not any('fb_stop' in c or 'pkill' in c or 'remount' in c for c in adb.calls)


def test_stop_on_wrong_model_sends_nothing():
    adb = armed(product='e3t_zv900')
    log = stopped(adb)
    assert adb.calls == ['getprop ro.product.device'] and 'not stopped' in log


def test_deploy_push_mismatch_restores_enforcing():
    adb = armed()
    adb.corrupt.add('eyepiece_bridge')
    err, _lines = call_deploy(adb)
    assert isinstance(err, dg.PushMismatch)
    assert watchdog_restored(adb)
    assert adb.calls.index(dg.WD_STOP_REQUEST) > adb.calls.index('mount -o remount,ro /vendor')


def test_deploy_ctrl_c_during_push_restores_enforcing():
    adb = armed()

    real_push = adb.push

    def interrupted(local, remote):
        if not remote.startswith('/vendor/'):          # the watchdog goes to /data/local/tmp first
            return real_push(local, remote)
        raise KeyboardInterrupt
    adb.push = interrupted
    err, _lines = call_deploy(adb)
    assert isinstance(err, KeyboardInterrupt)
    assert watchdog_restored(adb)
    assert 'mount -o remount,ro /vendor' in adb.calls


def test_deploy_bridge_not_listening_stops_receiver_and_restores():
    adb = armed()
    adb.handlers.insert(0, (r'cat /proc/net/tcp', lambda m: ''))
    err, _lines = call_deploy(adb)
    assert isinstance(err, SystemExit) and 'not listening' in str(err)
    assert watchdog_restored(adb)
    assert any(c.startswith('busybox pkill -9 eyepiece_bridge') and 'fb_stop' in c for c in adb.calls)
    assert not dg.SESSION['receiver_started']


def test_uninstall_failure_after_write_restores_enforcing():
    adb = armed()

    def boom(m):
        raise KeyboardInterrupt
    adb.handlers.insert(0, (r'^rm -rf /vendor/natartos$', boom))
    with pytest.raises(KeyboardInterrupt):
        dg.uninstall(adb, log=lambda s: None)
    assert watchdog_restored(adb)


def test_ro_not_confirmed_reaches_the_console():
    adb = armed()
    adb.handlers.insert(0, (r'^mount -o remount,ro /vendor', lambda m: 'busy\n'))
    said = []
    err, _lines = call_deploy(adb, warn=said.append)
    assert err is None, err
    assert said == [dg.VENDOR_RW_WARNING] and 'powered off' in said[0]


def test_ro_check_with_adb_gone_warns_and_keeps_the_original_error():
    adb = armed()

    real_push = adb.push

    def gone(local, remote):
        if not remote.startswith('/vendor/'):
            return real_push(local, remote)
        adb.handlers.insert(0, (r'mount', lambda m: (_ for _ in ()).throw(OSError('adb gone'))))
        raise RuntimeError('push failed: device offline')
    adb.push = gone
    said = []
    err, _lines = call_deploy(adb, warn=said.append)
    assert isinstance(err, RuntimeError) and 'offline' in str(err)
    assert said == [dg.VENDOR_RW_WARNING]


def fake_run(table):
    """Adb._run stand-in: `devices -l` and `-s S shell getprop ro.product.device` from a table."""
    def run(self, args, timeout=60, targeted=True):
        if args[:1] == ['devices']:
            out = 'List of devices attached\n' + ''.join(f'{s} device {d}\n' for s, d, _p in table)
        else:
            out = next(p for s, d, p in table if args[1] in (s, dg.Adb._transport_of(d))) + '\n'
        return dg.subprocess.CompletedProcess(args, 0, out, '')
    return run


INTEGRA = ('INTEGRA1', 'product:dji_integra model:zv900 device:dji', 'e3t_zv900')
G3 = ('G3SERIAL', 'transport_id:2', 'e3t_zv902')


def test_find_goggles_takes_only_zv902(monkeypatch):
    monkeypatch.delenv('SHRAMKO_GOGGLES', raising=False)
    monkeypatch.setattr(dg.Adb, '_run', fake_run([INTEGRA, G3]))
    assert dg.Adb('adb').find_goggles() == 'G3SERIAL'
    monkeypatch.setattr(dg.Adb, '_run', fake_run([INTEGRA]))
    a = dg.Adb('adb', serial='INTEGRA1')
    assert a.find_goggles() is None and a.serial is None


def test_find_goggles_two_zv902_needs_goggles_flag(monkeypatch):
    import device_profiles
    second = ('G3OTHER', '', 'e3t_zv902')
    monkeypatch.setattr(dg.Adb, '_run', fake_run([G3, second]))
    monkeypatch.delenv('SHRAMKO_GOGGLES', raising=False)
    with pytest.raises(device_profiles.TwoGoggles):
        dg.Adb('adb').find_goggles()
    # --goggles names a bus device, never an adb serial: two zv902 over adb stay a refusal (t1-e)
    for name in ('Goggles3-G3OTHER', 'Goggles3-NOTHERE'):
        monkeypatch.setenv('SHRAMKO_GOGGLES', name)
        with pytest.raises(device_profiles.TwoGoggles):
            dg.Adb('adb').find_goggles()


def launcher(monkeypatch, adb, stream):
    """shramko_goggles_link.run() with every PC/USB step stubbed; deploy runs against the fake adb."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root not in sys.path:
        sys.path.insert(0, root)
    import eyepiece_pc

    import shramko_goggles_link as sl
    monkeypatch.setattr(sys, 'argv', ['shramko_goggles_link.py', '--once'])
    for name in ('start_log', 'show_start_notice', 'reach_service_mode', '_stop_bundled_adb'):
        monkeypatch.setattr(sl, name, lambda *a, **k: None)
    monkeypatch.setattr(sl, 'environment_report', lambda: '')
    monkeypatch.setattr(sl, '_owns_console', lambda: False)
    monkeypatch.setattr(sl, 'say', lambda text='': None)
    monkeypatch.setattr(dg, 'find_adb', lambda *a: 'adb')
    monkeypatch.setattr(dg, 'Adb', lambda *a, **k: adb)
    monkeypatch.setattr(eyepiece_pc, 'run', stream)
    return sl.run()


def test_launcher_quit_restores_without_on_stop_from_sender(monkeypatch):
    adb = armed()
    code = launcher(monkeypatch, adb, lambda args, log=print: None)    # sender returns, never calls on_stop
    assert code == 0 and watchdog_restored(adb)


def test_launcher_ctrl_c_during_stream_restores(monkeypatch):
    adb = armed()

    def ctrl_c(args, log=print):
        raise KeyboardInterrupt
    code = launcher(monkeypatch, adb, ctrl_c)
    assert code == 0 and watchdog_restored(adb)


def test_launcher_deploy_failure_after_write_restores(monkeypatch):
    adb = armed()
    adb.corrupt.add('hook_menu.so')
    code = launcher(monkeypatch, adb, lambda args, log=print: None)
    assert code == 1 and watchdog_restored(adb)


# -- stage 8: health read (contract 2) ---------------------------------------------------------
DF_VENDOR = ('Filesystem 1K-blocks Used Available Use% Mounted on\n'
             '/dev/block/by-name/vendor 516040 401234 114806 78% /vendor\n')


def health_out(zones=(('45200', 'soc-thermal'),), trips=('95000',), battery=None):
    lines = []
    for i, (temp, typ) in enumerate(zones):
        lines.append(f'TZ /sys/class/thermal/thermal_zone{i} {temp} {typ}')
        lines += [f'TRIP {t}' for t in trips]
    lines.append('PS /sys/class/power_supply/usb USB ')
    if battery is not None:
        lines.append(f'PS /sys/class/power_supply/battery Battery {battery}')
    return '\n'.join(lines) + '\n' + DF_VENDOR


def health_adb(out):
    return FakeAdb(handlers=[(r'thermal_zone', lambda m: out)])


@pytest.fixture
def no_stop_env(monkeypatch):
    monkeypatch.delenv('SHRAMKO_HEALTH_STOP_C', raising=False)


def test_health_parses_temp_battery_space(no_stop_env):
    adb = health_adb(health_out(zones=(('45200', 'cpu'), ('51000', 'soc')), battery=80))
    h = dg.read_health(adb)
    assert h['temp_c'] == 51.0 and h['battery_pct'] == 80 and h['free_vendor_kb'] == 114806
    assert h['state'] == 'ok'
    assert adb.calls == [dg.HEALTH_CMD]
    assert not re.search(r'\b(rm|mv|echo [^"]*>|setprop|setenforce|devmem|reboot|mount -o)\b', dg.HEALTH_CMD)


def test_health_warn_and_stop_thresholds(no_stop_env):
    warn, stop = dg.health_limits()
    assert (warn, stop) == (dg.HEALTH_BASELINE_C + 10, dg.HEALTH_BASELINE_C + 20)
    assert dg.read_health(health_adb(health_out(zones=((str(int(warn * 1000)), 'soc'),))))['state'] == 'warn'
    assert dg.read_health(health_adb(health_out(zones=((str(int(stop * 1000)), 'soc'),))))['state'] == 'stop'


def test_health_trip_point_lowers_stop(no_stop_env):
    assert dg.health_limits([62.0, 20.0, None]) == (60.0, 62.0)
    h = dg.read_health(health_adb(health_out(zones=(('63000', 'soc'),), trips=('62000', '0'))))
    assert h['state'] == 'stop'


def test_health_env_lowers_stop_only(monkeypatch):
    monkeypatch.setenv('SHRAMKO_HEALTH_STOP_C', '30')
    assert dg.health_limits() == (30.0, 30.0)
    monkeypatch.setenv('SHRAMKO_HEALTH_STOP_C', '500')
    assert dg.health_limits()[1] == dg.HEALTH_BASELINE_C + 20


def test_health_battery_levels(no_stop_env):
    assert dg.read_health(health_adb(health_out(battery=15)))['state'] == 'warn'
    assert dg.read_health(health_adb(health_out(battery=7)))['state'] == 'stop'
    h = dg.read_health(health_adb(health_out()))
    assert h['state'] == 'ok' and h['battery_pct'] is None and 'battery not readable' in h['why']


def test_health_missing_temp_is_unknown(no_stop_env):
    out = 'TZ /sys/class/thermal/thermal_zone0  soc\n' + DF_VENDOR    # cat failed: empty temp
    h = dg.read_health(health_adb(out))
    assert h['state'] == 'unknown' and h['temp_c'] is None and 'temperature' in h['why']
    assert dg.read_health(health_adb(''))['state'] == 'unknown'
    assert dg.read_health(health_adb('adb timed out after 2 s'))['state'] == 'unknown'


def test_health_probe_raising_is_unknown(no_stop_env):
    class Broken:
        def shell(self, *a, **k):
            raise OSError('adb gone')
    h = dg.read_health(Broken())
    assert h['state'] == 'unknown' and h['temp_c'] is None and 'adb gone' in h['why']


def test_health_hang_returns_unknown_within_2s(no_stop_env, monkeypatch):
    import threading
    import time as real_time
    gate = threading.Event()

    class Hung:
        def shell(self, *a, **k):
            gate.wait(5)
            return health_out()
    monkeypatch.setattr(dg, 'HEALTH_TIMEOUT_S', 0.3)
    t0 = real_time.monotonic()
    h = dg.read_health(Hung())
    gate.set()
    assert real_time.monotonic() - t0 < 2.0
    assert h['state'] == 'unknown' and 'timed out' in h['why']
