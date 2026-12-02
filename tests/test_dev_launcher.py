"""Offline guards for the personal Dev Launcher entry; never accesses USB/ADB."""
import hashlib
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

if sys.platform == 'win32':
    raise unittest.SkipTest('The experimental Mac launcher uses POSIX process and file locks.')

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'mac'))
import dev_launcher as launcher


class DeviceSelection(unittest.TestCase):
    def test_shared_serial_uses_verified_product_and_transport(self):
        device = launcher.Device('adb')
        with mock.patch.object(device, 'devices', return_value=[
                ('shared', 'device', 'product:e3t_zv902 transport_id:7'),
                ('shared', 'device', 'product:other transport_id:8')]), \
             mock.patch.object(device, 'product_of', side_effect=['e3t_zv902', 'zv900']), \
             mock.patch.object(launcher.deploy, 'wanted_bus_name', return_value=None):
            self.assertEqual(device.find_goggles(), 'shared')
        self.assertEqual(device._target(), ['-t', '7'])

    def test_absent_adb_never_enables_usb(self):
        device = mock.Mock()
        device.find_goggles.return_value = None
        with mock.patch.object(launcher, 'Device', return_value=device), \
             mock.patch.object(launcher.subprocess, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'does not enable USB'):
                launcher.connect('adb')
        run.assert_not_called()
        device.shell.assert_not_called()

    def test_missing_transport_is_refused_before_shell(self):
        device = mock.Mock(transport=None)
        device.find_goggles.return_value = 'shared'
        with mock.patch.object(launcher, 'Device', return_value=device):
            with self.assertRaisesRegex(RuntimeError, 'transport ID'):
                launcher.connect('adb')
        device.shell.assert_not_called()

    def test_exact_build_and_firmware_required(self):
        for identity, firmware in ((['other', launcher.BUILD], launcher.FIRMWARE),
                                   ([launcher.MODEL, 'wrong'], launcher.FIRMWARE),
                                   ([launcher.MODEL, launcher.BUILD], '01.00.1600')):
            with self.subTest(identity=identity, firmware=firmware):
                device = mock.Mock(transport='7')
                device.find_goggles.return_value = 'shared'
                device.shell.return_value = '\n'.join(identity)
                with mock.patch.object(launcher, 'Device', return_value=device), \
                     mock.patch.object(launcher.deploy, 'firmware_of', return_value=firmware):
                    with self.assertRaises(RuntimeError):
                        launcher.connect('adb')

    def test_missing_android_firmware_property_uses_verified_build(self):
        device = mock.Mock(transport='7')
        device.find_goggles.return_value = 'shared'
        device.shell.return_value = launcher.MODEL + '\n' + launcher.BUILD
        with mock.patch.object(launcher, 'Device', return_value=device), \
             mock.patch.object(launcher.deploy, 'firmware_of', return_value=None):
            self.assertIs(launcher.connect('adb'), device)


class LocalChecks(unittest.TestCase):
    def test_check_mode_does_not_connect_or_capture(self):
        with mock.patch.object(launcher, 'local_check', return_value=('adb', 'ffmpeg', {})), \
             mock.patch.object(launcher, 'connect') as connect, \
             mock.patch.object(launcher.sender, 'probe') as probe, \
             mock.patch.object(launcher.signal, 'signal'):
            launcher.main(['--check'])
        connect.assert_not_called()
        probe.assert_not_called()

    def test_modified_build_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = root / 'work/receiver-build'
            build.mkdir(parents=True)
            manifest = []
            for name in launcher.FILES:
                (build / name).write_bytes(b'built source')
                manifest.append(hashlib.sha256(b'built source').hexdigest() + '  ' + name)
            (build / 'SHA256SUMS.txt').write_text('\n'.join(manifest))
            (build / 'hook_overlay.so').write_bytes(b'changed')
            with mock.patch.object(launcher, 'ROOT', root), \
                 mock.patch.object(launcher.shutil, 'which', return_value='/usr/bin/true'), \
                 mock.patch.object(launcher.sender, 'find_ffmpeg', return_value='/usr/bin/true'):
                with self.assertRaisesRegex(RuntimeError, 'hook_overlay.so'):
                    launcher.local_check()


class PreparedReceiver(unittest.TestCase):
    def test_unprepared_or_enforcing_receiver_is_read_only_refusal(self):
        for loaded, permissive in ((False, True), (True, False)):
            device = mock.Mock()
            device.shell.return_value = ''
            with mock.patch.object(launcher, 'overlay_loaded', return_value=loaded), \
                 mock.patch.object(launcher.deploy, '_selinux_is_permissive', return_value=permissive):
                with self.assertRaisesRegex(RuntimeError, 'not already initialized'):
                    launcher.require_prepared_receiver(device)
            self.assertFalse(any('devmem' in call.args[0] or 'kill ' in call.args[0]
                                 for call in device.shell.call_args_list))

    def test_official_watchdog_session_is_not_taken_over(self):
        for state, process in (('watching', ''), ('acting', ''), ('blocked', ''), ('done', '234')):
            device = mock.Mock()
            device.shell.side_effect = [state, process]
            with self.assertRaisesRegex(RuntimeError, 'safety session'):
                launcher.require_prepared_receiver(device)
            self.assertEqual(device.shell.call_count, 2)

    def test_prepared_receiver_does_not_need_reinjection(self):
        device = mock.Mock()
        device.shell.return_value = ''
        with mock.patch.object(launcher, 'overlay_loaded', return_value=True), \
             mock.patch.object(launcher.deploy, '_selinux_is_permissive', return_value=True):
            launcher.require_prepared_receiver(device)
        self.assertEqual(device.shell.call_count, 2)


class StreamOptions(unittest.TestCase):
    def test_defaults_and_overrides_reach_probe_and_sender_across_worker_boundary(self):
        for flags, fps, mbit, backend in (
                ([], 50, 20, 'avfoundation'),
                (['--fps', '100', '--mbit', '12'], 100, 12, 'avfoundation'),
                (['--capture', 'screencapturekit'], 50, 20, 'screencapturekit')):
            with self.subTest(flags=flags), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'work').mkdir()
                device = mock.Mock()
                device.shell.return_value = ''
                session = mock.Mock(port=45678)
                worker = mock.Mock()
                worker.wait.return_value = 0
                with mock.patch.object(launcher, 'ROOT', root), \
                     mock.patch.object(launcher, 'local_check', return_value=('adb', 'ffmpeg', {})), \
                     mock.patch.object(launcher, 'connect', return_value=device), \
                     mock.patch.object(launcher, 'verify_receiver'), \
                     mock.patch.object(launcher, 'require_prepared_receiver'), \
                     mock.patch.object(launcher, 'settle_overlay'), \
                     mock.patch.object(launcher, 'Session', return_value=session), \
                     mock.patch.object(launcher.signal, 'signal'), \
                     mock.patch.object(launcher.sender, 'probe', return_value=(True, '')) as probe, \
                     mock.patch.object(launcher.subprocess, 'Popen', return_value=worker) as popen:
                    launcher.main(flags)
                    probe.assert_called_once_with('ffmpeg', 'desktop', backend,
                                                  'h264_videotoolbox', fps, 0)
                    worker_argv = popen.call_args.args[0][3:]
                with mock.patch.object(launcher.signal, 'signal'), \
                     mock.patch.object(launcher.sender, 'find_ffmpeg', return_value='ffmpeg'), \
                     mock.patch.object(launcher.sender, 'session',
                                       return_value={'reason': 'test complete', 'err': ''}) as sender:
                    with self.assertRaisesRegex(RuntimeError, 'test complete'):
                        launcher.main(worker_argv)
                args, ffmpeg, capture, encoder, effective_fps = sender.call_args.args
                self.assertEqual((args.fps, effective_fps, args.mbit), (fps, fps, mbit))
                self.assertEqual((args.port, args.source, ffmpeg, capture, encoder),
                                 (45678, 'desktop', 'ffmpeg', backend, 'h264_videotoolbox'))


class OverlaySettlement(unittest.TestCase):
    INIT = '[overlay] hook_overlay loaded\n'
    START = '[overlay] inject thr: start\n[overlay] cleanup: stopping overlay\n'
    CLEAN = '[overlay] cleanup: clean in-process exit OK\n[overlay] inject thr: exit\n'
    FALLBACK = ('[overlay] cleanup: poke failed -> restart fallback\n'
                '[overlay] cleanup: done\n[overlay] inject thr: exit\n')

    def snapshot(self, log='', identity='42:100', loaded=True, flags=(), bridge=False):
        return dict(log=self.INIT + log, identity=identity, loaded=loaded,
                    flags=set(flags), bridge=bridge)

    def settle(self, snapshots, timeout=2):
        clock = iter(i / 10 for i in range(1000))
        with mock.patch.object(launcher, '_overlay_snapshot', side_effect=snapshots) as read, \
             mock.patch.object(launcher.time, 'monotonic', side_effect=lambda: next(clock)), \
             mock.patch.object(launcher.time, 'sleep'):
            launcher.settle_overlay(mock.Mock(), timeout=timeout)
        return read.call_count

    def test_initial_boot_needs_no_hook_log(self):
        self.assertEqual(self.settle([self.snapshot(loaded=False)]), 1)

    def test_clean_exit_requires_thread_exit_too(self):
        self.assertEqual(self.settle([
            self.snapshot(self.START),
            self.snapshot(self.START + self.CLEAN.split('[overlay] inject thr: exit')[0]),
            self.snapshot(self.START + self.CLEAN),
        ]), 3)

    def test_earlier_clean_exit_cannot_mask_new_cleanup(self):
        old = self.START + self.CLEAN
        self.assertEqual(self.settle([
            self.snapshot(old + self.START),
            self.snapshot(old + self.START + self.CLEAN),
        ]), 2)

    def test_fallback_requires_new_process_with_working_hook_and_watcher(self):
        old = self.START + self.FALLBACK
        self.assertEqual(self.settle([
            self.snapshot(old, flags=['natartos_restart']),
            self.snapshot(old),  # Flags disappearing alone are insufficient.
            self.snapshot(identity='43:200', loaded=False),
            self.snapshot('[overlay] watcher: start\n', identity='43:200'),
            self.snapshot('[overlay] hook: detour unavailable, preload-only\n'
                          '[overlay] watcher: start\n[overlay] push_frame: HOOK ALIVE\n',
                          identity='43:200'),
        ]), 5)

    def test_pending_cleanup_times_out_without_mutation(self):
        with self.assertRaisesRegex(RuntimeError, 'did not settle'):
            self.settle([self.snapshot(self.START)] * 20, timeout=0.8)

    def test_existing_stream_is_refused_during_wait(self):
        with self.assertRaisesRegex(RuntimeError, 'Another goggles stream'):
            self.settle([self.snapshot(self.START), self.snapshot(bridge=True)])

    def test_snapshot_rejects_process_change_during_read(self):
        device = mock.Mock()
        device.shell.return_value = ('__SGL_PROCESS__ 42:100\n__SGL_BRIDGE__ \n'
                                     '__SGL_MAPS__\n__SGL_PROCESS__ 43:200\n')
        self.assertIsNone(launcher._overlay_snapshot(device, 2))


class Ownership(unittest.TestCase):
    def test_owned_directory_must_be_ready_before_detached_launch(self):
        device = mock.Mock()
        device.shell.side_effect = ['', RuntimeError('mkdir refused')]
        session = launcher.Session(device)
        self.assertEqual(Path(session.owner_file).parent.as_posix(), launcher.deploy.LAUNCHER_TMP_DIR)
        with self.assertRaisesRegex(RuntimeError, 'mkdir refused'):
            session.start_bridge()
        command = device.shell.call_args.args[0]
        self.assertIn('[ ! -L ' + launcher.deploy.LAUNCHER_TMP_DIR, command)
        self.assertFalse(session.bridge_started)
        device.reset_mock()
        session.close()
        device.shell.assert_not_called()

    def test_detached_child_starting_after_stop_never_executes_bridge(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            device = mock.Mock()
            device.shell.side_effect = ['', '', '', '0100007F:A5B4']
            device._run.return_value = types.SimpleNamespace(returncode=0, stdout='45678')
            session = launcher.Session(device)
            session.owner_file = str(root / 'owner.pid')
            session.cancel_file = session.owner_file + '.cancel'
            session.start_bridge()
            child = shlex.split(device.shell.call_args_list[2].args[0])[5]
            device.shell.side_effect = None
            session.close()
            close = device.shell.call_args.args[0]
            # Real local shells, but no device or real bridge: close happens before
            # the detached child's first instruction (the PID file does not exist).
            subprocess.run(['/bin/sh', '-c', close], check=True, capture_output=True)
            self.assertTrue(Path(session.cancel_file).exists())
            bridge = root / 'bridge'
            ran = root / 'executed'
            bridge.write_text('#!/bin/sh\ntouch ' + shlex.quote(str(ran)) + '\n')
            bridge.chmod(0o700)
            child = child.replace(launcher.deploy.BRIDGE_REMOTE, shlex.quote(str(bridge)))
            # macOS has no /proc; give the same owner-record syntax a local stat fixture.
            stat = root / 'stat'
            stat.write_text(' '.join(['1'] * 21 + ['123']))
            child = child.replace('/proc/$$/stat', shlex.quote(str(stat)))
            subprocess.run(['/bin/sh', '-c', child], check=True, capture_output=True)
            self.assertFalse(ran.exists())
            self.assertFalse(Path(session.owner_file).exists())
            self.assertFalse(Path(session.cancel_file).exists())

    def test_bridge_ignores_hangup_before_owned_exec(self):
        device = mock.Mock()
        device.shell.side_effect = ['', '', '', '0100007F:A5B4']
        device._run.return_value = types.SimpleNamespace(returncode=0, stdout='45678')
        session = launcher.Session(device)
        session.start_bridge()
        command = device.shell.call_args_list[2].args[0]
        tokens = shlex.split(command)
        self.assertEqual(tokens[:5], ['busybox', 'nohup', 'setsid', 'sh', '-c'])
        self.assertIn(session.owner_file, tokens[5])
        self.assertIn('; exec ' + launcher.deploy.BRIDGE_REMOTE, tokens[5])
        self.assertIn(' -H -b -1 -M ', tokens[5])

    def test_existing_bridge_is_not_stopped_by_cleanup(self):
        device = mock.Mock()
        device.shell.return_value = '2345'
        session = launcher.Session(device)
        with self.assertRaisesRegex(RuntimeError, 'Another goggles stream'):
            session.start_bridge()
        device.reset_mock()
        session.close()
        device.shell.assert_not_called()
        device._run.assert_not_called()

    def test_cleanup_is_pid_and_start_time_scoped_and_bounded(self):
        device = mock.Mock()
        session = launcher.Session(device)
        session.bridge_started = True
        session.port = 45678
        session.close()
        command = device.shell.call_args.args[0]
        self.assertIn(session.owner_file, command)
        self.assertIn('/proc/$P/stat', command)
        self.assertIn('readlink /proc/$P/exe', command)
        self.assertNotIn('pkill', command)
        self.assertEqual(device.shell.call_args.kwargs['timeout'], 2)
        device._run.assert_called_once_with(['forward', '--remove', 'tcp:45678'], timeout=1)

    def test_remote_checksum_mismatch_stops_before_any_shell_mutation(self):
        device = mock.Mock()
        device.shell.return_value = 'wrong  file'
        with self.assertRaisesRegex(RuntimeError, 'differs'):
            launcher.verify_receiver(device, {name: 'expected' for name in launcher.FILES})
        self.assertEqual(device.shell.call_count, 1)
        self.assertTrue(device.shell.call_args.args[0].startswith('sha256sum '))

    def test_cleanup_stops_owned_pre_exec_shell_but_refuses_unrelated_process(self):
        for owned, same_start, expected in ((True, True, '-TERM 42\n'),
                                            (False, True, ''), (True, False, '')):
            with self.subTest(owned=owned, same_start=same_start), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                proc = root / 'proc/42'
                proc.mkdir(parents=True)
                device = mock.Mock()
                session = launcher.Session(device)
                session.owner_file = str(root / 'owner.pid')
                session.cancel_file = session.owner_file + '.cancel'
                Path(session.owner_file).write_text('42 123\n')
                (proc / 'stat').write_text(' '.join(['42'] * 21 + ['123' if same_start else '124']))
                (proc / 'exe').symlink_to('/bin/sh')
                token = session.owner_file if owned else '/tmp/unrelated.pid'
                (proc / 'cmdline').write_bytes(('sh\0-c\0echo $$ > ' + token + '; exec bridge\0').encode())
                session.bridge_started = True
                session.close()
                command = device.shell.call_args.args[0].replace('/proc/', str(root / 'proc') + '/')
                events = root / 'signals'
                events.touch()
                # Execute the actual cleanup logic offline; intercept every signal/UI write.
                prelude = ('kill() { printf "%s\\n" "$*" >> ' + shlex.quote(str(events)) + '; }; '
                           'touch() { :; }; pidof() { printf "42\\n"; }; ')
                subprocess.run(['/bin/sh', '-c', prelude + command], check=True)
                self.assertEqual(events.read_text(), expected)


if __name__ == '__main__':
    unittest.main()
