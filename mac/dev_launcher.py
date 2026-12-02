#!/usr/bin/env python3
"""Experimental Start/Stop service for an already initialized Goggles 3 receiver.

Reuses the source-built receiver already installed on firmware 01.00.1500.
Never enables USB service mode, initializes the receiver, or changes SELinux.
Never installs receiver files, updates firmware, or writes /system or /vendor.
"""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'orchestrator'), str(ROOT / 'eyepiece-pc')]
import deploy_goggles3 as deploy
import eyepiece_pc as sender

MODEL = 'Android NATIVE on E3T zv902'
BUILD = '35808'
FIRMWARE = '01.00.1500'
DISPLAY_SHA = 'a69bfc082e7a282fa22de49bcf295924e7769e5581d94e40f4d6f75f685fd86b'
FILES = {
    'natartos_loader.so': '/vendor/natartos/natartos_loader.so',
    'hook_overlay.so': '/vendor/natartos/mods/hook_overlay.so',
    'eyepiece_bridge': deploy.BRIDGE_REMOTE,
    'inject.sh': '/vendor/natartos/inject.sh',
}
CONNECT_HELP = ('No supported goggles connected. Connect directly to the Mac, power on, '
                'then select Settings > About > OTG Wired Connection in the goggles.')


def say(message):
    print(message, flush=True)


class Stopped(BaseException):
    pass


def stop_signal(_signal, _frame):
    raise Stopped()


def local_check():
    """Only files/imports are examined; no device calls or screen capture."""
    adb = shutil.which('adb') or '/opt/homebrew/bin/adb'
    ffmpeg = sender.find_ffmpeg()
    if not os.access(adb, os.X_OK) or not os.access(ffmpeg, os.X_OK):
        raise RuntimeError('Install adb and ffmpeg before launching.')
    folder = ROOT / 'work/receiver-build'
    manifest = {}
    for line in (folder / 'SHA256SUMS.txt').read_text().splitlines():
        digest, name = line.split(None, 1)
        if name in manifest:
            raise RuntimeError('Duplicate receiver checksum entry: ' + name)
        manifest[name] = digest
    for name in FILES:
        if hashlib.sha256((folder / name).read_bytes()).hexdigest() != manifest.get(name):
            raise RuntimeError('Receiver checksum mismatch: ' + name)
    return adb, ffmpeg, {name: manifest[name] for name in FILES}


class Device(deploy.Adb):
    """Bound each device command; upstream helpers otherwise use 60-second defaults."""
    def shell(self, cmd, check=False, timeout=5):
        return super().shell(cmd, check=check, timeout=timeout)

    def devices(self):
        result = self._run(['devices', '-l'], timeout=3, targeted=False)
        if result.returncode:
            raise RuntimeError('ADB could not list devices: ' + result.stderr.strip())
        return [(parts[0], parts[1], ' '.join(parts[2:]))
                for line in result.stdout.splitlines()[1:] if len(parts := line.split()) >= 2]


def connect(adb_path):
    device = Device(adb_path)
    if not device.find_goggles():
        raise RuntimeError('No initialized Goggles 3 ADB connection. This experimental launcher '
                           'does not enable USB or install/inject a receiver. See mac/README.md.')
    if not device.transport:
        raise RuntimeError('ADB did not report a transport ID; update adb before using this launcher.')
    identity = device.shell('getprop ro.product.model; getprop ro.build.version.incremental', check=True).splitlines()
    if identity != [MODEL, BUILD]:
        raise RuntimeError('Connected headset is not the verified Goggles 3 build 35808; stopping.')
    firmware = deploy.firmware_of(device)
    # The live DUML read tied this exact model/build/display-library hash to 1500.
    # Its Android version property is not established; an absent one is not a mismatch.
    # verify_receiver() checks the library hash before any receiver command is started.
    if firmware and firmware != FIRMWARE:
        raise RuntimeError('Expected Goggles 3 firmware ' + FIRMWARE + '; read ' +
                           (firmware or 'no firmware version') + '. Nothing was changed.')
    return device


def overlay_loaded(device):
    maps = device.shell('P=$(pidof dji_glasses); test -n "$P" && cat /proc/$P/maps')
    return all(path in maps for path in (FILES['natartos_loader.so'], FILES['hook_overlay.so']))


def _overlay_snapshot(device, timeout):
    # Read the process identity twice: a respawn during the read invalidates it.
    identity = ('P=$(pidof dji_glasses); T=; '
                'case "$P" in ""|*[!0-9]*) P=;; '
                '*) T=$(awk \'{print $22}\' /proc/$P/stat 2>/dev/null);; esac; '
                'printf "__SGL_PROCESS__ %s:%s\\n" "$P" "$T"; ')
    command = (identity +
               'printf "__SGL_BRIDGE__ %s\\n" "$(pidof eyepiece_bridge)"; '
               'for F in fb_override natartos_restart; do '
               '[ ! -e /data/local/tmp/$F ] || echo "__SGL_FLAG__ $F"; done; '
               'cat /data/local/tmp/natartos.log 2>/dev/null; '
               'printf "\\n__SGL_MAPS__\\n"; '
               '[ -z "$P" ] || cat /proc/$P/maps 2>/dev/null; ' + identity)
    output = device.shell(command, check=True, timeout=timeout)
    lines = output.splitlines()
    identities = [line.removeprefix('__SGL_PROCESS__ ') for line in lines
                  if line.startswith('__SGL_PROCESS__ ')]
    if len(identities) != 2 or identities[0] != identities[1]:
        return None
    return {
        'identity': identities[0],
        'bridge': any(line.startswith('__SGL_BRIDGE__ ') and
                      line.removeprefix('__SGL_BRIDGE__ ').strip() for line in lines),
        'flags': {line.removeprefix('__SGL_FLAG__ ') for line in lines
                  if line.startswith('__SGL_FLAG__ ')},
        'loaded': all(path in output.partition('__SGL_MAPS__')[2]
                      for path in (FILES['natartos_loader.so'], FILES['hook_overlay.so'])),
        'log': output.partition('__SGL_MAPS__')[0],
    }


def settle_overlay(device, timeout=15):
    """Wait for the previous overlay's repaint/restart, without touching its state."""
    deadline = time.monotonic() + timeout
    fallback_identity = None
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        snapshot = _overlay_snapshot(device, min(2, remaining))
        if snapshot is not None:
            if snapshot['bridge']:
                raise RuntimeError('Another goggles stream is running. Stop it first.')
            log = snapshot['log'].rsplit('[overlay] hook_overlay loaded', 1)[-1]
            start = log.rfind('[overlay] inject thr: start')
            cleanup = log.rfind('[overlay] cleanup: stopping overlay')
            clean = log.rfind('[overlay] cleanup: clean in-process exit OK')
            exited = log.rfind('[overlay] inject thr: exit')
            fallback = log.rfind('[overlay] cleanup: poke failed -> restart fallback')
            restarting = 'natartos_restart' in snapshot['flags']
            if fallback_identity is None and (restarting or
                    (snapshot['loaded'] and fallback > max(start, clean))):
                fallback_identity = snapshot['identity']
            pending = max(start, cleanup) >= 0 and not (clean > max(start, cleanup) and exited > clean)
            if fallback_identity is not None:
                # "cleanup: done" precedes a delayed kill. Only a fresh process
                # with a working hook and watcher can satisfy the fallback path.
                hooked = ('hook: installed (atomic detour)' in log or 'push_frame: HOOK ALIVE' in log)
                ready = (snapshot['identity'] != fallback_identity and snapshot['loaded'] and
                         '[overlay] watcher: start' in log and hooked and not pending)
            else:
                # A stock/initial boot has no overlay lifecycle to settle.
                ready = not snapshot['loaded'] or not pending
            if ready and not snapshot['flags']:
                return
        time.sleep(min(0.2, max(0, deadline - time.monotonic())))
    raise RuntimeError('Previous goggles display cleanup did not settle; restart the goggles before retrying.')


def verify_receiver(device, hashes):
    for name, remote in FILES.items():
        words = device.shell('sha256sum ' + remote, check=True).split()
        if not words or words[0] != hashes[name]:
            raise RuntimeError('Installed receiver differs from local source build: ' + name)
    words = device.shell('sha256sum /system/lib64/libduml_hal.so', check=True).split()
    if not words or words[0] != DISPLAY_SHA:
        raise RuntimeError('Display library changed; firmware compatibility must be reviewed.')
    enabled = device.shell('ls -1 /vendor/natartos/enabled', check=True).splitlines()
    if enabled != ['hook_overlay.so']:
        raise RuntimeError('Unexpected enabled mods; refusing to inject additional code.')


def require_prepared_receiver(device):
    """Read-only: do not take over the official launcher's watchdog or restore duties."""
    state = device.shell('cat /data/local/tmp/natartos_watchdog.state 2>/dev/null').strip()
    watchdog = device.shell(
        'for P in $(pidof sh); do case "$(cat /proc/$P/cmdline 2>/dev/null)" '
        'in *natartos_watchdog.sh*) echo "$P";; esac; done', check=True).strip()
    if watchdog or state in {'watching', 'acting', 'blocked'}:
        raise RuntimeError('An upstream receiver safety session is active or unfinished. '
                           'Finish its normal Stop/recovery before using this experimental launcher.')
    if not overlay_loaded(device) or not deploy._selinux_is_permissive(device):
        raise RuntimeError('Receiver is not already initialized and permissive. This experimental '
                           'launcher does not initialize it or alter SELinux. See mac/README.md.')


class Session:
    def __init__(self, device):
        self.device = device
        self.owner_file = deploy.LAUNCHER_TMP_DIR + '/' + uuid.uuid4().hex + '.pid'
        self.cancel_file = self.owner_file + '.cancel'
        self.bridge_started = False
        self.port = None
        self.worker = None

    def start_bridge(self):
        if self.device.shell('pidof eyepiece_bridge').strip():
            raise RuntimeError('Another goggles stream is running. Stop it before using Dev Launcher.')
        folder = shlex.quote(deploy.LAUNCHER_TMP_DIR)
        self.device.shell('[ ! -L ' + folder + ' ] && mkdir -p ' + folder +
                          ' && [ -d ' + folder + ' ]', check=True)
        # PID and /proc start time identify only our bridge, including interrupted startup.
        inner = ('echo "$$ $(awk \'{print $22}\' /proc/$$/stat)" > ' + self.owner_file +
                 ' || exit 1; if [ -e ' + self.cancel_file + ' ]; then rm -f ' + self.owner_file + ' ' +
                 self.cancel_file + '; exit 0; fi; exec ' + deploy.BRIDGE_REMOTE +
                 ' -H -b -1 -M -l /data/local/tmp/eyepiece-launcher.log')
        self.bridge_started = True
        # Ignore the ADB shell's hangup before exec; setsid alone is not enough.
        self.device.shell('busybox nohup setsid sh -c ' + shlex.quote(inner) +
                          ' </dev/null >/dev/null 2>&1 &', check=True)
        for _ in range(20):
            if '0100007F:A5B4' in self.device.shell('cat /proc/net/tcp', check=True):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError('Receiver did not listen. See /data/local/tmp/eyepiece-launcher.log.')
        result = self.device._run(['forward', 'tcp:0', 'tcp:42420'], timeout=3)
        if result.returncode or not result.stdout.strip().isdecimal():
            raise RuntimeError('Could not allocate a local USB-forwarded video port.')
        self.port = int(result.stdout.strip())

    def close(self):
        # Launcher allows six seconds. No long sleeps or global pkill/kill-server here.
        if self.worker and self.worker.poll() is None:
            self.worker.terminate()
            try:
                self.worker.wait(timeout=0.3)
            except subprocess.TimeoutExpired:
                self.worker.kill()
        if self.bridge_started:
            # The detached shell may not have written its PID yet. Leave cancellation
            # behind for that shell; once it writes ownership it must check before exec.
            command = ('touch ' + self.cancel_file + ' || exit 1; if read P T < ' + self.owner_file + '; then '
                       'case "$P:$T" in *[!0-9:]*|:*) ;; *) '
                       'N=$(awk \'{print $22}\' /proc/$P/stat 2>/dev/null); '
                       'E=$(readlink /proc/$P/exe 2>/dev/null); '
                       'O=0; if [ "$E" = ' + shlex.quote(deploy.BRIDGE_REMOTE) + ' ]; then O=1; '
                       'else C=$(tr \'\\000\' \' \' < /proc/$P/cmdline 2>/dev/null); '
                       'case "$C" in *' + shlex.quote(self.owner_file) + '*) O=1;; esac; fi; '
                       'if [ "$N" = "$T" ] && [ "$O" = 1 ]; then '
                       'kill -TERM "$P"; touch /data/local/tmp/fb_stop; '
                       'elif ! pidof eyepiece_bridge >/dev/null; then touch /data/local/tmp/fb_stop; '
                       'fi; '
                       'N=$(awk \'{print $22}\' /proc/$P/stat 2>/dev/null); '
                       'if [ "$N" != "$T" ]; then rm -f ' + self.cancel_file + '; fi; '
                       ';; esac; fi; rm -f ' + self.owner_file)
            try:
                self.device.shell(command, check=True, timeout=2)
                say('Stream stopped; overlay exit requested; SELinux and receiver initialization unchanged.')
            except Exception as error:
                say('Could not restore goggles view: ' + str(error) + ' Power them off/on if needed.')
        if self.port is not None:
            self.device._run(['forward', '--remove', 'tcp:' + str(self.port)], timeout=1)


def stream_worker(options):
    args = sender.parse_args(['--source', options.source, '--display', str(options.display),
                              '--port', str(options.port), '--encoder', 'h264_videotoolbox',
                              '--capture', options.capture, '--fps', str(options.fps),
                              '--mbit', str(options.mbit), '--opentrack-port', '0'])
    args.on_picture = lambda capture, encoder, fps, stats: say(
        'Goggles accepted %d frames for display (%s + %s, %d fps).' %
        (stats['shown'], capture, encoder, fps))
    result = sender.session(args, sender.find_ffmpeg(),
                            'test' if options.source == 'test' else options.capture, 'h264_videotoolbox', options.fps)
    raise RuntimeError('Stream ended: ' + result['reason'] + '. ' + result['err'])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='check local dependencies only; no devices or capture')
    parser.add_argument('--source', choices=('desktop', 'test'), default='desktop')
    parser.add_argument('--capture', choices=('avfoundation', 'screencapturekit'), default='avfoundation')
    parser.add_argument('--display', type=int, default=0)
    parser.add_argument('--fps', type=int, choices=(50, 100), default=50)
    parser.add_argument('--mbit', type=int, choices=range(5, 61), default=20, metavar='5..60')
    parser.add_argument('--stream-worker', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--port', type=int, default=42420, help=argparse.SUPPRESS)
    options = parser.parse_args(argv)
    if options.display < 0:
        parser.error('--display must be nonnegative')
    signal.signal(signal.SIGTERM, stop_signal)
    signal.signal(signal.SIGINT, stop_signal)
    if options.stream_worker:
        stream_worker(options)
        return
    adb, ffmpeg, hashes = local_check()
    if options.check:
        say('Local checks passed: Python, adb, FFmpeg and source-built receiver checksums.')
        return
    lock_path = ROOT / 'work/dev-launcher.lock'
    with lock_path.open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('Goggles Link is already running from this checkout.')
        device = connect(adb)
        if device.shell('pidof eyepiece_bridge').strip():
            raise RuntimeError('Another goggles stream is running. Stop it first.')
        verify_receiver(device, hashes)
        require_prepared_receiver(device)
        capture = 'test' if options.source == 'test' else options.capture
        ok, error = sender.probe(ffmpeg, options.source, capture, 'h264_videotoolbox', options.fps, options.display)
        if not ok:
            hint = (' Open System Settings > Privacy & Security > Screen & System Audio Recording. '
                    'Allow the hosting app (node for the launchd Dev Launcher; Terminal for a terminal launch), '
                    'then restart Goggles-Link.' if options.source == 'desktop' else '')
            raise RuntimeError('Video capture failed: ' + error + '.' + hint)
        settle_overlay(device)
        require_prepared_receiver(device)
        session = Session(device)
        try:
            session.start_bridge()
            say('Starting ' + ('desktop stream' if options.source == 'desktop' else 'test pattern') +
                ' at %d fps / %d Mbit/s… Press Stop in Dev Launcher to end the stream.' %
                (options.fps, options.mbit))
            session.worker = subprocess.Popen([sys.executable, '-u', __file__, '--stream-worker',
                                              '--source', options.source, '--display', str(options.display),
                                              '--capture', options.capture,
                                              '--fps', str(options.fps), '--mbit', str(options.mbit),
                                              '--port', str(session.port)])
            code = session.worker.wait()
            if code:
                raise RuntimeError('Desktop stream exited. See the receiver/capture messages above.')
        finally:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            session.close()


if __name__ == '__main__':
    try:
        main()
    except (Stopped, KeyboardInterrupt):
        pass
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        say('Cannot start Goggles Link: ' + str(error))
        sys.exit(1)
