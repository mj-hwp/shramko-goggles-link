"""train-1 D2: keep the display awake while streaming; a failed ddagrab probe is retried later.

Live finding (fix/d2/a-off.txt): with the display turned off, the product's ddagrab probe fails
with exactly the G8 run A error 'Operation not permitted'; after input it works again.
"""
from types import SimpleNamespace

import pytest

import eyepiece_pc as ep_pc

PERM = ('[Parsed_ddagrab_0 @ 0] Failed to configure output pad on Parsed_ddagrab_0 | '
        '[in#0 @ 0] Error opening input: Operation not permitted')


class FakeK32:
    def __init__(self):
        self.calls = []

    def SetThreadExecutionState(self, flags):  # noqa: N802 (Windows API name)
        self.calls.append(flags)
        return 0x80000000


def test_keep_awake_holds_display_and_system_and_releases():
    k = FakeK32()
    ka = ep_pc.KeepAwake(log=lambda s: None, kernel32=k).hold()
    assert k.calls == [0x80000000 | 0x2 | 0x1]
    ka.release()
    assert k.calls[-1] == 0x80000000


def test_fallback_note_says_why(monkeypatch):
    # Exercise Windows fallback order even when this suite runs on a Mac.
    monkeypatch.setattr(ep_pc, 'CAPTURES', ['ddagrab', 'gdigrab'])
    note = ep_pc.fallback_note('gdigrab', 'h264_nvenc', {'ddagrab': PERM})
    assert 'Using gdigrab instead of ddagrab' in note
    assert 'screen was probably off' in note
    assert ep_pc.fallback_note('ddagrab', 'h264_nvenc', {}) is None


def test_failed_ddagrab_is_probed_again_and_taken_back(monkeypatch):
    monkeypatch.setattr(ep_pc, 'CAPTURES', ['ddagrab', 'gdigrab'])
    monkeypatch.setattr(ep_pc, 'REPROBE_S', 0.05)
    monkeypatch.setattr(ep_pc, 'find_ffmpeg', lambda p: 'ffmpeg')
    monkeypatch.setattr(ep_pc, '_adapter_names', lambda: [])
    display_on = {'v': False}

    def probe(ffmpeg, source, capture, encoder, fps, display):
        if capture == 'ddagrab' and not display_on['v']:
            return False, PERM
        return True, ''

    monkeypatch.setattr(ep_pc, 'probe', probe)
    used = []

    def session(args, ffmpeg, capture, encoder, fps):
        used.append(capture)
        if capture == 'gdigrab':
            display_on['v'] = True               # the screen comes back while on the fallback
            assert args.better_capture is not None
            assert args.better_capture.ready.wait(5)
            return dict(reason='restart', err='better capture', sent=10, shown=40, seconds=1.0,
                        goggles_log=[])
        return dict(reason='lost', err='test end', sent=10, shown=40, seconds=1.0, goggles_log=[])

    monkeypatch.setattr(ep_pc, 'session', session)
    holds = []

    class Keep:
        def __init__(self, log=print):
            pass

        def hold(self):
            holds.append('hold')
            return self

        def release(self):
            holds.append('release')

    monkeypatch.setattr(ep_pc, 'KeepAwake', Keep)
    logs = []
    args = SimpleNamespace(ffmpeg=None, source='desktop', display=0, encoder=None, capture=None, fps=0,
                           frames=0, health_probe=None, idle_minutes=0, on_stop=None)
    with pytest.raises(ep_pc.GogglesLost):
        ep_pc.run(args, log=logs.append)
    assert used == ['gdigrab', 'ddagrab'], used
    assert any('Using gdigrab instead of ddagrab' in ln and 'Operation not permitted' in ln for ln in logs), logs
    assert any('ddagrab works again' in ln for ln in logs), logs
    assert holds == ['hold', 'release']
