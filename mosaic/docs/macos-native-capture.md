# Experimental native Mac capture

## Problem and scope

On an Apple M4 Max MacBook Pro running macOS 26.7.3, fullscreen desktop motion
froze and jumped through AVFoundation even when the receiver averaged 60 fps.
The same receiver displayed a generated moving pattern smoothly. This contribution
connects the repository's existing ScreenCaptureKit/VideoToolbox Swift helper to
the sender as an explicit capture option. It does not replace the default pipeline.

The sender consumes complete SGLF access units immediately and retains the 1.3.0
reader queue, backlog protection, capture-stall detection, health and idle logic.
Native capture requires VideoToolbox and zoom 1. The existing helper handles
scaling to 1920x1080. Its bitrate is a target, not a hard bandwidth ceiling.

## Build and use

Requirements: macOS 13+, Xcode Command Line Tools or Xcode, Python 3.11+ and
FFmpeg. Build the helper locally; no new binary is distributed by this change.

```sh
bash macos-native/build.sh
```

With a receiver already running and its local ADB forwarding port available:

```sh
python eyepiece-pc/eyepiece_pc.py --capture screencapturekit \
  --encoder h264_videotoolbox --fps 50 --mbit 20 --opentrack-port 0
```

Set `--port` to the actual forwarded port when it differs from the default.
`SHRAMKO_NATIVE_HELPER` can point to a different locally built helper executable.
The sender's existing `--source test` still uses FFmpeg. Upstream 1.3.0 normalizes
frame rates to 50 or 100; the earlier 60 fps observations below are not measurements
of this rebased branch.

Before connecting, the native probe captures six complete records, checks AUDs
and keyframe parameter sets, and independently parses/decodes them with FFmpeg.
It requires one reference frame, I/P slices and exactly six decoded 1080p frames.
Both the previously working FFmpeg Mac encoder and native helper emitted five-bit
frame numbers in recorded samples. This path accepts four or five bits; broader
firmware compatibility is not established by those samples.

## Optional prepared-receiver launcher

`mac/dev_launcher.py` is an experimental foreground service for development
launchers. It is restricted to the previously checked Goggles 3 build 35808
(firmware 01.00.1500) and display-library checksum. It verifies local and remote
receiver checksums and refuses other enabled mods, another stream, or an
unprepared receiver. Device selection uses the upstream transport-aware ADB path.

This entrypoint does not install a receiver, enable service mode, change SELinux,
or inject an overlay. It requires an already initialized, permissive receiver and
refuses active/unfinished upstream recovery ownership. It is not a replacement
for upstream's setup, watchdog or uninstall flow. After a goggles reboot, it will
refuse startup until the receiver has been initialized separately.

```sh
python mac/dev_launcher.py --check
python -u mac/dev_launcher.py --capture screencapturekit
```

Use the repository directory as the working directory and the second command as
the service command. Disable automatic startup. SIGINT/SIGTERM stop its own bridge
and request the normal goggles view; a failure to restore is reported explicitly.
The entrypoint does not claim to restore stock SELinux state.
Cancellation markers can remain after an interrupted start. They live in the
owned `/data/local/tmp/natartos_sgl/` directory, included in uninstall cleanup along
with the launcher log; they do not contain credentials or device identifiers.
It calls a single sender session and does not initialize the main launcher's
temperature/battery monitor; no automatic heat pause is provided by this
experimental entrypoint. Use the upstream product flow for those controls.

On macOS, a launchd service may not access a checkout inside Documents. Use a
checkout outside protected folders, such as `~/dev/shramko-goggles-link`, with its
own Python environment. Screen & System Audio Recording permission belongs to the
host process: for example Terminal or the Node process hosting a development
launcher. A successful Terminal capture does not establish launchd permission.

For the checksum manifest expected by this entrypoint, build the pinned receiver
with `mac/build_receiver.sh`. Clone the exact natartos commit recorded in
`THIRD_PARTY.md` into `_upstream/natartos`, then set `NDKBIN` to the Android NDK's
`toolchains/llvm/prebuilt/darwin-x86_64/bin` directory. The script checks the source
pin and clean tree, builds into ignored `work/receiver-build`, and writes a checksum
manifest. It never deploys to hardware.

## Prior hardware observations and limits

The original local implementation was based on `d62aec0`, before 1.3.0. The
connected headset was identified as Goggles 3 / `zv902`, firmware 01.00.1500,
Android build 35808. The receiver was built from pinned natartos
`f51ba1de3c288e4bd931928750f281b464577c9e` using Android NDK r27d.

| Observation | Result |
| --- | --- |
| AVFoundation desktop, 100 fps then 60 fps | User reported severe fullscreen jumps; 60 fps only slightly improved it. |
| Generated moving pattern, 60 fps | User confirmed smooth motion. |
| Desktop receiver callback timing | Some windows reached approximately 90 ms p95 and 150 ms maximum intervals. |
| Pattern receiver callback timing | Intervals were mostly 10–20 ms. |
| Native recorded sample | 120/120 frames independently decoded at 1920x1080. |
| Native live stream | Receiver accepted frames; observed timing improved. Fullscreen usability was not confirmed. |
| Sampled capture-process CPU | Native helper around 3%; prior FFmpeg capture around 75–90%. Not a controlled benchmark. |

Receiver acknowledgements mean accepted display submissions, not measured scan-out
or end-to-end latency. Startup decode-queue drops and occasional display errors
were observed. No claim of zero loss, measured latency, head tracking, or support
for other firmware is made. The original 60 offline checks passed before rebasing;
current branch validation belongs in the pull request. This rebased 1.3.0 branch
has not been live-tested on goggles.

## Validation boundary

Keep capture opt-in while the Mac contributors review it. Run the existing gates
and the new native/launcher regressions. Before release, repeat fullscreen playback
and stock-view restoration on the rebased code and confirm the picture in the
goggles. The launcher deliberately has a narrower prepared-only scope than the
earlier local experiment so it does not bypass 1.3.0's recovery controls.
