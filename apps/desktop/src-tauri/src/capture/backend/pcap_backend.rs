// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Capybara_sea

//! Capture through Npcap's libpcap (`wpcap.dll`), for machines whose Windows
//! install has no `pktmon`/`PktMonApi.dll` at all.
//!
//! Npcap is an NDIS filter driver: it sees every frame on the adapter as the
//! adapter received it, before the stack coalesces UDP datagrams (receive
//! offload), so a merged datagram never reaches this backend. Frames are
//! whole Ethernet frames, the shape the decoder and [`super::is_merged_datagram`]
//! expect; pktmon's bare-IP copies need wrapping, these do not.
//!
//! Every eligible adapter is captured at once, because the one the game uses
//! is not known in advance (a VPN moves it), each on its own thread. The
//! backend's `next_packet` is synchronous, so the threads hand frames over a
//! channel and it waits on that; a read timeout well under a second is what
//! lets each thread notice the stop flag, so dropping the backend reclaims
//! them.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use pcap::{Active, Capture, Device, Error as PcapError};

use super::dedupe::{DEDUPE_CAPACITY, DEDUPE_WINDOW, Deduper};
use super::{CaptureBackend, CaptureError, CapturedFrame, DUPLICATES_DROPPED, PORT_RANGE, Result};

/// How long one blocking read waits before returning `TimeoutExpired`. This is
/// what gives each packet loop a chance to notice the stop flag; without it a
/// quiet adapter blocks in libpcap and the thread can never be reclaimed.
const READ_TIMEOUT_MS: i32 = 250;

/// The whole frame, never truncated: a merged datagram can be over 9,000
/// bytes, and the decoder needs the UDP length to find the real end anyway.
const SNAPLEN: i32 = 65_535;

/// Npcap's own receive buffer, which absorbs a login's burst (~4 MB in a
/// second) while the decoder catches up. The default is 1 MB.
const BUFFER_SIZE: i32 = 16 * 1024 * 1024;

/// Upper bound on how long dropping the backend waits for its capture
/// threads. Reaching it means a driver ignored the read timeout; the threads
/// are then detached rather than hanging the application.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Names Npcap gives adapters that never carry the game's traffic: WAN
/// Miniport pseudo-adapters have no addresses at all, but they also fail to
/// open on some installs, and the loopback capture device sees only this
/// host's own stack.
const EXCLUDED_NAMES: [&str; 2] = ["wan miniport", "loopback"];

pub struct PcapBackend {
    frames: mpsc::Receiver<Vec<u8>>,
    /// Held purely for its `Drop`, which stops the capture threads.
    #[allow(dead_code)]
    running: RunningCaptures,
    dedupe: Deduper,
}

/// The threads one `PcapBackend` started, and the machinery to stop them.
/// Without it every restart stranded one thread and one open adapter handle
/// for the life of the process.
struct RunningCaptures {
    stop: Arc<AtomicBool>,
    live_threads: Arc<AtomicUsize>,
    threads: Vec<JoinHandle<()>>,
}

impl RunningCaptures {
    fn new() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(false)),
            live_threads: Arc::new(AtomicUsize::new(0)),
            threads: Vec::new(),
        }
    }
}

impl Drop for RunningCaptures {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);

        // A read returns within READ_TIMEOUT_MS, so this usually takes no
        // time at all; the deadline only exists for a wedged driver.
        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        while self.live_threads.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            std::thread::sleep(SHUTDOWN_POLL_INTERVAL);
        }

        if self.live_threads.load(Ordering::Acquire) > 0 {
            // Joining now could block forever. The threads own a clone of the
            // stop flag, so they still exit on their own; detach them.
            tracing::warn!("a pcap capture thread did not stop in time; detaching it");
            self.threads.clear();
            return;
        }

        for thread in self.threads.drain(..) {
            if thread.join().is_err() {
                tracing::warn!("a pcap capture thread panicked");
            }
        }
    }
}

/// One adapter's handle, as the device list describes it.
fn identifier(device: &Device) -> String {
    format!(
        "{} ({})",
        device.name,
        device.desc.as_deref().unwrap_or("no description")
    )
}

/// Whether `device` can carry the game's traffic. Deliberately permissive:
/// adapters that are down or have no address are still tried, because a
/// driver's idea of "up" is unreliable and a failed open only logs a warning,
/// while a wrongly skipped adapter loses the whole capture.
fn should_capture_on_device(device: &Device) -> bool {
    if device.flags.is_loopback() {
        return false;
    }
    let excluded = std::iter::once(device.name.as_str())
        .chain(device.desc.as_deref())
        .any(|text| {
            let text = text.to_ascii_lowercase();
            EXCLUDED_NAMES.iter().any(|name| text.contains(name))
        });
    !excluded && !device.addresses.is_empty()
}

fn capture_error(context: &str, error: impl std::fmt::Display) -> CaptureError {
    CaptureError::Capture {
        has_captured: false,
        error: anyhow!("{context}: {error}"),
    }
}

/// Activates one adapter. `buffer_size` of 0 leaves libpcap's own default.
fn activate(device: Device, buffer_size: i32) -> std::result::Result<Capture<Active>, String> {
    let mut inactive = Capture::from_device(device)
        .map_err(|e| format!("opening it: {e}"))?
        // Without immediate mode libpcap batches frames, which stalls the
        // decoder during a login.
        .immediate_mode(true)
        // Bounded reads are what let the packet loop observe its stop flag.
        .timeout(READ_TIMEOUT_MS)
        .snaplen(SNAPLEN);
    if buffer_size > 0 {
        inactive = inactive.buffer_size(buffer_size);
    }
    inactive.open().map_err(|e| format!("opening it: {e}"))
}

/// Opens one adapter, with the game-port filter installed.
fn open(device: Device, filter: &str) -> std::result::Result<Capture<Active>, String> {
    let name = device.name.clone();
    let mut capture = match activate(device, BUFFER_SIZE) {
        Ok(capture) => capture,
        // The kernel buffer size is the one setting a driver may refuse (some
        // Npcap versions want administrator rights for it). A smaller buffer
        // only costs headroom during a login's burst, so try again without it
        // rather than losing the adapter.
        Err(first) => activate(Device::from(name.as_str()), 0)
            .map_err(|second| format!("{first}; without it, {second}"))?,
    };

    capture
        .filter(filter, true)
        .map_err(|e| format!("installing the filter: {e}"))?;

    Ok(capture)
}

/// Pumps one adapter's frames into `tx` until it is asked to stop or the
/// adapter fails. The frame is the whole Ethernet frame.
fn capture_loop(
    mut capture: Capture<Active>,
    tx: mpsc::Sender<Vec<u8>>,
    stop: Arc<AtomicBool>,
    identifier: String,
) {
    while !stop.load(Ordering::Relaxed) {
        match capture.next_packet() {
            Ok(packet) => {
                if tx.send(packet.data.to_vec()).is_err() {
                    tracing::info!("pcap capture on {identifier} ending: the backend is gone");
                    return;
                }
            }
            // Not an error: this is the loop's opportunity to re-check the
            // stop flag. Treating it as fatal would end capture the first
            // time an adapter went quiet for READ_TIMEOUT_MS.
            Err(PcapError::TimeoutExpired) => continue,
            Err(err) => {
                if !stop.load(Ordering::Relaxed) {
                    tracing::warn!("pcap capture on {identifier} ended: {err}");
                }
                return;
            }
        }
    }
}

impl PcapBackend {
    /// Starts a capture on every eligible adapter. Fails when not one could be
    /// opened, so `create_capture` can fall back to another backend.
    pub fn new() -> Result<Self> {
        let devices = Device::list()
            .map_err(|e| capture_error("Npcap can't list the network devices", e))?;

        let total = devices.len();
        tracing::info!("Npcap found {total} network devices");
        for (index, device) in devices.iter().enumerate() {
            tracing::info!(
                "Available device {}/{total}: {}",
                index + 1,
                identifier(device)
            );
        }

        // Both ports, in one expression; `portrange` is the same test and one
        // node fewer in the compiled filter.
        let filter = format!("udp and portrange {}-{}", PORT_RANGE.0, PORT_RANGE.1);
        let (tx, frames) = mpsc::channel();
        let mut running = RunningCaptures::new();
        let mut opened = 0_usize;

        for (index, device) in devices.into_iter().enumerate() {
            let identifier = identifier(&device);
            if !should_capture_on_device(&device) {
                tracing::info!("Excluded device {identifier} from pcap capture");
                continue;
            }

            let capture = match open(device, &filter) {
                Ok(capture) => capture,
                Err(err) => {
                    tracing::warn!("Could not capture on {identifier}: {err}");
                    continue;
                }
            };

            running.live_threads.fetch_add(1, Ordering::Release);
            let spawned = std::thread::Builder::new()
                .name(format!("npcap-{index}"))
                .spawn({
                    let tx = tx.clone();
                    let stop = running.stop.clone();
                    let live = running.live_threads.clone();
                    let identifier = identifier.clone();
                    move || {
                        capture_loop(capture, tx, stop, identifier);
                        live.fetch_sub(1, Ordering::AcqRel);
                    }
                });

            match spawned {
                Ok(thread) => {
                    tracing::info!("Capturing with Npcap on {identifier}");
                    running.threads.push(thread);
                    opened += 1;
                }
                Err(err) => {
                    running.live_threads.fetch_sub(1, Ordering::AcqRel);
                    tracing::warn!("Could not start the capture thread for {identifier}: {err}");
                }
            }
        }

        if opened == 0 {
            // Dropping `running` here is harmless: no thread was started.
            return Err(CaptureError::Capture {
                has_captured: false,
                error: anyhow!("Npcap found no adapter it could capture on"),
            });
        }

        tracing::info!("Npcap is capturing on {opened} of {total} network devices");

        Ok(Self {
            frames,
            running,
            dedupe: Deduper::new(DEDUPE_CAPACITY, DEDUPE_WINDOW),
        })
    }
}

impl CaptureBackend for PcapBackend {
    fn next_packet(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let frame = match self.frames.recv_timeout(remaining) {
                Ok(frame) => frame,
                Err(mpsc::RecvTimeoutError::Timeout) => return Ok(None),
                // Every capture thread is gone, which on Windows means no
                // adapter is left to read.
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(CaptureError::CaptureClosed);
                }
            };
            // One copy per packet is the norm; a packet seen on two adapters
            // (an external Hyper-V switch mirrors the host's traffic onto its
            // virtual adapter) is the exception this keeps from reaching the
            // decoder twice.
            if self.dedupe.is_duplicate(&frame, Instant::now()) {
                DUPLICATES_DROPPED.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            return Ok(Some(CapturedFrame::plain(frame)));
        }
    }
}
