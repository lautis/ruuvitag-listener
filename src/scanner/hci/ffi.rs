//! Raw HCI socket FFI layer: socket/command/scan packet structures, socket
//! setup, filtering, and HCI command I/O.

use super::*;
use crate::scanner::ScanError;
use libc::{AF_BLUETOOTH, SOCK_CLOEXEC, SOCK_RAW, c_int, c_void, sockaddr, socklen_t};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

// HCI socket protocols and options
const BTPROTO_HCI: c_int = 1;
const HCI_FILTER: c_int = 2;

// HCI commands
const OGF_LE_CTL: u16 = 0x08;
const OCF_LE_READ_LOCAL_SUPPORTED_FEATURES: u16 = 0x0003;
const OCF_LE_SET_SCAN_PARAMETERS: u16 = 0x000B;
const OCF_LE_SET_SCAN_ENABLE: u16 = 0x000C;
const OCF_LE_SET_EXTENDED_SCAN_PARAMETERS: u16 = 0x0041;
const OCF_LE_SET_EXTENDED_SCAN_ENABLE: u16 = 0x0042;

// HCI error codes
const HCI_ERR_COMMAND_DISALLOWED: u8 = 0x0c;

// LE feature bits (from LE Read Local Supported Features)
// Bit 12 (byte 1, bit 4) = LE Extended Advertising
const LE_FEATURE_EXTENDED_ADVERTISING_BYTE: usize = 1;
const LE_FEATURE_EXTENDED_ADVERTISING_BIT: u8 = 1 << 4;

// Scanning PHYs bitmask for extended scan (bit 0 = LE 1M PHY)
const LE_1M_PHY: u8 = 0x01;

// Scan types, own address type, filter policy
const LE_SCAN_PASSIVE: u8 = 0x00;
const LE_PUBLIC_ADDRESS: u8 = 0x00;
const FILTER_POLICY_ACCEPT_ALL: u8 = 0x00;

// The event the command socket must receive to read back command results
const EVT_CMD_COMPLETE: u8 = 0x0E;

// How long to wait for an HCI command's Command Complete event
const COMMAND_TIMEOUT_MS: u64 = 1000;

/// LE scan interval and window: 200 ms in 0.625 ms units (0x140 = 320 ticks).
const SCAN_200MS: u16 = 0x0140;

/// Owned raw HCI socket bound to one controller.
pub(crate) struct HciSocket {
    fd: OwnedFd,
}

impl HciSocket {
    /// Open a raw HCI socket and bind it to the given controller.
    pub(crate) fn open(dev_id: u16) -> Result<Self, ScanError> {
        let fd = open_hci_socket()?;
        bind_hci_socket(&fd, dev_id)?;
        Ok(Self { fd })
    }

    /// Dispatch an HCI command and return its Command Complete status and event.
    ///
    /// Unlike [`Self::command_checked`], this does not treat a non-zero status
    /// as an error, so callers can decide which status codes are acceptable.
    fn command(&self, ogf: u16, ocf: u16, params: &[u8]) -> Result<(u8, Vec<u8>), ScanError> {
        let packet = hci_command_packet(ogf, ocf, params);
        drain_pending_packets(&self.fd)?;
        send_hci_command(&self.fd, &packet)?;

        let event = read_command_complete(&self.fd, hci_opcode(ogf, ocf))?;

        // Status is the first return parameter, at byte 6.
        let status = *event.get(6).ok_or_else(|| {
            ScanError::Bluetooth("Truncated HCI Command Complete event".to_string())
        })?;
        Ok((status, event))
    }

    /// Send an HCI command and require a success status.
    ///
    /// Returns the full Command Complete event for reading return parameters.
    fn command_checked(
        &self,
        ogf: u16,
        ocf: u16,
        params: &[u8],
    ) -> Result<Vec<u8>, CommandFailure> {
        let opcode = hci_opcode(ogf, ocf);
        let (status, event) = self
            .command(ogf, ocf, params)
            .map_err(CommandFailure::Transport)?;
        if status != 0 {
            return Err(CommandFailure::Status { opcode, status });
        }
        Ok(event)
    }
}

impl AsRawFd for HciSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// HCI socket address structure
#[repr(C)]
struct SockaddrHci {
    hci_family: u16,
    hci_dev: u16,
    hci_channel: u16,
}

/// HCI filter structure for raw sockets
#[repr(C)]
struct HciFilter {
    type_mask: u32,
    event_mask: [u32; 2],
    opcode: u16,
}

impl HciFilter {
    fn new() -> Self {
        Self {
            type_mask: 0,
            event_mask: [0, 0],
            opcode: 0,
        }
    }

    fn set_ptype(&mut self, ptype: u8) {
        self.type_mask |= 1 << (ptype as u32);
    }

    fn set_event(&mut self, event: u8) {
        let bit = event as usize;
        self.event_mask[bit / 32] |= 1 << (bit % 32);
    }
}

/// Compose an HCI opcode from an OGF and OCF.
fn hci_opcode(ogf: u16, ocf: u16) -> u16 {
    (ogf << 10) | ocf
}

/// Create an HCI command packet
fn hci_command_packet(ogf: u16, ocf: u16, params: &[u8]) -> Vec<u8> {
    let opcode = hci_opcode(ogf, ocf);
    let mut packet = Vec::with_capacity(4 + params.len());
    packet.push(0x01); // HCI command packet type
    packet.push((opcode & 0xFF) as u8);
    packet.push((opcode >> 8) as u8);
    packet.push(params.len() as u8);
    packet.extend_from_slice(params);
    packet
}

/// Build a `ScanError::Bluetooth` from the latest OS error for `action`.
fn ffi_err(action: &str) -> ScanError {
    ScanError::Bluetooth(format!("{action}: {}", io::Error::last_os_error()))
}

/// Open a raw HCI socket
fn open_hci_socket() -> Result<OwnedFd, ScanError> {
    // Create a raw Bluetooth HCI socket using libc directly
    // since nix doesn't support BTPROTO_HCI
    // SOCK_NONBLOCK is required for AsyncFd to work properly
    let fd = unsafe {
        libc::socket(
            AF_BLUETOOTH,
            SOCK_RAW | SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            BTPROTO_HCI,
        )
    };

    if fd < 0 {
        return Err(ffi_err("Failed to create HCI socket"));
    }

    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Bind HCI socket to a device
fn bind_hci_socket(fd: &impl AsRawFd, dev_id: u16) -> Result<(), ScanError> {
    let addr = SockaddrHci {
        hci_family: AF_BLUETOOTH as u16,
        hci_dev: dev_id,
        hci_channel: 0, // HCI_CHANNEL_RAW
    };

    let ret = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const SockaddrHci as *const sockaddr,
            mem::size_of::<SockaddrHci>() as socklen_t,
        )
    };

    if ret < 0 {
        return Err(ffi_err("Failed to bind HCI socket"));
    }

    Ok(())
}

/// Only deliver LE Meta events to userspace.
///
/// `HCI_FILTER` cannot match the LE subevent, so all Meta events still arrive;
/// BPF drops the non-advertising ones.
pub(crate) fn set_hci_filter(fd: &impl AsRawFd) -> Result<(), ScanError> {
    let mut filter = HciFilter::new();
    filter.set_ptype(HCI_EVENT_PKT); // Only HCI event packets (0x04)
    filter.set_event(EVT_LE_META_EVENT); // Only LE Meta Events (0x3E)
    apply_hci_filter(fd, &filter)
}

/// Set an HCI filter that only lets Command Complete events through.
///
/// The command socket needs this so we can read back the controller's response
/// to setup commands (feature query, scan enable). A freshly opened HCI raw
/// socket has an all-zero filter that drops *every* packet, so without this the
/// command responses would never reach userspace.
pub(crate) fn set_command_hci_filter(fd: &impl AsRawFd) -> Result<(), ScanError> {
    let mut filter = HciFilter::new();
    filter.set_ptype(HCI_EVENT_PKT);
    filter.set_event(EVT_CMD_COMPLETE);
    apply_hci_filter(fd, &filter)
}

/// Apply an [`HciFilter`] to a socket via `setsockopt(SOL_HCI, HCI_FILTER)`.
fn apply_hci_filter(fd: &impl AsRawFd, filter: &HciFilter) -> Result<(), ScanError> {
    let ret = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            0, // SOL_HCI
            HCI_FILTER,
            filter as *const HciFilter as *const c_void,
            mem::size_of::<HciFilter>() as socklen_t,
        )
    };

    if ret < 0 {
        return Err(ffi_err("Failed to set HCI filter"));
    }

    Ok(())
}

/// Send an HCI command
fn send_hci_command(fd: &impl AsRawFd, packet: &[u8]) -> Result<(), ScanError> {
    let ret = unsafe {
        libc::write(
            fd.as_raw_fd(),
            packet.as_ptr() as *const c_void,
            packet.len(),
        )
    };

    if ret < 0 {
        return Err(ffi_err("Failed to send HCI command"));
    }

    Ok(())
}

/// Read up to `buf.len()` bytes from `fd` into `buf`.
pub(crate) fn read_packet(fd: &impl AsRawFd, buf: &mut [u8]) -> io::Result<usize> {
    // Safety: `read` is given a writable buffer of the correct length.
    let ret = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr() as *mut c_void, buf.len()) };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret as usize)
    }
}

/// Drain any packets already buffered in a non-blocking socket.
///
/// HCI command sockets receive `Command Complete` events for *all* commands on
/// the controller, so stale responses from other processes can accumulate while
/// the socket sits idle (for example during retry backoff). Discarding them
/// before sending a new command prevents reading a stale same-opcode response.
fn drain_pending_packets(fd: &impl AsRawFd) -> Result<(), ScanError> {
    let mut buf = [0u8; HCI_EVENT_BUF_SIZE];
    loop {
        match read_packet(fd, &mut buf) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                // Discard buffered packet and keep draining.
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(ScanError::Bluetooth(format!(
                    "Failed to drain stale HCI packets: {err}"
                )));
            }
        }
    }
}

/// Wait for the Command Complete event matching `expected_opcode`.
///
/// The command socket is non-blocking, so we `poll(2)` for readiness and read
/// events until the one for our command arrives (or we time out). Unrelated
/// Command Complete events from other openers of the controller are skipped.
fn read_command_complete(fd: &impl AsRawFd, expected_opcode: u16) -> Result<Vec<u8>, ScanError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(COMMAND_TIMEOUT_MS);
    let mut buf = [0u8; HCI_EVENT_BUF_SIZE];

    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(ScanError::Bluetooth(
                "Timed out waiting for HCI command response".into(),
            ));
        }

        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ret = unsafe { libc::poll(&mut pfd, 1, remaining.as_millis() as c_int) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ScanError::Bluetooth(format!("poll failed: {err}")));
        }
        if ret == 0 {
            return Err(ScanError::Bluetooth(
                "Timed out waiting for HCI command response".into(),
            ));
        }

        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ScanError::Bluetooth(format!("read failed: {err}")));
        }

        let n = n as usize;
        // Command Complete: [0]=pkt type, [1]=event, [2]=plen, [3]=num cmds,
        // [4..6]=opcode (LE), [6..]=return params (status first).
        if n >= 6 && buf[0] == HCI_EVENT_PKT && buf[1] == EVT_CMD_COMPLETE {
            let opcode = u16::from_le_bytes([buf[4], buf[5]]);
            if opcode == expected_opcode {
                return Ok(buf[..n].to_vec());
            }
        }
    }
}

/// Query whether the controller supports LE Extended Advertising.
///
/// Reads the LE features bitmap and checks the Extended Advertising bit. A
/// Bluetooth 5 controller (e.g. Intel AX210) reports advertisements via
/// Extended Advertising Reports once extended scanning is enabled, so we must
/// drive it with the extended scan commands instead of the legacy ones.
fn controller_supports_extended_scan(fd: &HciSocket) -> Result<bool, ScanError> {
    let event = fd
        .command_checked(OGF_LE_CTL, OCF_LE_READ_LOCAL_SUPPORTED_FEATURES, &[])
        .map_err(CommandFailure::into_scan_error)?;

    // Return params after status (byte 6) are the 8-byte LE features bitmap.
    let features_start = 7;
    match event.get(features_start + LE_FEATURE_EXTENDED_ADVERTISING_BYTE) {
        Some(byte) => Ok(byte & LE_FEATURE_EXTENDED_ADVERTISING_BIT != 0),
        None => Ok(false),
    }
}

/// Which LE scan command family to use: legacy (Bluetooth 4.x) vs extended
/// (Bluetooth 5.x). Extended controllers only report advertisements via
/// Extended Advertising Reports, so they must be driven with the extended
/// commands.
#[derive(Clone, Copy)]
pub(crate) enum ScanMode {
    Legacy,
    Extended,
}

impl ScanMode {
    /// Choose the mode for this controller from its LE feature query.
    fn for_controller(fd: &HciSocket) -> Result<Self, ScanError> {
        if controller_supports_extended_scan(fd)? {
            Ok(Self::Extended)
        } else {
            Ok(Self::Legacy)
        }
    }

    /// OCF of the matching LE Set Scan Parameters command.
    fn set_params_ocf(self) -> u16 {
        match self {
            Self::Legacy => OCF_LE_SET_SCAN_PARAMETERS,
            Self::Extended => OCF_LE_SET_EXTENDED_SCAN_PARAMETERS,
        }
    }

    /// OCF of the matching LE Set Scan Enable command.
    fn enable_ocf(self) -> u16 {
        match self {
            Self::Legacy => OCF_LE_SET_SCAN_ENABLE,
            Self::Extended => OCF_LE_SET_EXTENDED_SCAN_ENABLE,
        }
    }

    /// Wire bytes for LE Set Scan Parameters: passive scan, 200ms interval,
    /// 200ms window, public address, accept-all policy. The extended variant
    /// carries one scan parameter block per scanning PHY; we only ever scan
    /// on the LE 1M PHY (`scanning_phys == LE_1M_PHY`), so exactly one
    /// `{scan_type, interval, window}` block follows the PHY bitmask.
    fn set_params_bytes(self) -> Vec<u8> {
        // Interval and window are identical: 200 ms (0x0140) in 0.625 ms units.
        let (lo, hi) = (SCAN_200MS as u8, (SCAN_200MS >> 8) as u8);
        match self {
            // scan_type, interval, window, own_addr_type, filter_policy
            Self::Legacy => vec![
                LE_SCAN_PASSIVE,
                lo,
                hi,
                lo,
                hi,
                LE_PUBLIC_ADDRESS,
                FILTER_POLICY_ACCEPT_ALL,
            ],
            // own_addr_type, filter_policy, scanning_phys, scan_type, interval, window
            Self::Extended => vec![
                LE_PUBLIC_ADDRESS,
                FILTER_POLICY_ACCEPT_ALL,
                LE_1M_PHY,
                LE_SCAN_PASSIVE,
                lo,
                hi,
                lo,
                hi,
            ],
        }
    }

    /// Wire bytes for LE Set Scan Enable; the extended variant adds the
    /// duration/period fields (both zero for continuous scanning).
    fn enable_bytes(self, enable: bool, filter_duplicates: bool) -> Vec<u8> {
        // enable, filter_dup
        let mut bytes = vec![enable as u8, filter_duplicates as u8];
        if matches!(self, Self::Extended) {
            bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // duration, period
        }
        bytes
    }
}

/// A failure while configuring LE scanning.
///
/// Controller status rejections are separated from socket/timeout errors so
/// [`configure_scan`] can retry only contention-related statuses without
/// masking transport problems.
enum CommandFailure {
    Status { opcode: u16, status: u8 },
    Transport(ScanError),
}

impl CommandFailure {
    fn into_scan_error(self) -> ScanError {
        match self {
            Self::Status { opcode, status } => ScanError::Bluetooth(format!(
                "HCI command {opcode:#06x} failed with status {status:#04x}"
            )),
            Self::Transport(err) => err,
        }
    }

    /// Whether the controller rejected the command because another agent
    /// (bluetoothd or another raw-socket scanner) changed the adapter state.
    fn is_contention_rejection(&self) -> bool {
        matches!(
            self,
            Self::Status {
                status: HCI_ERR_COMMAND_DISALLOWED,
                ..
            }
        )
    }
}

const MAX_SCAN_CONFIGURE_ATTEMPTS: usize = 4;

/// Disable any active scan, set scan parameters, then enable scanning.
///
/// The initial disable is required because setting scan parameters is rejected
/// with "Command Disallowed" while a scan is active (e.g. bluetoothd is running
/// a discovery). Disabling an already-disabled scan is a no-op that some
/// controllers reject with "Command Disallowed" (e.g. Broadcom BCM43455); the
/// disable path tolerates that status (see [`scan_enable_status_ok`]).
///
/// The sequence is retried on `Command Disallowed` (0x0c) because raw HCI
/// commands are not serialized across processes: another scanner or bluetoothd
/// can toggle scan state between our disable/params/enable steps, which makes
/// either the parameter update or the enable fail spuriously (e.g. two
/// listeners starting together on a controller that rejects enabling an
/// already-enabled scan). Repeating the whole sequence re-establishes a
/// consistent state.
fn configure_scan(fd: &HciSocket, mode: ScanMode) -> Result<(), ScanError> {
    configure_scan_with_retry(|| configure_scan_once(fd, mode), std::thread::sleep)
}

/// Retry `attempt` on controller-side contention rejections (`Command Disallowed`).
///
/// `sleep` is injectable so tests can record backoff without actually sleeping.
fn configure_scan_with_retry<A, S>(mut attempt: A, mut sleep: S) -> Result<(), ScanError>
where
    A: FnMut() -> Result<(), CommandFailure>,
    S: FnMut(std::time::Duration),
{
    for attempt_index in 0..MAX_SCAN_CONFIGURE_ATTEMPTS {
        match attempt() {
            Ok(()) => return Ok(()),
            Err(err)
                if err.is_contention_rejection()
                    && attempt_index + 1 < MAX_SCAN_CONFIGURE_ATTEMPTS =>
            {
                // Brief rising backoff so concurrent starters stop colliding.
                sleep(std::time::Duration::from_millis(
                    10 * (attempt_index as u64 + 1),
                ));
            }
            Err(err) => return Err(err.into_scan_error()),
        }
    }
    unreachable!("the final attempt always returns")
}

fn configure_scan_once(fd: &HciSocket, mode: ScanMode) -> Result<(), CommandFailure> {
    set_scan_enable_with_duplicates(fd, mode, false, false)?;
    let params = mode.set_params_bytes();
    fd.command_checked(OGF_LE_CTL, mode.set_params_ocf(), &params)?;
    set_scan_enable_with_duplicates(fd, mode, true, false)
}

/// Enable or disable LE scanning, tolerating "Command Disallowed" when
/// disabling an already-disabled scan.
///
/// `filter_duplicates` picks the controller-side dedup policy; this listener
/// always asks for `false`: RuuviTags re-broadcast largely unchanged payloads,
/// so controller-side deduplication would discard measurements we still want
/// to see.
fn set_scan_enable_with_duplicates(
    fd: &HciSocket,
    mode: ScanMode,
    enable: bool,
    filter_duplicates: bool,
) -> Result<(), CommandFailure> {
    let opcode = hci_opcode(OGF_LE_CTL, mode.enable_ocf());
    let bytes = mode.enable_bytes(enable, filter_duplicates);
    let (status, _event) = fd
        .command(OGF_LE_CTL, mode.enable_ocf(), &bytes)
        .map_err(CommandFailure::Transport)?;
    if !scan_enable_status_ok(enable, status) {
        return Err(CommandFailure::Status { opcode, status });
    }
    Ok(())
}

/// Configure LE scanning, preferring extended scanning when the controller
/// supports it, and report the mode used so shutdown can speak the same
/// command family without re-querying the controller's features.
pub(crate) fn configure_le_scan(fd: &HciSocket) -> Result<ScanMode, ScanError> {
    let mode = ScanMode::for_controller(fd)?;
    configure_scan(fd, mode)?;
    Ok(mode)
}

/// Disable LE scanning on the controller, matching the mode used to start it.
///
/// The controller's feature set determines which disable command it accepts
/// (legacy vs extended).
pub(crate) fn disable_le_scan(fd: &HciSocket, mode: ScanMode) -> Result<(), ScanError> {
    set_scan_enable_with_duplicates(fd, mode, false, false).map_err(CommandFailure::into_scan_error)
}

/// Whether a returned status is acceptable for an LE scan enable/disable
/// command.
///
/// Disabling an already-disabled scan is a no-op that some controllers reject
/// with `Command Disallowed` (e.g. Broadcom BCM43455), so that status is
/// tolerated when disabling.
fn scan_enable_status_ok(enable: bool, status: u8) -> bool {
    status == 0 || (!enable && status == HCI_ERR_COMMAND_DISALLOWED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hci_filter_sets_expected_bits() {
        let mut filter = HciFilter::new();
        filter.set_ptype(HCI_EVENT_PKT);
        filter.set_event(EVT_LE_META_EVENT);

        // Verify filter is set correctly
        // HCI_EVENT_PKT (0x04) sets bit 4 in type_mask
        assert_eq!(filter.type_mask, 1 << HCI_EVENT_PKT);
        // EVT_LE_META_EVENT (0x3E = 62) sets bit 30 in event_mask[1]
        assert_eq!(filter.event_mask[1], 1 << (EVT_LE_META_EVENT % 32));
    }

    #[test]
    fn hci_command_packet_layout() {
        // opcode 0x200C (OGF_LE_CTL << 10 | OCF_LE_SET_SCAN_ENABLE), 2 params
        let packet = hci_command_packet(OGF_LE_CTL, OCF_LE_SET_SCAN_ENABLE, &[0x01, 0x00]);
        assert_eq!(packet, vec![0x01, 0x0C, 0x20, 0x02, 0x01, 0x00]);
    }

    #[test]
    fn scan_enable_status_acceptance() {
        // Success is always acceptable.
        assert!(scan_enable_status_ok(true, 0x00));
        assert!(scan_enable_status_ok(false, 0x00));
        // Disabling an already-disabled scan may be rejected with Command Disallowed.
        assert!(scan_enable_status_ok(false, HCI_ERR_COMMAND_DISALLOWED));
        // Enabling must always succeed.
        assert!(!scan_enable_status_ok(true, HCI_ERR_COMMAND_DISALLOWED));
        // Other errors are never tolerated.
        assert!(!scan_enable_status_ok(false, 0x0f));
    }

    #[test]
    fn configure_scan_retries_only_command_disallowed_status() {
        let contention = CommandFailure::Status {
            opcode: hci_opcode(OGF_LE_CTL, OCF_LE_SET_SCAN_ENABLE),
            status: HCI_ERR_COMMAND_DISALLOWED,
        };
        assert!(contention.is_contention_rejection());

        let other_status = CommandFailure::Status {
            opcode: hci_opcode(OGF_LE_CTL, OCF_LE_SET_SCAN_ENABLE),
            status: 0x0f,
        };
        assert!(!other_status.is_contention_rejection());

        let transport = CommandFailure::Transport(ScanError::Bluetooth(
            "Timed out waiting for HCI command response".to_string(),
        ));
        assert!(!transport.is_contention_rejection());

        // The user-facing error is unchanged from the pre-retry formatting.
        match contention.into_scan_error() {
            ScanError::Bluetooth(message) => {
                assert_eq!(message, "HCI command 0x200c failed with status 0x0c");
            }
            other => panic!("expected Bluetooth error, got {other:?}"),
        }
    }

    #[test]
    fn configure_scan_succeeds_on_first_attempt() {
        let mut attempts = 0;
        let mut sleeps = Vec::new();
        let result = configure_scan_with_retry(
            || {
                attempts += 1;
                Ok(())
            },
            |d| sleeps.push(d),
        );

        assert!(result.is_ok());
        assert_eq!(attempts, 1);
        assert!(sleeps.is_empty());
    }

    #[test]
    fn configure_scan_retries_after_command_disallowed_then_succeeds() {
        let mut attempts = 0;
        let mut sleeps = Vec::new();
        let result = configure_scan_with_retry(
            || {
                attempts += 1;
                if attempts < 3 {
                    Err(CommandFailure::Status {
                        opcode: hci_opcode(OGF_LE_CTL, OCF_LE_SET_SCAN_ENABLE),
                        status: HCI_ERR_COMMAND_DISALLOWED,
                    })
                } else {
                    Ok(())
                }
            },
            |d| sleeps.push(d),
        );

        assert!(result.is_ok());
        assert_eq!(attempts, 3);
        assert_eq!(
            sleeps,
            vec![
                std::time::Duration::from_millis(10),
                std::time::Duration::from_millis(20),
            ]
        );
    }

    #[test]
    fn configure_scan_exhausts_attempts_on_persistent_command_disallowed() {
        let mut attempts = 0;
        let mut sleeps = Vec::new();
        let err = configure_scan_with_retry(
            || {
                attempts += 1;
                Err(CommandFailure::Status {
                    opcode: hci_opcode(OGF_LE_CTL, OCF_LE_SET_SCAN_ENABLE),
                    status: HCI_ERR_COMMAND_DISALLOWED,
                })
            },
            |d| sleeps.push(d),
        )
        .unwrap_err();

        assert_eq!(attempts, MAX_SCAN_CONFIGURE_ATTEMPTS);
        assert_eq!(sleeps.len(), MAX_SCAN_CONFIGURE_ATTEMPTS - 1);
        assert_eq!(
            sleeps,
            vec![
                std::time::Duration::from_millis(10),
                std::time::Duration::from_millis(20),
                std::time::Duration::from_millis(30),
            ]
        );
        match err {
            ScanError::Bluetooth(message) => {
                assert_eq!(message, "HCI command 0x200c failed with status 0x0c");
            }
            other => panic!("expected Bluetooth error, got {other:?}"),
        }
    }

    #[test]
    fn configure_scan_does_not_retry_non_command_disallowed_status() {
        let mut attempts = 0;
        let mut sleeps = Vec::new();
        let err = configure_scan_with_retry(
            || {
                attempts += 1;
                Err(CommandFailure::Status {
                    opcode: hci_opcode(OGF_LE_CTL, OCF_LE_SET_SCAN_ENABLE),
                    status: 0x0f,
                })
            },
            |d| sleeps.push(d),
        )
        .unwrap_err();

        assert_eq!(attempts, 1);
        assert!(sleeps.is_empty());
        match err {
            ScanError::Bluetooth(message) => {
                assert_eq!(message, "HCI command 0x200c failed with status 0x0f");
            }
            other => panic!("expected Bluetooth error, got {other:?}"),
        }
    }

    #[test]
    fn configure_scan_does_not_retry_transport_error() {
        let mut attempts = 0;
        let mut sleeps = Vec::new();
        let err = configure_scan_with_retry(
            || {
                attempts += 1;
                Err(CommandFailure::Transport(ScanError::Bluetooth(
                    "Timed out waiting for HCI command response".to_string(),
                )))
            },
            |d| sleeps.push(d),
        )
        .unwrap_err();

        assert_eq!(attempts, 1);
        assert!(sleeps.is_empty());
        match err {
            ScanError::Bluetooth(message) => {
                assert_eq!(message, "Timed out waiting for HCI command response");
            }
            other => panic!("expected Bluetooth error, got {other:?}"),
        }
    }

    #[test]
    fn scan_mode_wire_bytes_and_ocfs() {
        // Legacy LE Set Scan Parameters: scan_type=passive, 200ms interval and
        // window, public address, accept-all filter policy (7 bytes).
        assert_eq!(
            ScanMode::Legacy.set_params_bytes(),
            vec![0x00, 0x40, 0x01, 0x40, 0x01, 0x00, 0x00]
        );
        // Extended adds one PHY block (scanning_phys = LE 1M) (8 bytes).
        assert_eq!(
            ScanMode::Extended.set_params_bytes(),
            vec![0x00, 0x00, 0x01, 0x00, 0x40, 0x01, 0x40, 0x01]
        );

        // Legacy LE Set Scan Enable is 2 bytes; the extended variant adds the
        // duration/period fields (both zero for continuous scanning).
        assert_eq!(ScanMode::Legacy.enable_bytes(true, false), vec![0x01, 0x00]);
        assert_eq!(
            ScanMode::Legacy.enable_bytes(false, false),
            vec![0x00, 0x00]
        );
        assert_eq!(
            ScanMode::Extended.enable_bytes(true, false),
            vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            ScanMode::Extended.enable_bytes(false, false),
            vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );

        // Filter_Duplicates is the second byte, in both command variants.
        assert_eq!(ScanMode::Legacy.enable_bytes(true, true), vec![0x01, 0x01]);
        assert_eq!(
            ScanMode::Extended.enable_bytes(true, true),
            vec![0x01, 0x01, 0x00, 0x00, 0x00, 0x00]
        );

        // Each mode uses its own command OCFs.
        assert_eq!(
            ScanMode::Legacy.set_params_ocf(),
            OCF_LE_SET_SCAN_PARAMETERS
        );
        assert_eq!(
            ScanMode::Extended.set_params_ocf(),
            OCF_LE_SET_EXTENDED_SCAN_PARAMETERS
        );
        assert_eq!(ScanMode::Legacy.enable_ocf(), OCF_LE_SET_SCAN_ENABLE);
        assert_eq!(
            ScanMode::Extended.enable_ocf(),
            OCF_LE_SET_EXTENDED_SCAN_ENABLE
        );
    }

    #[test]
    fn drain_pending_packets_discards_queued_packets_and_stops_when_empty() {
        use std::os::unix::net::UnixDatagram;

        let (a, b) = UnixDatagram::pair().unwrap();
        a.set_nonblocking(true).unwrap();

        b.send(&[0x01, 0x02, 0x03]).unwrap();
        b.send(&[0x04, 0x05]).unwrap();

        drain_pending_packets(&a).unwrap();

        // Socket is empty: drain should have consumed everything.
        let mut buf = [0u8; 16];
        let err = a.recv(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        // Draining an already-empty socket is also clean.
        drain_pending_packets(&a).unwrap();
    }
}
