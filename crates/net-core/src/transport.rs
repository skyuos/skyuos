//! 64 KiB L3 Rx/Tx token transport trait and [`VirtioNetAdapter`] bridge.
//!
//! Abstracts Hop-1 L3 frames (`VirtioNetHdr` metadata followed directly by up to
//! [`NET_MAX_PAYLOAD_LEN`] = 65,524 bytes of L3 payload, no Ethernet header) over either
//! [`VirtioNetDevice`] + [`UntypedSliceOps`] or an in-memory loopback transport.

use core::fmt;

use frame_api::UntypedSliceOps;
use virtio_guest::net::{NetError, SlotState, VirtioNetDevice, VirtioNetHdr, NET_MAX_PAYLOAD_LEN};
use virtio_guest::HaltCheck;

/// Summary returned by [`NetTokenTransport::fill_rx`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxFillStatus {
    /// Number of free Rx buffers newly posted onto the queue.
    pub posted: usize,
    /// `true` if the peer/device should be notified (`EVENT_IDX`).
    pub should_notify: bool,
}

/// Snapshot of transport Rx and Tx slot occupancy for diagnostics and leak checks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportSlotCounts {
    /// Rx slots currently free in the local pool.
    pub rx_free: usize,
    /// Rx slots currently posted/owned by the peer/device.
    pub rx_in_flight: usize,
    /// Tx slots currently free in the local pool.
    pub tx_free: usize,
    /// Tx slots currently in flight to the peer/device.
    pub tx_in_flight: usize,
}

/// Errors returned by [`NetTokenTransport`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransportError {
    /// Underlying `virtio-guest` error.
    Virtio(NetError),
    /// No free Tx slots or ring descriptors are currently available.
    TxBusy,
    /// Frame exceeds the 64 KiB token buffer limit.
    FrameTooLarge {
        /// Requested payload length in bytes.
        len: usize,
        /// Maximum permitted payload length in bytes.
        max: usize,
    },
    /// `VirtioNetHdr` failed direction-specific validation.
    InvalidHeader(NetError),
    /// Caller buffer is too small for the requested payload read.
    BufferTooSmall {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        available: usize,
    },
    /// Out-of-bounds offset or length while reading an Rx token payload.
    OutOfBounds,
    /// Token is invalid, stale, or does not belong to this transport.
    InvalidToken,
}

impl From<NetError> for TransportError {
    fn from(err: NetError) -> Self {
        match err {
            NetError::NoFreeTokens => Self::TxBusy,
            NetError::FrameTooLarge { len, max } => Self::FrameTooLarge { len, max },
            other => Self::Virtio(other),
        }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Virtio(err) => write!(f, "virtio-net transport error: {err}"),
            Self::TxBusy => f.write_str("net transport Tx queue is full"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "net frame too large: len={len}, max={max}")
            }
            Self::InvalidHeader(err) => write!(f, "invalid virtio_net_hdr: {err}"),
            Self::BufferTooSmall { needed, available } => {
                write!(
                    f,
                    "destination buffer too small: needed={needed}, available={available}"
                )
            }
            Self::OutOfBounds => f.write_str("Rx token payload read out of bounds"),
            Self::InvalidToken => f.write_str("invalid or stale Rx token"),
        }
    }
}

impl core::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Virtio(err) | Self::InvalidHeader(err) => Some(err),
            _ => None,
        }
    }
}

/// Abstract 64 KiB Rx/Tx L3 token transport carrying Hop-1 `VirtioNetHdr` + IPv4 frames.
///
/// Every token returned by [`Self::poll_rx_token`] must be consumed via
/// [`Self::repost_rx_token`] or [`Self::release_rx_token`] so slots never leak.
pub trait NetTokenTransport {
    /// Non-`Clone` handle representing one checked-out Rx token buffer.
    type RxToken;

    /// Maximum L3 payload length accepted per token (defaults to [`NET_MAX_PAYLOAD_LEN`]).
    fn max_frame_len(&self) -> usize {
        NET_MAX_PAYLOAD_LEN
    }

    /// Pre-posts all free Rx buffers onto the transport receive ring.
    fn fill_rx(&mut self) -> Result<RxFillStatus, TransportError>;

    /// Polls one completed, header-validated Rx token.
    ///
    /// Returns `Ok(Some((token, header, payload_len)))` when a frame is ready, or `Ok(None)`
    /// if the Rx completion ring is empty.
    fn poll_rx_token(
        &mut self,
    ) -> Result<Option<(Self::RxToken, VirtioNetHdr, usize)>, TransportError>;

    /// Copies payload bytes starting at `payload_off` from `token` into `dst`.
    fn read_rx_payload(
        &self,
        token: &Self::RxToken,
        payload_off: usize,
        dst: &mut [u8],
    ) -> Result<(), TransportError>;

    /// Consumes `token` and immediately reposts its buffer back to the Rx ring.
    ///
    /// Returns `true` if the peer/device should be notified (`EVENT_IDX`).
    fn repost_rx_token(&mut self, token: Self::RxToken) -> Result<bool, TransportError>;

    /// Consumes `token` and returns its buffer to the local free pool without reposting.
    fn release_rx_token(&mut self, token: Self::RxToken) -> Result<(), TransportError>;

    /// Validates and submits one Hop-1 L3 frame (`header` + `payload`, no Ethernet header).
    ///
    /// Returns `true` if the peer/device should be notified (`EVENT_IDX`).
    fn submit_tx(&mut self, header: &VirtioNetHdr, payload: &[u8]) -> Result<bool, TransportError>;

    /// Reclaims all completed Tx slots back to the free pool.
    fn reclaim_tx(&mut self) -> Result<usize, TransportError>;

    /// Returns `true` if at least one Tx slot and descriptor are available.
    fn can_transmit(&self) -> bool;

    /// Retries any deferred `EVENT_IDX` Rx notification check after a prior DMA error.
    fn flush_rx_notify(&mut self) -> Result<bool, TransportError> {
        Ok(false)
    }

    /// Retries any deferred `EVENT_IDX` Tx notification check after a prior DMA error.
    fn flush_tx_notify(&mut self) -> Result<bool, TransportError> {
        Ok(false)
    }

    /// Arms device notification events (e.g., `avail.used_event` on `virtio-net`) and re-checks
    /// both Rx and Tx completion rings before entering `PollOrHalt`.
    ///
    /// Returns `true` if work is already pending and the caller must poll again instead of halting.
    fn recheck_before_halt(&self) -> Result<bool, TransportError> {
        Ok(false)
    }

    /// Returns a snapshot of current Rx/Tx pool slot counts.
    fn slot_counts(&self) -> TransportSlotCounts;
}

/// Concrete [`NetTokenTransport`] adapter wrapping [`VirtioNetDevice`] and a DMA region `D`.
///
/// Tracks deferred `EVENT_IDX` notify flags when `publish_avail_and_should_notify` fails
/// after `push_avail` already committed `avail.idx`, retrying them cleanly on subsequent
/// queue operations.
///
/// **Known `virtio-guest` limitation:** if `VirtioNetDevice::repost_rx_token` encounters a
/// DMA error inside `post_rx_slot_no_notify` (before `mark_in_flight`), `virtio-guest`
/// consumes the `RxToken` while leaving that slot in `SlotState::Allocated` until `reset()`.
/// Callers can detect that rare DMA-fault case via [`Self::slot_counts`] (`rx_free + rx_in_flight
/// < rx_pool.slot_count()`).
#[derive(Debug)]
pub struct VirtioNetAdapter<D: UntypedSliceOps> {
    device: VirtioNetDevice,
    dma: D,
    pending_rx_notify: bool,
    pending_tx_notify: bool,
}

impl<D: UntypedSliceOps> VirtioNetAdapter<D> {
    /// Wraps an initialized [`VirtioNetDevice`] and its DMA handle.
    pub const fn new(device: VirtioNetDevice, dma: D) -> Self {
        Self {
            device,
            dma,
            pending_rx_notify: false,
            pending_tx_notify: false,
        }
    }

    /// Borrows the underlying [`VirtioNetDevice`].
    pub const fn device(&self) -> &VirtioNetDevice {
        &self.device
    }

    /// Mutably borrows the underlying [`VirtioNetDevice`].
    pub fn device_mut(&mut self) -> &mut VirtioNetDevice {
        &mut self.device
    }

    /// Borrows the underlying DMA region handle.
    pub const fn dma(&self) -> &D {
        &self.dma
    }

    /// Returns `true` if a deferred Rx `EVENT_IDX` notify check is still pending.
    pub const fn has_pending_rx_notify(&self) -> bool {
        self.pending_rx_notify
    }

    /// Returns `true` if a deferred Tx `EVENT_IDX` notify check is still pending.
    pub const fn has_pending_tx_notify(&self) -> bool {
        self.pending_tx_notify
    }

    /// Arms `avail.used_event` on the Rx ring and re-reads `used.idx` before `PollOrHalt`.
    pub fn recheck_rx_before_halt(&self) -> Result<HaltCheck, TransportError> {
        Ok(self.device.recheck_rx_before_halt(&self.dma)?)
    }

    /// Arms `avail.used_event` on the Tx ring and re-reads `used.idx` before `PollOrHalt`.
    pub fn recheck_tx_before_halt(&self) -> Result<HaltCheck, TransportError> {
        Ok(self.device.recheck_tx_before_halt(&self.dma)?)
    }

    /// Resets both quiesced rings, pools, and pending notify flags.
    pub fn reset(&mut self) -> Result<(), TransportError> {
        self.device.reset(&self.dma)?;
        self.pending_rx_notify = false;
        self.pending_tx_notify = false;
        Ok(())
    }

    /// Unwraps and returns the underlying `(VirtioNetDevice, D)`.
    pub fn into_parts(self) -> (VirtioNetDevice, D) {
        (self.device, self.dma)
    }
}

impl<D: UntypedSliceOps> NetTokenTransport for VirtioNetAdapter<D> {
    type RxToken = virtio_guest::net::RxToken;

    fn fill_rx(&mut self) -> Result<RxFillStatus, TransportError> {
        let mut flushed_notify = false;
        if self.pending_rx_notify {
            flushed_notify = self.flush_rx_notify()?;
        }
        let in_flight_before = self.device.rx_pool().in_flight_count();
        let outcome = self.device.fill_rx(&self.dma).inspect_err(|_| {
            // If fill_rx posted at least one slot before publish_avail_and_should_notify failed,
            // remember to retry the notify check.
            if self.device.rx_pool().in_flight_count() > in_flight_before {
                self.pending_rx_notify = true;
            }
        })?;
        Ok(RxFillStatus {
            posted: outcome.posted,
            should_notify: outcome.should_notify || flushed_notify,
        })
    }

    fn poll_rx_token(
        &mut self,
    ) -> Result<Option<(Self::RxToken, VirtioNetHdr, usize)>, TransportError> {
        match self.device.poll_rx_token(&self.dma)? {
            Some(token) => {
                let hdr = token.header();
                let payload_len = token.payload_len();
                Ok(Some((token, hdr, payload_len)))
            }
            None => Ok(None),
        }
    }

    fn read_rx_payload(
        &self,
        token: &Self::RxToken,
        payload_off: usize,
        dst: &mut [u8],
    ) -> Result<(), TransportError> {
        self.device
            .read_rx_payload(&self.dma, token, payload_off, dst)
            .map_err(|err| match err {
                NetError::Frame(frame_api::FrameError::OutOfBounds) => TransportError::OutOfBounds,
                NetError::StaleToken(_) => TransportError::InvalidToken,
                other => TransportError::Virtio(other),
            })
    }

    fn repost_rx_token(&mut self, token: Self::RxToken) -> Result<bool, TransportError> {
        let slot = token.slot();
        match self.device.repost_rx_token(&self.dma, token) {
            Ok(should_notify) => {
                if self.pending_rx_notify {
                    self.pending_rx_notify = false;
                }
                Ok(should_notify)
            }
            Err(err) => {
                if self.device.rx_pool().slot_state(slot) == Some(SlotState::InFlight) {
                    // The descriptor was already pushed onto avail before the notify check failed.
                    self.pending_rx_notify = true;
                }
                Err(TransportError::from(err))
            }
        }
    }

    fn release_rx_token(&mut self, token: Self::RxToken) -> Result<(), TransportError> {
        Ok(self.device.release_rx_token(token)?)
    }

    fn submit_tx(&mut self, header: &VirtioNetHdr, payload: &[u8]) -> Result<bool, TransportError> {
        header
            .validate_tx(payload.len())
            .map_err(TransportError::InvalidHeader)?;
        if !self.can_transmit() {
            return Err(TransportError::TxBusy);
        }
        let mut flushed_notify = false;
        if self.pending_tx_notify {
            flushed_notify = self.flush_tx_notify()?;
        }
        let in_flight_before = self.device.tx_pool().in_flight_count();
        match self.device.submit_tx(&self.dma, header, payload) {
            Ok(sub) => Ok(sub.should_notify || flushed_notify),
            Err(err) => {
                if self.device.tx_pool().in_flight_count() > in_flight_before {
                    // push_avail already committed avail.idx; only the notify check failed.
                    self.pending_tx_notify = true;
                }
                Err(TransportError::from(err))
            }
        }
    }

    fn reclaim_tx(&mut self) -> Result<usize, TransportError> {
        if self.pending_tx_notify && self.device.flush_tx_notify(&self.dma).is_ok() {
            self.pending_tx_notify = false;
        }
        Ok(self.device.reclaim_tx(&self.dma)?)
    }

    fn can_transmit(&self) -> bool {
        self.device.tx_pool().free_count() > 0 && self.device.tx_ring().free_count() > 0
    }

    fn flush_rx_notify(&mut self) -> Result<bool, TransportError> {
        let should_notify = self.device.flush_rx_notify(&self.dma)?;
        self.pending_rx_notify = false;
        Ok(should_notify)
    }

    fn flush_tx_notify(&mut self) -> Result<bool, TransportError> {
        let should_notify = self.device.flush_tx_notify(&self.dma)?;
        self.pending_tx_notify = false;
        Ok(should_notify)
    }

    fn recheck_before_halt(&self) -> Result<bool, TransportError> {
        let rx = self.recheck_rx_before_halt()?;
        let tx = self.recheck_tx_before_halt()?;
        Ok(
            (self.can_transmit() && matches!(rx, HaltCheck::WorkPending { .. }))
                || matches!(tx, HaltCheck::WorkPending { .. }),
        )
    }

    fn slot_counts(&self) -> TransportSlotCounts {
        TransportSlotCounts {
            rx_free: self.device.rx_pool().free_count(),
            rx_in_flight: self.device.rx_pool().in_flight_count(),
            tx_free: self.device.tx_pool().free_count(),
            tx_in_flight: self.device.tx_pool().in_flight_count(),
        }
    }
}
