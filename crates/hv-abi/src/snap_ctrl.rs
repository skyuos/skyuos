//! Little-endian byte codecs for snapshot control queue records: `SnapAck`, `SnapRelease`,
//! and `SnapRevoke`.
//!
//! Settled in `WS05-hv-abi-shared-pages` (design §6.3).

/// Record tag byte for [`SnapAck`].
pub const SNAP_ACK_TAG: u8 = 0x01;

/// Encoded byte length of [`SnapAck`].
pub const SNAP_ACK_LEN: usize = 128;

/// Record tag byte for [`SnapRelease`].
pub const SNAP_RELEASE_TAG: u8 = 0x02;

/// Encoded byte length of [`SnapRelease`].
pub const SNAP_RELEASE_LEN: usize = 32;

/// Record tag byte for [`SnapRevoke`].
pub const SNAP_REVOKE_TAG: u8 = 0x03;

/// Encoded byte length of [`SnapRevoke`].
pub const SNAP_REVOKE_LEN: usize = 32;

/// Length of the opaque `lineage_id` field inside [`SnapAck`].
pub const SNAP_LINEAGE_ID_LEN: usize = 16;

/// Length of the opaque encoded `BlkPtr` field inside [`SnapAck`].
pub const SNAP_BLKPTR_LEN: usize = 64;

/// Error returned when encoding or decoding a snapshot control record fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapCtrlError {
    /// Input slice length did not match the record's fixed wire length.
    InvalidLen { expected: usize, actual: usize },
    /// Leading tag byte did not match the expected record type.
    InvalidTag { expected: u8, actual: u8 },
    /// Unknown [`SnapAckStatus`] byte.
    InvalidStatus(u8),
    /// Unknown [`SnapReleaseOutcome`] byte.
    InvalidOutcome(u8),
    /// Unknown [`SnapRevokeReason`] byte.
    InvalidReason(u8),
    /// One or more reserved bytes were nonzero.
    NonZeroReserved,
    /// A [`SnapAckStatus::Skipped`] record carried a nonzero `txg`, `hold_id`, or `root_blkptr`.
    SkippedWithPayload,
}

/// Completion status carried by [`SnapAck`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SnapAckStatus {
    /// TXG was committed durably and a send hold retains `root_blkptr`.
    Committed = 0,
    /// Checkpoint tick was skipped (two send holds already outstanding).
    Skipped = 1,
}

impl TryFrom<u8> for SnapAckStatus {
    type Error = SnapCtrlError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Committed),
            1 => Ok(Self::Skipped),
            other => Err(SnapCtrlError::InvalidStatus(other)),
        }
    }
}

/// Guest-to-Partition-0 acknowledgment emitted after `EV_SNAP_DOORBELL` (design §6.3).
///
/// Wire layout (128 bytes, little-endian):
/// - `[0]`: tag (`0x01`)
/// - `[1]`: [`SnapAckStatus`]
/// - `[2..8]`: reserved (`0`)
/// - `[8..24]`: `lineage_id`
/// - `[24..32]`: `txg` (`u64` LE)
/// - `[32..40]`: `hold_id` (`u64` LE)
/// - `[40..104]`: `root_blkptr` (opaque 64-byte encoded `BlkPtr`)
/// - `[104..128]`: reserved (`0`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapAck {
    pub status: SnapAckStatus,
    pub lineage_id: [u8; SNAP_LINEAGE_ID_LEN],
    pub txg: u64,
    pub hold_id: u64,
    pub root_blkptr: [u8; SNAP_BLKPTR_LEN],
}

impl SnapAck {
    /// Constructs a [`SnapAckStatus::Committed`] record.
    pub const fn committed(
        lineage_id: [u8; SNAP_LINEAGE_ID_LEN],
        txg: u64,
        hold_id: u64,
        root_blkptr: [u8; SNAP_BLKPTR_LEN],
    ) -> Self {
        Self {
            status: SnapAckStatus::Committed,
            lineage_id,
            txg,
            hold_id,
            root_blkptr,
        }
    }

    /// Constructs a [`SnapAckStatus::Skipped`] record with zeroed payload fields.
    pub const fn skipped(lineage_id: [u8; SNAP_LINEAGE_ID_LEN]) -> Self {
        Self {
            status: SnapAckStatus::Skipped,
            lineage_id,
            txg: 0,
            hold_id: 0,
            root_blkptr: [0; SNAP_BLKPTR_LEN],
        }
    }

    /// Encodes this [`SnapAck`] into 128 little-endian bytes.
    ///
    /// Rejects `Skipped` records with nonzero `txg`, `hold_id`, or `root_blkptr`.
    pub fn encode(&self) -> Result<[u8; SNAP_ACK_LEN], SnapCtrlError> {
        self.validate_payload()?;
        let mut buf = [0u8; SNAP_ACK_LEN];
        buf[0] = SNAP_ACK_TAG;
        buf[1] = self.status as u8;
        buf[8..24].copy_from_slice(&self.lineage_id);
        buf[24..32].copy_from_slice(&self.txg.to_le_bytes());
        buf[32..40].copy_from_slice(&self.hold_id.to_le_bytes());
        buf[40..104].copy_from_slice(&self.root_blkptr);
        Ok(buf)
    }

    /// Decodes a 128-byte little-endian [`SnapAck`] record.
    ///
    /// Rejects wrong length, wrong tag, unknown status, nonzero reserved bytes, and
    /// `Skipped` records with nonzero `txg`, `hold_id`, or `root_blkptr`.
    pub fn decode(bytes: &[u8]) -> Result<Self, SnapCtrlError> {
        if bytes.len() != SNAP_ACK_LEN {
            return Err(SnapCtrlError::InvalidLen {
                expected: SNAP_ACK_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0] != SNAP_ACK_TAG {
            return Err(SnapCtrlError::InvalidTag {
                expected: SNAP_ACK_TAG,
                actual: bytes[0],
            });
        }
        let status = SnapAckStatus::try_from(bytes[1])?;
        if !all_zero(&bytes[2..8]) || !all_zero(&bytes[104..128]) {
            return Err(SnapCtrlError::NonZeroReserved);
        }

        let mut lineage_id = [0u8; SNAP_LINEAGE_ID_LEN];
        lineage_id.copy_from_slice(&bytes[8..24]);

        let txg = read_u64_le(&bytes[24..32]);
        let hold_id = read_u64_le(&bytes[32..40]);

        let mut root_blkptr = [0u8; SNAP_BLKPTR_LEN];
        root_blkptr.copy_from_slice(&bytes[40..104]);

        let ack = Self {
            status,
            lineage_id,
            txg,
            hold_id,
            root_blkptr,
        };
        ack.validate_payload()?;
        Ok(ack)
    }

    fn validate_payload(&self) -> Result<(), SnapCtrlError> {
        if self.status == SnapAckStatus::Skipped
            && (self.txg != 0 || self.hold_id != 0 || !all_zero(&self.root_blkptr))
        {
            return Err(SnapCtrlError::SkippedWithPayload);
        }
        Ok(())
    }
}

/// Outcome reported by Partition 0 when releasing a snapshot send hold.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SnapReleaseOutcome {
    /// All stream blocks were read and staged successfully.
    Staged = 0,
    /// Send was cancelled by Partition 0.
    Cancelled = 1,
    /// Send aborted due to an error (e.g., I/O failure or checksum mismatch).
    Error = 2,
}

impl TryFrom<u8> for SnapReleaseOutcome {
    type Error = SnapCtrlError;

    fn try_from(value: u8) -> Result<Self, SnapCtrlError> {
        match value {
            0 => Ok(Self::Staged),
            1 => Ok(Self::Cancelled),
            2 => Ok(Self::Error),
            other => Err(SnapCtrlError::InvalidOutcome(other)),
        }
    }
}

/// Partition-0-to-guest hold release record (design §6.3).
///
/// Wire layout (32 bytes, little-endian):
/// - `[0]`: tag (`0x02`)
/// - `[1]`: [`SnapReleaseOutcome`]
/// - `[2..8]`: reserved (`0`)
/// - `[8..16]`: `hold_id` (`u64` LE)
/// - `[16..32]`: reserved (`0`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapRelease {
    pub outcome: SnapReleaseOutcome,
    pub hold_id: u64,
}

impl SnapRelease {
    /// Encodes this [`SnapRelease`] into 32 little-endian bytes.
    pub fn encode(&self) -> [u8; SNAP_RELEASE_LEN] {
        let mut buf = [0u8; SNAP_RELEASE_LEN];
        buf[0] = SNAP_RELEASE_TAG;
        buf[1] = self.outcome as u8;
        buf[8..16].copy_from_slice(&self.hold_id.to_le_bytes());
        buf
    }

    /// Decodes a 32-byte little-endian [`SnapRelease`] record.
    pub fn decode(bytes: &[u8]) -> Result<Self, SnapCtrlError> {
        if bytes.len() != SNAP_RELEASE_LEN {
            return Err(SnapCtrlError::InvalidLen {
                expected: SNAP_RELEASE_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0] != SNAP_RELEASE_TAG {
            return Err(SnapCtrlError::InvalidTag {
                expected: SNAP_RELEASE_TAG,
                actual: bytes[0],
            });
        }
        let outcome = SnapReleaseOutcome::try_from(bytes[1])?;
        if !all_zero(&bytes[2..8]) || !all_zero(&bytes[16..32]) {
            return Err(SnapCtrlError::NonZeroReserved);
        }
        Ok(Self {
            outcome,
            hold_id: read_u64_le(&bytes[8..16]),
        })
    }
}

/// Reason the guest revoked an outstanding snapshot send hold.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SnapRevokeReason {
    /// Blocks retained by holds would exceed `hold_reserve_blocks`.
    ReserveExceeded = 0,
    /// Block allocator pressure required reclaiming hold-pinned blocks.
    AllocatorPressure = 1,
    /// Guest restarted and dropped all volatile holds.
    Restart = 2,
}

impl TryFrom<u8> for SnapRevokeReason {
    type Error = SnapCtrlError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::ReserveExceeded),
            1 => Ok(Self::AllocatorPressure),
            2 => Ok(Self::Restart),
            other => Err(SnapCtrlError::InvalidReason(other)),
        }
    }
}

/// Guest-to-Partition-0 hold revocation notice (design §6.3).
///
/// Wire layout (32 bytes, little-endian):
/// - `[0]`: tag (`0x03`)
/// - `[1]`: [`SnapRevokeReason`]
/// - `[2..8]`: reserved (`0`)
/// - `[8..16]`: `hold_id` (`u64` LE)
/// - `[16..32]`: reserved (`0`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapRevoke {
    pub reason: SnapRevokeReason,
    pub hold_id: u64,
}

impl SnapRevoke {
    /// Encodes this [`SnapRevoke`] into 32 little-endian bytes.
    pub fn encode(&self) -> [u8; SNAP_REVOKE_LEN] {
        let mut buf = [0u8; SNAP_REVOKE_LEN];
        buf[0] = SNAP_REVOKE_TAG;
        buf[1] = self.reason as u8;
        buf[8..16].copy_from_slice(&self.hold_id.to_le_bytes());
        buf
    }

    /// Decodes a 32-byte little-endian [`SnapRevoke`] record.
    pub fn decode(bytes: &[u8]) -> Result<Self, SnapCtrlError> {
        if bytes.len() != SNAP_REVOKE_LEN {
            return Err(SnapCtrlError::InvalidLen {
                expected: SNAP_REVOKE_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0] != SNAP_REVOKE_TAG {
            return Err(SnapCtrlError::InvalidTag {
                expected: SNAP_REVOKE_TAG,
                actual: bytes[0],
            });
        }
        let reason = SnapRevokeReason::try_from(bytes[1])?;
        if !all_zero(&bytes[2..8]) || !all_zero(&bytes[16..32]) {
            return Err(SnapCtrlError::NonZeroReserved);
        }
        Ok(Self {
            reason,
            hold_id: read_u64_le(&bytes[8..16]),
        })
    }
}

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn read_u64_le(bytes: &[u8]) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(bytes);
    u64::from_le_bytes(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snap_ack_committed_round_trip_and_endianness() {
        let lineage = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let mut root = [0u8; SNAP_BLKPTR_LEN];
        for (i, b) in root.iter_mut().enumerate() {
            *b = i as u8;
        }
        let ack = SnapAck::committed(lineage, 0x0102_0304_0506_0708, 0x1122_3344_5566_7788, root);
        let bytes = ack.encode().unwrap();
        assert_eq!(bytes[0], SNAP_ACK_TAG);
        assert_eq!(bytes[1], 0);
        assert_eq!(&bytes[2..8], &[0; 6]);
        assert_eq!(&bytes[8..24], &lineage);
        assert_eq!(&bytes[24..32], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&bytes[32..40], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(&bytes[40..104], &root);
        assert_eq!(&bytes[104..128], &[0; 24]);
        assert_eq!(SnapAck::decode(&bytes), Ok(ack));
    }

    #[test]
    fn snap_ack_skipped_round_trip_and_rejections() {
        let lineage = [0xAA; SNAP_LINEAGE_ID_LEN];
        let skipped = SnapAck::skipped(lineage);
        let bytes = skipped.encode().unwrap();
        assert_eq!(bytes[0], SNAP_ACK_TAG);
        assert_eq!(bytes[1], 1);
        assert_eq!(SnapAck::decode(&bytes), Ok(skipped));

        // Encode rejects nonzero txg, hold_id, or root_blkptr.
        let mut bad = skipped;
        bad.txg = 1;
        assert_eq!(bad.encode(), Err(SnapCtrlError::SkippedWithPayload));

        let mut bad = skipped;
        bad.hold_id = 1;
        assert_eq!(bad.encode(), Err(SnapCtrlError::SkippedWithPayload));

        let mut bad = skipped;
        bad.root_blkptr[63] = 1;
        assert_eq!(bad.encode(), Err(SnapCtrlError::SkippedWithPayload));

        // Decode rejects nonzero txg, hold_id, or root_blkptr on Skipped.
        for idx in [24usize, 32, 40, 103] {
            let mut raw = bytes;
            raw[idx] = 1;
            assert_eq!(
                SnapAck::decode(&raw),
                Err(SnapCtrlError::SkippedWithPayload)
            );
        }
    }

    #[test]
    fn snap_ack_rejects_bad_len_tag_status_and_every_reserved_byte() {
        let ack = SnapAck::committed([0x11; 16], 42, 7, [0x22; 64]);
        let valid = ack.encode().unwrap();

        assert_eq!(
            SnapAck::decode(&valid[..SNAP_ACK_LEN - 1]),
            Err(SnapCtrlError::InvalidLen {
                expected: SNAP_ACK_LEN,
                actual: SNAP_ACK_LEN - 1
            })
        );
        let mut too_long = [0u8; SNAP_ACK_LEN + 1];
        too_long[..SNAP_ACK_LEN].copy_from_slice(&valid);
        assert_eq!(
            SnapAck::decode(&too_long),
            Err(SnapCtrlError::InvalidLen {
                expected: SNAP_ACK_LEN,
                actual: SNAP_ACK_LEN + 1
            })
        );

        let mut bad_tag = valid;
        bad_tag[0] = SNAP_RELEASE_TAG;
        assert_eq!(
            SnapAck::decode(&bad_tag),
            Err(SnapCtrlError::InvalidTag {
                expected: SNAP_ACK_TAG,
                actual: SNAP_RELEASE_TAG
            })
        );

        let mut bad_status = valid;
        bad_status[1] = 2;
        assert_eq!(
            SnapAck::decode(&bad_status),
            Err(SnapCtrlError::InvalidStatus(2))
        );

        for idx in (2..8).chain(104..128) {
            let mut bad = valid;
            bad[idx] = 0x80;
            assert_eq!(
                SnapAck::decode(&bad),
                Err(SnapCtrlError::NonZeroReserved),
                "reserved byte {idx} was not rejected"
            );
        }
    }

    #[test]
    fn snap_release_round_trip_and_rejections() {
        for (outcome, code) in [
            (SnapReleaseOutcome::Staged, 0u8),
            (SnapReleaseOutcome::Cancelled, 1u8),
            (SnapReleaseOutcome::Error, 2u8),
        ] {
            let rec = SnapRelease {
                outcome,
                hold_id: 0xDEAD_BEEF_CAFE_BABE,
            };
            let bytes = rec.encode();
            assert_eq!(bytes[0], SNAP_RELEASE_TAG);
            assert_eq!(bytes[1], code);
            assert_eq!(&bytes[2..8], &[0; 6]);
            assert_eq!(&bytes[8..16], &0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());
            assert_eq!(&bytes[16..32], &[0; 16]);
            assert_eq!(SnapRelease::decode(&bytes), Ok(rec));
        }

        let valid = SnapRelease {
            outcome: SnapReleaseOutcome::Staged,
            hold_id: 99,
        }
        .encode();

        assert_eq!(
            SnapRelease::decode(&valid[..31]),
            Err(SnapCtrlError::InvalidLen {
                expected: SNAP_RELEASE_LEN,
                actual: 31
            })
        );

        let mut bad_tag = valid;
        bad_tag[0] = SNAP_ACK_TAG;
        assert_eq!(
            SnapRelease::decode(&bad_tag),
            Err(SnapCtrlError::InvalidTag {
                expected: SNAP_RELEASE_TAG,
                actual: SNAP_ACK_TAG
            })
        );

        let mut bad_outcome = valid;
        bad_outcome[1] = 3;
        assert_eq!(
            SnapRelease::decode(&bad_outcome),
            Err(SnapCtrlError::InvalidOutcome(3))
        );

        for idx in (2..8).chain(16..32) {
            let mut bad = valid;
            bad[idx] = 1;
            assert_eq!(
                SnapRelease::decode(&bad),
                Err(SnapCtrlError::NonZeroReserved),
                "reserved byte {idx} was not rejected"
            );
        }
    }

    #[test]
    fn snap_revoke_round_trip_and_rejections() {
        for (reason, code) in [
            (SnapRevokeReason::ReserveExceeded, 0u8),
            (SnapRevokeReason::AllocatorPressure, 1u8),
            (SnapRevokeReason::Restart, 2u8),
        ] {
            let rec = SnapRevoke {
                reason,
                hold_id: 0x0123_4567_89AB_CDEF,
            };
            let bytes = rec.encode();
            assert_eq!(bytes[0], SNAP_REVOKE_TAG);
            assert_eq!(bytes[1], code);
            assert_eq!(&bytes[2..8], &[0; 6]);
            assert_eq!(&bytes[8..16], &0x0123_4567_89AB_CDEFu64.to_le_bytes());
            assert_eq!(&bytes[16..32], &[0; 16]);
            assert_eq!(SnapRevoke::decode(&bytes), Ok(rec));
        }

        let valid = SnapRevoke {
            reason: SnapRevokeReason::Restart,
            hold_id: 7,
        }
        .encode();

        assert_eq!(
            SnapRevoke::decode(&valid[..16]),
            Err(SnapCtrlError::InvalidLen {
                expected: SNAP_REVOKE_LEN,
                actual: 16
            })
        );

        let mut bad_tag = valid;
        bad_tag[0] = SNAP_RELEASE_TAG;
        assert_eq!(
            SnapRevoke::decode(&bad_tag),
            Err(SnapCtrlError::InvalidTag {
                expected: SNAP_REVOKE_TAG,
                actual: SNAP_RELEASE_TAG
            })
        );

        let mut bad_reason = valid;
        bad_reason[1] = 3;
        assert_eq!(
            SnapRevoke::decode(&bad_reason),
            Err(SnapCtrlError::InvalidReason(3))
        );

        for idx in (2..8).chain(16..32) {
            let mut bad = valid;
            bad[idx] = 0xFF;
            assert_eq!(
                SnapRevoke::decode(&bad),
                Err(SnapCtrlError::NonZeroReserved),
                "reserved byte {idx} was not rejected"
            );
        }
    }
}
