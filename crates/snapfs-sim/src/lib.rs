//! Host crash-injection and simulation harnesses for `SnapFS`.

#![forbid(unsafe_code)]

pub mod blockdev;
pub mod prng;

pub use blockdev::{
    CrashPoint, CrashRecorder, FaultPlan, FaultRule, FaultTarget, OpKind, PendingWrite,
    SimBlockDev, SubsetPolicy,
};
pub use prng::SeededRng;
