//! Local APIC (xAPIC MMIO / x2APIC MSR) register encodings, validators, timer
//! conversion math, and minimal bare-metal helpers (`HV05-smp-bringup`).
//!
//! Host builds compile purely safe, `#![no_std]`, zero-heap register logic.
//! Hardware MMIO and MSR accessors are gated strictly on
//! `cfg(all(target_arch = "x86_64", target_os = "none"))`.

/// Default physical base address of the Local APIC xAPIC MMIO register frame.
pub const LAPIC_DEFAULT_BASE: u64 = 0xFEE0_0000;

/// Architectural byte size of the xAPIC MMIO register frame (`4 KiB`).
pub const LAPIC_MMIO_SIZE: u64 = 4096;

/// Model-Specific Register address for `IA32_APIC_BASE`.
pub const IA32_APIC_BASE_MSR: u32 = 0x1B;

/// `IA32_APIC_BASE[8]`: Bootstrap Processor (BSP) flag.
pub const IA32_APIC_BASE_BSP: u64 = 1 << 8;

/// `IA32_APIC_BASE[10]`: x2APIC mode enable bit.
pub const IA32_APIC_BASE_X2APIC: u64 = 1 << 10;

/// `IA32_APIC_BASE[11]`: Local APIC global enable bit.
pub const IA32_APIC_BASE_ENABLE: u64 = 1 << 11;

/// Physical base address mask in `IA32_APIC_BASE[51:12]`.
pub const IA32_APIC_BASE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Base MSR address for x2APIC registers (`MSR = 0x800 + (mmio_offset >> 4)`).
pub const IA32_X2APIC_MSR_BASE: u32 = 0x800;

/// xAPIC MMIO offset: Local APIC ID register (`MSR 0x802`).
pub const LAPIC_REG_ID: u32 = 0x020;

/// xAPIC MMIO offset: Local APIC Version register (`MSR 0x803`).
pub const LAPIC_REG_VERSION: u32 = 0x030;

/// xAPIC MMIO offset: Task Priority Register (`MSR 0x808`).
pub const LAPIC_REG_TPR: u32 = 0x080;

/// xAPIC MMIO offset: End-Of-Interrupt register (`MSR 0x80B`).
pub const LAPIC_REG_EOI: u32 = 0x0B0;

/// xAPIC MMIO offset: Spurious Interrupt Vector Register (`MSR 0x80F`).
pub const LAPIC_REG_SVR: u32 = 0x0F0;

/// xAPIC MMIO offset: Error Status Register (`MSR 0x828`).
pub const LAPIC_REG_ESR: u32 = 0x280;

/// xAPIC MMIO offset: Interrupt Command Register low 32 bits (`MSR 0x830`, 64-bit in x2APIC).
pub const LAPIC_REG_ICR_LOW: u32 = 0x300;

/// xAPIC MMIO offset: Interrupt Command Register high 32 bits (not used in x2APIC).
pub const LAPIC_REG_ICR_HIGH: u32 = 0x310;

/// xAPIC MMIO offset: LVT Timer register (`MSR 0x832`).
pub const LAPIC_REG_LVT_TIMER: u32 = 0x320;

/// xAPIC MMIO offset: Timer Initial Count register (`MSR 0x838`).
pub const LAPIC_REG_INITIAL_COUNT: u32 = 0x380;

/// xAPIC MMIO offset: Timer Current Count register (`MSR 0x839`).
pub const LAPIC_REG_CURRENT_COUNT: u32 = 0x390;

/// xAPIC MMIO offset: Timer Divide Configuration Register (`MSR 0x83E`).
pub const LAPIC_REG_DCR: u32 = 0x3E0;

/// Maximum valid xAPIC MMIO register offset.
pub const LAPIC_REG_MAX_OFFSET: u32 = 0x3F0;

/// Default `SVR` register value (`0x1FF`: software APIC enabled, spurious vector `0xFF`).
pub const SVR: u32 = 0x1FF;

/// Default spurious interrupt vector (`0xFF`, required lower nibble `0xF` on older P6).
pub const SVR_SPURIOUS_VECTOR: u8 = 0xFF;

/// `SVR[8]`: Software APIC enable bit.
pub const SVR_APIC_ENABLE: u32 = 1 << 8;

/// Default `SVR` register value: APIC software-enabled with spurious vector `0xFF` (`0x1FF`).
pub const SVR_DEFAULT: u32 = SVR_APIC_ENABLE | (SVR_SPURIOUS_VECTOR as u32);

/// Default interrupt vector assigned to the LAPIC preemption timer (`0x40`).
pub const LAPIC_TIMER_VECTOR: u8 = 0x40;

/// `LVT[16]`: Mask bit disabling interrupt delivery.
pub const LVT_MASKED: u32 = 1 << 16;

/// `LVT_TIMER[18:17]`: One-shot timer mode (`00`).
pub const LVT_TIMER_MODE_ONE_SHOT: u32 = 0b00 << 17;

/// `LVT_TIMER[18:17]`: Periodic timer mode (`01`).
pub const LVT_TIMER_MODE_PERIODIC: u32 = 0b01 << 17;

/// `LVT_TIMER[18:17]`: TSC-Deadline timer mode (`10`).
pub const LVT_TIMER_MODE_TSC_DEADLINE: u32 = 0b10 << 17;

/// `DCR` encoding for divide-by-16 (`0b0011 = 0x3`, Intel SDM Vol. 3 Table 11-1).
pub const DCR_DIV_BY_16: u32 = 0x3;

/// `ICR[10:8]`: Fixed delivery mode (`000`).
pub const ICR_DELIVERY_FIXED: u32 = 0b000 << 8;

/// `ICR[10:8]`: INIT delivery mode (`101`).
pub const ICR_DELIVERY_INIT: u32 = 0b101 << 8;

/// `ICR[10:8]`: Start-Up IPI (SIPI) delivery mode (`110`).
pub const ICR_DELIVERY_STARTUP: u32 = 0b110 << 8;

/// `ICR[12]`: Delivery status (1 = send pending in xAPIC mode).
pub const ICR_DELIVERY_STATUS: u32 = 1 << 12;

/// `ICR[14]`: De-assert level bit (`0`).
pub const ICR_LEVEL_DEASSERT: u32 = 0;

/// `ICR[14]`: Assert level bit (`1`).
pub const ICR_LEVEL_ASSERT: u32 = 1 << 14;

/// `ICR[15]`: Edge trigger mode (`0`).
pub const ICR_TRIGGER_EDGE: u32 = 0;

/// `ICR[15]`: Level trigger mode (`1`).
pub const ICR_TRIGGER_LEVEL: u32 = 1 << 15;

/// `ICR[19:18]`: No destination shorthand (`00`, use destination APIC ID field).
pub const ICR_DEST_NO_SHORTHAND: u32 = 0b00 << 18;

/// Exclusive upper bound on SIPI 4 KiB startup page index (`< 256`, i.e., `< 1 MiB`).
pub const MAX_STARTUP_PAGE: u32 = 256;

/// Architectural 4 KiB page size for real-mode SIPI startup pages.
pub const STARTUP_PAGE_SIZE: u64 = 4096;

/// Exclusive physical address ceiling for real-mode SIPI entry (`1 MiB`).
pub const REAL_MODE_ADDR_LIMIT: u64 = (MAX_STARTUP_PAGE as u64) * STARTUP_PAGE_SIZE;

/// Nanoseconds per second used in [`ns_to_lapic_ticks`].
pub const NS_PER_SEC: u128 = 1_000_000_000;

/// Operating mode for the Local APIC timer LVT register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerMode {
    /// Timer counts down once from `INITIAL_COUNT` to zero and stops.
    OneShot,
    /// Timer reloads `INITIAL_COUNT` automatically on every expiry.
    Periodic,
}

/// Validation failure returned by Local APIC encoding and conversion helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LapicError {
    /// SIPI startup vector is `>= 256` (outside real-mode 1 MiB space).
    InvalidStartupVector(u32),
    /// Real-mode startup physical address is not 4 KiB-aligned.
    UnalignedStartupAddr(u64),
    /// Real-mode startup physical address is `>= 1 MiB`.
    StartupAddrOutOfRange(u64),
    /// Timer divide configuration register value is architecturally reserved.
    InvalidDivideConfig(u32),
    /// xAPIC MMIO register offset is out of range, unaligned, or has no x2APIC MSR.
    InvalidRegisterOffset(u32),
    /// Destination xAPIC ID is reserved/broadcast (`0xFF`).
    InvalidDestApicId(u8),
    /// Timed out waiting for the xAPIC ICR delivery-status bit to clear.
    IcrDeliveryTimeout,
}

/// Converts a 16-byte-aligned xAPIC MMIO register offset into its x2APIC MSR
/// address (`0x800 + (offset >> 4)`).
///
/// Rejects offsets above [`LAPIC_REG_MAX_OFFSET`], unaligned offsets, and
/// [`LAPIC_REG_ICR_HIGH`] (which is folded into the 64-bit `0x830` MSR in x2APIC).
#[must_use]
pub const fn x2apic_msr_for_offset(offset: u32) -> Option<u32> {
    if offset > LAPIC_REG_MAX_OFFSET || (offset & 0x0F) != 0 || offset == LAPIC_REG_ICR_HIGH {
        return None;
    }
    Some(IA32_X2APIC_MSR_BASE + (offset >> 4))
}

/// Encodes an xAPIC/x2APIC Spurious Interrupt Vector Register (`SVR`) value.
#[must_use]
pub const fn encode_svr(spurious_vector: u8, enable: bool) -> u32 {
    let en = if enable { SVR_APIC_ENABLE } else { 0 };
    en | (spurious_vector as u32)
}

/// Encodes an `LVT_TIMER` register value for `vector`, `mode`, and `masked`.
#[must_use]
pub const fn encode_lvt_timer(vector: u8, mode: TimerMode, masked: bool) -> u32 {
    let mode_bits = match mode {
        TimerMode::OneShot => LVT_TIMER_MODE_ONE_SHOT,
        TimerMode::Periodic => LVT_TIMER_MODE_PERIODIC,
    };
    let mask_bit = if masked { LVT_MASKED } else { 0 };
    (vector as u32) | mode_bits | mask_bit
}

/// Returns `true` if `dcr` is a valid architectural LAPIC timer divide encoding
/// (only bits `[3, 1, 0]` are defined; bit 2 and bits `[31:4]` must be `0`).
#[must_use]
pub const fn is_valid_dcr(dcr: u32) -> bool {
    (dcr & !0b1011) == 0
}

/// Reserved xAPIC broadcast destination ID (`0xFF`), rejected by point-to-point IPI encoders.
pub const XAPIC_BROADCAST_ID: u8 = 0xFF;

/// Encodes the xAPIC `ICR_HIGH` register value targeting `dest_apic_id`.
///
/// Rejects the reserved xAPIC broadcast ID (`0xFF`) with
/// [`LapicError::InvalidDestApicId`].
pub const fn encode_icr_high(dest_apic_id: u8) -> Result<u32, LapicError> {
    if dest_apic_id == XAPIC_BROADCAST_ID {
        return Err(LapicError::InvalidDestApicId(dest_apic_id));
    }
    Ok((dest_apic_id as u32) << 24)
}

/// Encodes an x2APIC 64-bit `ICR` MSR value from `dest_apic_id` and `icr_low`.
#[must_use]
pub const fn encode_x2apic_icr(dest_apic_id: u32, icr_low: u32) -> u64 {
    ((dest_apic_id as u64) << 32) | (icr_low as u64)
}

/// Encodes an xAPIC `(icr_low, icr_high)` pair for an INIT IPI.
///
/// When `assert` is `true`, emits INIT level-assert (`0x0000_C500`); when `false`,
/// emits INIT level-deassert (`0x0000_8500`) per Intel SDM Vol. 3A §8.4.4.1.
/// Rejects `0xFF` broadcast destination IDs.
pub const fn encode_init_icr(dest_apic_id: u8, assert: bool) -> Result<(u32, u32), LapicError> {
    let high = match encode_icr_high(dest_apic_id) {
        Ok(h) => h,
        Err(err) => return Err(err),
    };
    let level = if assert {
        ICR_LEVEL_ASSERT
    } else {
        ICR_LEVEL_DEASSERT
    };
    let low = ICR_DEST_NO_SHORTHAND | ICR_TRIGGER_LEVEL | level | ICR_DELIVERY_INIT;
    Ok((low, high))
}

/// Validates a real-mode SIPI startup physical address and returns its 4 KiB
/// page number (`0..=255`).
pub const fn startup_page_from_phys(phys_addr: u64) -> Result<u8, LapicError> {
    if (phys_addr & (STARTUP_PAGE_SIZE - 1)) != 0 {
        return Err(LapicError::UnalignedStartupAddr(phys_addr));
    }
    if phys_addr >= REAL_MODE_ADDR_LIMIT {
        return Err(LapicError::StartupAddrOutOfRange(phys_addr));
    }
    Ok((phys_addr / STARTUP_PAGE_SIZE) as u8)
}

/// Encodes an xAPIC `(icr_low, icr_high)` pair for a SIPI targeting
/// `startup_page`, rejecting `0xFF` broadcast IDs and any vector `>= 256`.
pub const fn encode_sipi_icr(
    dest_apic_id: u8,
    startup_page: u32,
) -> Result<(u32, u32), LapicError> {
    let high = match encode_icr_high(dest_apic_id) {
        Ok(h) => h,
        Err(err) => return Err(err),
    };
    if startup_page >= MAX_STARTUP_PAGE {
        return Err(LapicError::InvalidStartupVector(startup_page));
    }
    let low = ICR_DEST_NO_SHORTHAND
        | ICR_TRIGGER_EDGE
        | ICR_LEVEL_ASSERT
        | ICR_DELIVERY_STARTUP
        | startup_page;
    Ok((low, high))
}

/// Validates `phys_addr` (4 KiB-aligned and `< 1 MiB`) and `dest_apic_id`
/// (`!= 0xFF`) and encodes the xAPIC `(icr_low, icr_high)` SIPI pair.
pub const fn encode_sipi_icr_for_addr(
    dest_apic_id: u8,
    phys_addr: u64,
) -> Result<(u32, u32), LapicError> {
    match startup_page_from_phys(phys_addr) {
        Ok(page) => encode_sipi_icr(dest_apic_id, page as u32),
        Err(err) => Err(err),
    }
}

/// Returns how many times per second a timer counts down, or `None` if it is not
/// counting.
///
/// The host can stop this core at any time, also between reading the clock and
/// reading the timer. So this reads the clock before and after the timer, and
/// measures again if that took too long to say when the timer had its value.
pub fn timer_hz_with(
    mut now_ns: impl FnMut() -> u64,
    mut count: impl FnMut() -> u32,
) -> Option<u64> {
    const INTERVAL_NS: u64 = 1_000_000;
    const MAX_ERROR_NS: u64 = INTERVAL_NS / 50;
    const TRIES: u32 = 1000;

    // Returns the timer's value, when it had it at the earliest, and how much later
    // at most.
    let mut read = || {
        let before = now_ns();
        let value = count();
        (value, before, now_ns().saturating_sub(before))
    };
    let mut best: Option<(u64, u64)> = None;
    let mut first = read();
    for _ in 0..TRIES {
        let mut last = read();
        while last.1.saturating_sub(first.1) < INTERVAL_NS {
            core::hint::spin_loop();
            last = read();
        }
        let ticks = first.0.checked_sub(last.0).filter(|&t| t > 0 && last.0 > 0);
        let error_ns = first.2.saturating_add(last.2);
        if let Some(ticks) = ticks {
            // Both values are read somewhere in the middle.
            let ns = (last.1 + last.2 / 2).saturating_sub(first.1 + first.2 / 2);
            let hz = u128::from(ticks) * NS_PER_SEC / u128::from(ns.max(1));
            let hz = u64::try_from(hz).ok().filter(|&hz| hz > 0)?;
            if best.is_none_or(|(_, error)| error_ns < error) {
                best = Some((hz, error_ns));
            }
        }
        if error_ns <= MAX_ERROR_NS {
            break;
        }
        first = last;
    }
    best.map(|(hz, _)| hz)
}

/// Converts a duration in nanoseconds to LAPIC timer ticks using overflow-safe
/// `u128` fixed-point arithmetic (`floor(duration_ns * timer_hz / 1_000_000_000)`).
///
/// Returns `None` if `timer_hz == 0` or if the resulting tick count exceeds
/// `u32::MAX` (the width of `LAPIC_REG_INITIAL_COUNT`).
///
/// Callers programming a live timer should handle the sub-tick case where
/// `duration_ns > 0` yields `Some(0)` (since writing `0` disarms the timer).
#[must_use]
pub const fn ns_to_lapic_ticks(duration_ns: u64, timer_hz: u64) -> Option<u32> {
    if timer_hz == 0 {
        return None;
    }
    // u64::MAX * u64::MAX < u128::MAX, so this product never overflows.
    let ticks = ((duration_ns as u128) * (timer_hz as u128)) / NS_PER_SEC;
    if ticks > (u32::MAX as u128) {
        return None;
    }
    Some(ticks as u32)
}

/// Minimal register-access seam for issuing Local APIC ICR sequences.
///
/// Implemented by bare-metal `Lapic` and by mock register arrays in host tests.
pub trait IcrAccess {
    /// Reads a 32-bit xAPIC register at `offset`.
    fn read_reg(&self, offset: u32) -> u32;
    /// Writes `value` to the 32-bit xAPIC register at `offset`.
    fn write_reg(&self, offset: u32, value: u32);
}

/// Waits up to `max_spins` iterations for `ICR_LOW[12]` (delivery status) to clear.
pub fn wait_icr_idle_with<A: IcrAccess + ?Sized>(access: &A, max_spins: u64) -> bool {
    for _ in 0..max_spins {
        if (access.read_reg(LAPIC_REG_ICR_LOW) & ICR_DELIVERY_STATUS) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Issues the INIT-SIPI-SIPI startup sequence through `access`, rejecting `0xFF`
/// broadcast IDs, invalid/unaligned/`>= 1 MiB` startup addresses, and ICR delivery timeouts.
///
/// Note: callers on bare metal should supply a calibrated delay for the 10 ms
/// INIT-to-SIPI and 200 µs SIPI-to-SIPI intervals per Intel SDM Vol. 3A §8.4.4.1.
pub fn send_init_sipi_sipi_with<A: IcrAccess + ?Sized, D: FnMut(u64)>(
    access: &A,
    dest_apic_id: u8,
    startup_phys_addr: u64,
    mut delay: D,
) -> Result<(), LapicError> {
    let (sipi_low, sipi_high) = encode_sipi_icr_for_addr(dest_apic_id, startup_phys_addr)?;
    let (init_assert_low, init_high) = encode_init_icr(dest_apic_id, true)?;
    let (init_deassert_low, _) = encode_init_icr(dest_apic_id, false)?;

    if !wait_icr_idle_with(access, 100_000) {
        return Err(LapicError::IcrDeliveryTimeout);
    }
    access.write_reg(LAPIC_REG_ESR, 0);
    access.write_reg(LAPIC_REG_ICR_HIGH, init_high);
    access.write_reg(LAPIC_REG_ICR_LOW, init_assert_low);
    if !wait_icr_idle_with(access, 100_000) {
        return Err(LapicError::IcrDeliveryTimeout);
    }
    access.write_reg(LAPIC_REG_ICR_HIGH, init_high);
    access.write_reg(LAPIC_REG_ICR_LOW, init_deassert_low);
    if !wait_icr_idle_with(access, 100_000) {
        return Err(LapicError::IcrDeliveryTimeout);
    }
    delay(100_000);

    access.write_reg(LAPIC_REG_ICR_HIGH, sipi_high);
    access.write_reg(LAPIC_REG_ICR_LOW, sipi_low);
    if !wait_icr_idle_with(access, 100_000) {
        return Err(LapicError::IcrDeliveryTimeout);
    }
    delay(20_000);

    access.write_reg(LAPIC_REG_ICR_HIGH, sipi_high);
    access.write_reg(LAPIC_REG_ICR_LOW, sipi_low);
    if !wait_icr_idle_with(access, 100_000) {
        return Err(LapicError::IcrDeliveryTimeout);
    }
    Ok(())
}

/// Bare-metal Local APIC handle supporting xAPIC MMIO access.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[derive(Clone, Copy, Debug)]
pub struct Lapic {
    mmio_base: usize,
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl IcrAccess for Lapic {
    fn read_reg(&self, offset: u32) -> u32 {
        Lapic::read_reg(self, offset)
    }

    fn write_reg(&self, offset: u32, value: u32) {
        Lapic::write_reg(self, offset, value);
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl Lapic {
    /// Constructs a [`Lapic`] handle backed by the uncacheable xAPIC MMIO page
    /// mapped at `mmio_base`.
    ///
    /// # Safety
    ///
    /// Caller must run at CPL0 with the 4 KiB xAPIC MMIO register frame mapped
    /// writable, non-executable, and uncacheable (`PCD | PWT`, `U/S = 0`) at
    /// `mmio_base`.
    #[must_use]
    pub const unsafe fn from_mmio_base(mmio_base: u64) -> Self {
        Self {
            mmio_base: mmio_base as usize,
        }
    }

    /// Reads a 32-bit xAPIC register at `offset`.
    #[must_use]
    pub fn read_reg(&self, offset: u32) -> u32 {
        assert!(offset <= LAPIC_REG_MAX_OFFSET && (offset & 0x0F) == 0);
        // Safety: constructor guarantees `mmio_base` maps the valid xAPIC MMIO frame.
        unsafe { core::ptr::read_volatile((self.mmio_base + offset as usize) as *const u32) }
    }

    /// Writes `value` to the 32-bit xAPIC register at `offset`.
    pub fn write_reg(&self, offset: u32, value: u32) {
        assert!(offset <= LAPIC_REG_MAX_OFFSET && (offset & 0x0F) == 0);
        // Safety: constructor guarantees `mmio_base` maps the valid xAPIC MMIO frame.
        unsafe {
            core::ptr::write_volatile((self.mmio_base + offset as usize) as *mut u32, value);
        }
    }

    /// Reads the current core's xAPIC ID (`ID[31:24]`).
    #[must_use]
    pub fn apic_id(&self) -> u8 {
        (self.read_reg(LAPIC_REG_ID) >> 24) as u8
    }

    /// Enables the Local APIC software flag in `SVR` with `spurious_vector`.
    pub fn enable_svr(&self, spurious_vector: u8) {
        self.write_reg(LAPIC_REG_SVR, encode_svr(spurious_vector, true));
    }

    /// Programs the Local APIC timer (`DCR`, `LVT_TIMER`, and `INITIAL_COUNT`).
    pub fn configure_timer(
        &self,
        dcr: u32,
        vector: u8,
        mode: TimerMode,
        masked: bool,
        initial_count: u32,
    ) -> Result<(), LapicError> {
        if !is_valid_dcr(dcr) {
            return Err(LapicError::InvalidDivideConfig(dcr));
        }
        self.write_reg(LAPIC_REG_DCR, dcr);
        self.write_reg(LAPIC_REG_LVT_TIMER, encode_lvt_timer(vector, mode, masked));
        self.write_reg(LAPIC_REG_INITIAL_COUNT, initial_count);
        Ok(())
    }

    /// Measures how many times per second the timer counts with the divider `dcr`,
    /// against the clock `now_ns`. That takes about a millisecond. The timer stays off.
    pub fn measure_timer_hz(
        &self,
        dcr: u32,
        vector: u8,
        now_ns: impl FnMut() -> u64,
    ) -> Result<u64, LapicError> {
        self.configure_timer(dcr, vector, TimerMode::OneShot, true, u32::MAX)?;
        let hz = timer_hz_with(now_ns, || self.timer_current_count());
        self.write_reg(LAPIC_REG_INITIAL_COUNT, 0);
        hz.ok_or(LapicError::InvalidDivideConfig(dcr))
    }

    /// Reads the timer's current countdown value.
    #[must_use]
    pub fn timer_current_count(&self) -> u32 {
        self.read_reg(LAPIC_REG_CURRENT_COUNT)
    }

    /// Signals End-Of-Interrupt (`EOI`) to the Local APIC.
    pub fn send_eoi(&self) {
        self.write_reg(LAPIC_REG_EOI, 0);
    }

    /// Waits up to `max_spins` iterations for the xAPIC ICR delivery-status bit to clear.
    pub fn wait_icr_idle(&self, max_spins: u64) -> bool {
        wait_icr_idle_with(self, max_spins)
    }

    /// Writes an `(icr_low, icr_high)` pair to the xAPIC Interrupt Command Register.
    pub fn write_icr(&self, icr_low: u32, icr_high: u32) {
        self.write_reg(LAPIC_REG_ICR_HIGH, icr_high);
        self.write_reg(LAPIC_REG_ICR_LOW, icr_low);
    }

    /// Sends the INIT-SIPI-SIPI startup sequence to `dest_apic_id` targeting
    /// `startup_phys_addr` (validated `< 1 MiB` and 4 KiB-aligned).
    ///
    /// Note: uses uncalibrated `spin_delay` pauses (~0.3–1.3 ms on fast x86-64
    /// cores). Replace with a calibrated timer delay (10 ms INIT-to-SIPI,
    /// 200 µs SIPI-to-SIPI per Intel SDM Vol. 3A §8.4.4.1 / §9.4.4.1) once
    /// calibrated timer delays are available.
    pub fn send_init_sipi_sipi(
        &self,
        dest_apic_id: u8,
        startup_phys_addr: u64,
    ) -> Result<(), LapicError> {
        send_init_sipi_sipi_with(self, dest_apic_id, startup_phys_addr, spin_delay)
    }
}

/// Reads `IA32_APIC_BASE` MSR (`0x1B`).
///
/// # Safety
///
/// Caller must run at CPL0 on a CPU with a Local APIC.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[must_use]
pub unsafe fn read_apic_base_msr() -> u64 {
    let lo: u32;
    let hi: u32;
    core::arch::asm!(
        "rdmsr",
        in("ecx") IA32_APIC_BASE_MSR,
        out("eax") lo,
        out("edx") hi,
        options(nomem, nostack, preserves_flags),
    );
    (u64::from(hi) << 32) | u64::from(lo)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn spin_delay(iters: u64) {
    for _ in 0..iters {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use super::*;

    #[test]
    fn svr_and_msr_offsets_match_xapic_and_x2apic_spec() {
        assert_eq!(SVR, 0x1FF);
        assert_eq!(SVR_DEFAULT, 0x1FF);
        assert_eq!(encode_svr(0xFF, true), 0x1FF);
        assert_eq!(encode_svr(0xFF, false), 0x0FF);
        assert_eq!(encode_svr(0x0F, true), 0x10F);

        assert_eq!(x2apic_msr_for_offset(LAPIC_REG_ID), Some(0x802));
        assert_eq!(x2apic_msr_for_offset(LAPIC_REG_EOI), Some(0x80B));
        assert_eq!(x2apic_msr_for_offset(LAPIC_REG_SVR), Some(0x80F));
        assert_eq!(x2apic_msr_for_offset(LAPIC_REG_ICR_LOW), Some(0x830));
        assert_eq!(x2apic_msr_for_offset(LAPIC_REG_ICR_HIGH), None);
        assert_eq!(x2apic_msr_for_offset(LAPIC_REG_LVT_TIMER), Some(0x832));
        assert_eq!(x2apic_msr_for_offset(LAPIC_REG_INITIAL_COUNT), Some(0x838));
        assert_eq!(x2apic_msr_for_offset(LAPIC_REG_CURRENT_COUNT), Some(0x839));
        assert_eq!(x2apic_msr_for_offset(LAPIC_REG_DCR), Some(0x83E));
        assert_eq!(x2apic_msr_for_offset(0x0F4), None); // unaligned
        assert_eq!(x2apic_msr_for_offset(0x400), None); // past max
    }

    #[test]
    fn lvt_timer_and_dcr_encodings() {
        assert_eq!(
            encode_lvt_timer(0x40, TimerMode::OneShot, false),
            0x0000_0040
        );
        assert_eq!(
            encode_lvt_timer(0x40, TimerMode::OneShot, true),
            0x0001_0040
        );
        assert_eq!(
            encode_lvt_timer(0x41, TimerMode::Periodic, false),
            0x0002_0041
        );
        assert_eq!(
            encode_lvt_timer(0x41, TimerMode::Periodic, true),
            0x0003_0041
        );

        assert_eq!(DCR_DIV_BY_16, 0x3);
        assert!(is_valid_dcr(DCR_DIV_BY_16));
        assert!(is_valid_dcr(0x0)); // div-by-2
        assert!(is_valid_dcr(0xB)); // div-by-1
        assert!(is_valid_dcr(0xA)); // div-by-128
        assert!(!is_valid_dcr(0x4)); // bit 2 reserved
        assert!(!is_valid_dcr(0x10)); // bit 4 reserved
    }

    #[test]
    fn init_and_sipi_icr_encodings_and_validators() {
        assert_eq!(encode_icr_high(0), Ok(0x0000_0000));
        assert_eq!(encode_icr_high(0xFE), Ok(0xFE00_0000));
        assert_eq!(
            encode_icr_high(0xFF),
            Err(LapicError::InvalidDestApicId(0xFF))
        );
        assert_eq!(encode_init_icr(3, true), Ok((0x0000_C500, 0x0300_0000)));
        assert_eq!(encode_init_icr(3, false), Ok((0x0000_8500, 0x0300_0000)));
        assert_eq!(
            encode_init_icr(0xFF, true),
            Err(LapicError::InvalidDestApicId(0xFF))
        );
        assert_eq!(
            encode_sipi_icr(0xFF, 0x08),
            Err(LapicError::InvalidDestApicId(0xFF))
        );
        assert_eq!(
            encode_sipi_icr_for_addr(0xFF, 0x8000),
            Err(LapicError::InvalidDestApicId(0xFF))
        );

        assert_eq!(startup_page_from_phys(0x0000), Ok(0));
        assert_eq!(startup_page_from_phys(0x8000), Ok(8));
        assert_eq!(startup_page_from_phys(0xFF000), Ok(0xFF));
        assert_eq!(
            startup_page_from_phys(0x8001),
            Err(LapicError::UnalignedStartupAddr(0x8001))
        );
        assert_eq!(
            startup_page_from_phys(0x10_0000),
            Err(LapicError::StartupAddrOutOfRange(0x10_0000))
        );
        assert_eq!(
            startup_page_from_phys(0x20_0000),
            Err(LapicError::StartupAddrOutOfRange(0x20_0000))
        );

        assert_eq!(encode_sipi_icr(5, 0x08), Ok((0x0000_4608, 0x0500_0000)));
        assert_eq!(
            encode_sipi_icr_for_addr(5, 0x8000),
            Ok((0x0000_4608, 0x0500_0000))
        );
        assert_eq!(
            encode_sipi_icr(5, 256),
            Err(LapicError::InvalidStartupVector(256))
        );
        assert_eq!(
            encode_sipi_icr(5, u32::MAX),
            Err(LapicError::InvalidStartupVector(u32::MAX))
        );
        assert_eq!(
            encode_sipi_icr_for_addr(5, 0x10_0000),
            Err(LapicError::StartupAddrOutOfRange(0x10_0000))
        );
        assert_eq!(
            encode_sipi_icr_for_addr(5, 0x8100),
            Err(LapicError::UnalignedStartupAddr(0x8100))
        );

        assert_eq!(
            encode_x2apic_icr(0x1234_5678, 0x0000_4608),
            0x1234_5678_0000_4608
        );
    }

    #[test]
    fn mock_icr_init_sipi_sipi_sequence_and_timeout() {
        use core::cell::RefCell;

        struct MockIcr {
            writes: RefCell<[(u32, u32); 16]>,
            write_len: Cell<usize>,
            always_busy: bool,
        }

        impl IcrAccess for MockIcr {
            fn read_reg(&self, offset: u32) -> u32 {
                if offset == LAPIC_REG_ICR_LOW && self.always_busy {
                    ICR_DELIVERY_STATUS
                } else {
                    0
                }
            }

            fn write_reg(&self, offset: u32, value: u32) {
                let idx = self.write_len.get();
                self.writes.borrow_mut()[idx] = (offset, value);
                self.write_len.set(idx + 1);
            }
        }

        let mock = MockIcr {
            writes: RefCell::new([(0, 0); 16]),
            write_len: Cell::new(0),
            always_busy: false,
        };
        let mut delays = [0u64; 4];
        let mut delay_count = 0usize;

        let res = send_init_sipi_sipi_with(&mock, 1, 0x8000, |d| {
            delays[delay_count] = d;
            delay_count += 1;
        });
        assert_eq!(res, Ok(()));
        assert_eq!(delay_count, 2);
        assert_eq!(delays[0], 100_000);
        assert_eq!(delays[1], 20_000);

        let expected = [
            (LAPIC_REG_ESR, 0),
            (LAPIC_REG_ICR_HIGH, 0x0100_0000),
            (LAPIC_REG_ICR_LOW, 0x0000_C500), // INIT assert
            (LAPIC_REG_ICR_HIGH, 0x0100_0000),
            (LAPIC_REG_ICR_LOW, 0x0000_8500), // INIT de-assert
            (LAPIC_REG_ICR_HIGH, 0x0100_0000),
            (LAPIC_REG_ICR_LOW, 0x0000_4608), // SIPI 1 (vector 0x08)
            (LAPIC_REG_ICR_HIGH, 0x0100_0000),
            (LAPIC_REG_ICR_LOW, 0x0000_4608), // SIPI 2 (vector 0x08)
        ];
        assert_eq!(mock.write_len.get(), expected.len());
        assert_eq!(&mock.writes.borrow()[..expected.len()], &expected);

        // Broadcast 0xFF fails before any MMIO write.
        let bcast = MockIcr {
            writes: RefCell::new([(0, 0); 16]),
            write_len: Cell::new(0),
            always_busy: false,
        };
        assert_eq!(
            send_init_sipi_sipi_with(&bcast, 0xFF, 0x8000, |_| {}),
            Err(LapicError::InvalidDestApicId(0xFF))
        );
        assert_eq!(bcast.write_len.get(), 0);

        // Busy ICR times out cleanly without issuing any write.
        let busy = MockIcr {
            writes: RefCell::new([(0, 0); 16]),
            write_len: Cell::new(0),
            always_busy: true,
        };
        assert_eq!(
            send_init_sipi_sipi_with(&busy, 1, 0x8000, |_| {}),
            Err(LapicError::IcrDeliveryTimeout)
        );
        assert_eq!(busy.write_len.get(), 0);
    }

    #[test]
    fn timer_frequency_is_right_if_the_host_stops_the_core() {
        const HZ: u64 = 62_500_000;
        // Reading the clock takes 50 ns and reading the timer 2 µs. The host stops the
        // core for `pause_ns` just before or after some of the reads.
        for pause_ns in [0, 5_000_000, 80_000_000] {
            for paused in 0..8 {
                let (time_ns, reads) = (Cell::new(1_000_000u64), Cell::new(0));
                let pass = |ns: u64| {
                    let pause = if reads.replace(reads.get() + 1) == paused {
                        pause_ns
                    } else {
                        0
                    };
                    time_ns.set(time_ns.get() + ns + pause);
                    time_ns.get()
                };
                let count = || {
                    pass(1000);
                    let ticks = u128::from(time_ns.get()) * u128::from(HZ) / NS_PER_SEC;
                    time_ns.set(time_ns.get() + 1000);
                    u32::MAX - ticks as u32
                };
                let hz = timer_hz_with(|| pass(50), count).unwrap();
                assert!(
                    hz.abs_diff(HZ) < HZ / 50,
                    "{hz} with {pause_ns} at {paused}"
                );
            }
        }
        // A timer that doesn't count.
        let time_ns = Cell::new(0);
        let now_ns = || time_ns.replace(time_ns.get() + 10_000);
        assert_eq!(timer_hz_with(now_ns, || 0), None);
        assert_eq!(timer_hz_with(now_ns, || u32::MAX), None);
    }

    #[test]
    fn ns_to_lapic_ticks_math_and_guards() {
        // Zero frequency guard.
        assert_eq!(ns_to_lapic_ticks(2_000_000, 0), None);
        // Zero duration yields 0 ticks when frequency is valid.
        assert_eq!(ns_to_lapic_ticks(0, 1_000_000_000), Some(0));
        // 2 ms at 1 GHz = 2_000_000 ticks.
        assert_eq!(ns_to_lapic_ticks(2_000_000, 1_000_000_000), Some(2_000_000));
        // 2 ms at 62.5 MHz (1 GHz / 16) = 125_000 ticks.
        assert_eq!(ns_to_lapic_ticks(2_000_000, 62_500_000), Some(125_000));
        // Sub-tick floor division.
        assert_eq!(ns_to_lapic_ticks(1, 100_000_000), Some(0));
        // Exact u32::MAX boundary.
        assert_eq!(
            ns_to_lapic_ticks(u64::from(u32::MAX), 1_000_000_000),
            Some(u32::MAX)
        );
        // Overflow beyond u32::MAX returns None.
        assert_eq!(
            ns_to_lapic_ticks(u64::from(u32::MAX) + 1, 1_000_000_000),
            None
        );
        // Huge u64 inputs do not panic or overflow u128 intermediate.
        assert_eq!(ns_to_lapic_ticks(u64::MAX, u64::MAX), None);
        assert_eq!(ns_to_lapic_ticks(u64::MAX, 1), None);
    }
}
