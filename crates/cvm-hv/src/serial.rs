//! Polled 16550 UART serial console driver (COM1 at `0x3F8`).

use core::fmt;

use crate::COM1_PORT;

/// Transmit/receive data register offset (DLAB = 0) or divisor low byte (DLAB = 1).
pub const REG_DATA: u16 = 0;
/// Interrupt enable register offset (DLAB = 0) or divisor high byte (DLAB = 1).
pub const REG_IER: u16 = 1;
/// FIFO control register offset (write-only).
pub const REG_FCR: u16 = 2;
/// Line control register offset.
pub const REG_LCR: u16 = 3;
/// Modem control register offset.
pub const REG_MCR: u16 = 4;
/// Line status register offset.
pub const REG_LSR: u16 = 5;

/// Baud-rate divisor for 115,200 bps on a 1.8432 MHz UART clock.
pub const UART_DIVISOR_115200: u16 = 1;

/// LCR bit enabling access to the baud-rate divisor latch registers.
pub const LCR_DLAB: u8 = 0x80;
/// LCR value for 8 data bits, no parity, 1 stop bit (8N1).
pub const LCR_8N1: u8 = 0x03;
/// FCR value enabling FIFOs, clearing Rx/Tx queues, and setting a 14-byte threshold.
pub const FCR_ENABLE_CLEAR_14B: u8 = 0xC7;
/// MCR value asserting DTR, RTS, and OUT2.
pub const MCR_DTR_RTS_OUT2: u8 = 0x0B;
/// LSR bit indicating the transmitter holding register is empty.
pub const LSR_TX_EMPTY: u8 = 0x20;

/// Returns `true` when the UART line status register reports an empty transmit
/// holding register.
#[must_use]
pub const fn lsr_tx_empty(lsr: u8) -> bool {
    (lsr & LSR_TX_EMPTY) != 0
}

/// Polled 16550-compatible serial port handle.
#[derive(Clone, Copy, Debug)]
pub struct SerialPort {
    base: u16,
}

impl SerialPort {
    /// Creates a handle for a 16550 UART rooted at I/O port `base`.
    #[must_use]
    pub const fn new(base: u16) -> Self {
        Self { base }
    }

    /// Creates a handle for COM1 (`0x3F8`).
    #[must_use]
    pub const fn com1() -> Self {
        Self::new(COM1_PORT)
    }

    /// Returns the I/O port base address.
    #[must_use]
    pub const fn base(self) -> u16 {
        self.base
    }

    /// Configures the UART for polled 115,200 8N1 operation.
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    pub fn init(&mut self) {
        let base = self.base;
        let div_lo = (UART_DIVISOR_115200 & 0xFF) as u8;
        let div_hi = (UART_DIVISOR_115200 >> 8) as u8;
        // Safety: caller targets bare-metal x86_64 where COM1_PORT / base is
        // the configured 16550 UART port range.
        unsafe {
            crate::outb(base + REG_IER, 0x00); // disable interrupts
            crate::outb(base + REG_LCR, LCR_DLAB); // enable divisor latch
            crate::outb(base + REG_DATA, div_lo);
            crate::outb(base + REG_IER, div_hi);
            crate::outb(base + REG_LCR, LCR_8N1); // 8N1, clear DLAB
            crate::outb(base + REG_FCR, FCR_ENABLE_CLEAR_14B);
            crate::outb(base + REG_MCR, MCR_DTR_RTS_OUT2);
        }
    }

    /// Busy-waits until the transmit holding register is empty, then writes `byte`.
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    pub fn write_byte(&mut self, byte: u8) {
        let base = self.base;
        // Safety: reading LSR and writing the data register at `base` are valid
        // 16550 UART operations on bare-metal x86_64.
        unsafe {
            while !lsr_tx_empty(crate::inb(base + REG_LSR)) {
                core::hint::spin_loop();
            }
            crate::outb(base + REG_DATA, byte);
        }
    }

    /// Writes a UTF-8 string, translating LF (`\n`) to CRLF (`\r\n`).
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    pub fn write_str_crlf(&mut self, s: &str) {
        for byte in s.bytes() {
            if byte == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(byte);
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl fmt::Write for SerialPort {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_str_crlf(s);
        Ok(())
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
impl fmt::Write for SerialPort {
    fn write_str(&mut self, _s: &str) -> fmt::Result {
        Ok(())
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
static COM1_INITIALIZED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Initializes COM1 (`0x3F8`) for polled 115,200 8N1 output.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn init_com1() {
    let mut port = SerialPort::com1();
    port.init();
    COM1_INITIALIZED.store(true, core::sync::atomic::Ordering::Release);
}

/// Writes formatted text to COM1, initializing the UART first if needed.
///
/// Lock-free so it can be called safely from early boot and panic handlers.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn write_fmt(args: fmt::Arguments<'_>) {
    if !COM1_INITIALIZED.load(core::sync::atomic::Ordering::Acquire) {
        init_com1();
    }
    let mut port = SerialPort::com1();
    let _ = fmt::Write::write_fmt(&mut port, args);
}

/// Writes a string slice to COM1, initializing the UART first if needed.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn write_str(s: &str) {
    if !COM1_INITIALIZED.load(core::sync::atomic::Ordering::Acquire) {
        init_com1();
    }
    let mut port = SerialPort::com1();
    port.write_str_crlf(s);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn com1_defaults_and_lsr_check() {
        let port = SerialPort::com1();
        assert_eq!(port.base(), 0x3F8);
        assert_eq!(REG_LSR, 5);
        assert!(lsr_tx_empty(0x20));
        assert!(lsr_tx_empty(0x60));
        assert!(!lsr_tx_empty(0x00));
        assert!(!lsr_tx_empty(0x01));
    }

    #[test]
    fn host_fmt_write_is_noop() {
        use core::fmt::Write;
        let mut port = SerialPort::com1();
        assert!(writeln!(port, "host check {}", 42).is_ok());
    }
}
