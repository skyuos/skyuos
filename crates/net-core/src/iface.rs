//! Point-to-point L3 [`smoltcp::iface::Interface`] builder and polling helper.

use hv_abi::BootInfo;
use smoltcp::iface::{Config, Interface, PollResult, SocketSet};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpCidr, Ipv4Address, Ipv4Cidr};

use crate::config::{L3Config, L3ConfigError};
use crate::device::NetDevice;
use crate::transport::NetTokenTransport;

/// Converts monotonic nanoseconds (e.g. from `VcpuSharedState`) into a non-negative
/// `smoltcp` [`Instant`] at microsecond resolution, saturating at `i64::MAX`.
pub fn instant_from_nanos(monotonic_ns: u64) -> Instant {
    let micros = monotonic_ns / 1_000;
    let clamped = if micros > i64::MAX as u64 {
        i64::MAX
    } else {
        micros as i64
    };
    Instant::from_micros(clamped)
}

/// Configured `smoltcp` IP-medium (`Medium::Ip`) interface bound to an [`L3Config`].
///
/// Uses `smoltcp 0.14.0`'s `segmentation-offload` hook exposed by [`NetDevice`] so TCP emits
/// and consumes up to 64 KiB (`65_524`-byte) `GSO_TCPV4` super-segments while UDP and ICMP
/// stay bounded by `ext_mtu`.
pub struct L3Interface {
    config: L3Config,
    iface: Interface,
}

impl L3Interface {
    /// Validates `boot_info` and builds an [`L3Interface`] assigned `ipv4_addr/ipv4_prefix_len`
    /// with default IPv4 gateway `ipv4_gateway`.
    ///
    /// Callers must supply unpredictable per-boot entropy for `random_seed`.
    ///
    /// ```compile_fail
    /// use hv_abi::BootInfo;
    /// use net_core::{L3Interface, NetDevice};
    /// fn missing_seed<T: net_core::NetTokenTransport>(bi: &BootInfo, dev: &mut NetDevice<T>) {
    ///     let _ = L3Interface::from_boot_info(bi, dev, smoltcp::time::Instant::from_millis(0));
    /// }
    /// ```
    pub fn from_boot_info<T: NetTokenTransport>(
        boot_info: &BootInfo,
        random_seed: u64,
        device: &mut NetDevice<T>,
        now: Instant,
    ) -> Result<Self, L3ConfigError> {
        let config = L3Config::from_boot_info(boot_info, random_seed)?;
        Self::new(config, device, now)
    }

    /// Builds an [`L3Interface`] from a validated [`L3Config`].
    ///
    /// Rejects any mismatch between `device.ext_mtu()` / `device.ext_mss()` and `config`.
    /// Configures `HardwareAddress::Ip`, assigns `config.ipv4_cidr()`, and installs
    /// `config.gateway_addr()` as the default IPv4 gateway route without panicking on table
    /// limits.
    pub fn new<T: NetTokenTransport>(
        config: L3Config,
        device: &mut NetDevice<T>,
        now: Instant,
    ) -> Result<Self, L3ConfigError> {
        if device.ext_mtu() != config.ext_mtu() {
            return Err(L3ConfigError::DeviceMtuMismatch {
                config_mtu: config.ext_mtu(),
                device_mtu: device.ext_mtu(),
            });
        }
        if device.ext_mss() != config.ext_mss() {
            return Err(L3ConfigError::DeviceMssMismatch {
                config_mss: config.ext_mss(),
                device_mss: device.ext_mss(),
            });
        }

        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = config.random_seed();
        let mut iface = Interface::new(cfg, device, now);

        let cidr = IpCidr::Ipv4(config.ipv4_cidr());
        let mut pushed = false;
        iface.update_ip_addrs(|addrs| {
            pushed = addrs.push(cidr).is_ok();
        });
        if !pushed {
            return Err(L3ConfigError::AddressTableFull);
        }

        iface
            .routes_mut()
            .add_default_ipv4_route(config.gateway_addr())
            .map_err(|_| L3ConfigError::RouteTableFull)?;

        Ok(Self { config, iface })
    }

    /// Returns the validated [`L3Config`] used to create this interface.
    pub const fn config(&self) -> &L3Config {
        &self.config
    }

    /// Returns the guest IPv4 address.
    pub const fn ipv4_addr(&self) -> Ipv4Address {
        self.config.ipv4_addr()
    }

    /// Returns the guest IPv4 CIDR.
    pub const fn ipv4_cidr(&self) -> Ipv4Cidr {
        self.config.ipv4_cidr()
    }

    /// Returns the default IPv4 gateway address.
    pub const fn gateway(&self) -> Ipv4Address {
        self.config.gateway_addr()
    }

    /// Returns the configured external path MTU (`ext_mtu`).
    pub const fn ext_mtu(&self) -> u16 {
        self.config.ext_mtu()
    }

    /// Returns the configured external TCP MSS (`ext_mss`).
    pub const fn ext_mss(&self) -> u16 {
        self.config.ext_mss()
    }

    /// Borrows the underlying [`smoltcp::iface::Interface`].
    pub const fn interface(&self) -> &Interface {
        &self.iface
    }

    /// Mutably borrows the underlying [`smoltcp::iface::Interface`].
    pub fn interface_mut(&mut self) -> &mut Interface {
        &mut self.iface
    }

    /// Polls ingress and egress on the underlying `smoltcp` interface.
    pub fn poll<T: NetTokenTransport>(
        &mut self,
        timestamp: Instant,
        device: &mut NetDevice<T>,
        sockets: &mut SocketSet<'_>,
    ) -> PollResult {
        self.iface.poll(timestamp, device, sockets)
    }

    /// Returns the next absolute timestamp at which `poll` should be invoked, if any.
    pub fn poll_at(&mut self, timestamp: Instant, sockets: &SocketSet<'_>) -> Option<Instant> {
        self.iface.poll_at(timestamp, sockets)
    }

    /// Returns the delay until `poll` should next be invoked, if any.
    pub fn poll_delay(&mut self, timestamp: Instant, sockets: &SocketSet<'_>) -> Option<Duration> {
        self.iface.poll_delay(timestamp, sockets)
    }
}
