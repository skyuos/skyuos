//! Fail-closed [`BootInfo`]-driven L3 IPv4 configuration and validation.

use core::fmt;

use hv_abi::{BootInfo, BootInfoError, MIN_EXT_MTU};
use smoltcp::wire::{Ipv4Address, Ipv4Cidr};

/// Combined IPv4 (20 B) + TCP (20 B) base header length subtracted from `ext_mtu` to bound
/// `ext_mss` (design §7.1).
pub const IPV4_TCP_BASE_HDR_LEN: u16 = 40;

/// Minimum accepted TCP MSS in bytes (`smoltcp`'s RFC 879 default MSS when a peer omits the
/// MSS option, matching `hv_abi::MIN_EXT_MTU - 40 = 536`).
///
/// Rejecting `ext_mss < MIN_TCP_MSS` guarantees a peer omitting the MSS option cannot cause
/// `smoltcp` to emit segments larger than `ext_mss` that the Tx safety cap would drop.
pub const MIN_TCP_MSS: u16 = 536;

/// Errors returned when constructing or validating an [`L3Config`] or initializing an
/// [`L3Interface`](crate::L3Interface).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L3ConfigError {
    /// Underlying [`BootInfo::validate`] check failed.
    InvalidBootInfo(BootInfoError),
    /// Guest IPv4 address is unspecified (`0.0.0.0/8`), loopback (`127.0.0.0/8`),
    /// multicast (`224.0.0.0/4`), or reserved/broadcast (`240.0.0.0/4`).
    InvalidGuestAddr([u8; 4]),
    /// Gateway IPv4 address is unspecified (`0.0.0.0/8`), loopback (`127.0.0.0/8`),
    /// multicast (`224.0.0.0/4`), or reserved/broadcast (`240.0.0.0/4`).
    InvalidGatewayAddr([u8; 4]),
    /// Guest IPv4 address equals the gateway address.
    GuestEqualsGateway([u8; 4]),
    /// IPv4 prefix length is `0` or exceeds `32`.
    InvalidPrefixLen(u8),
    /// Address is the subnet network address or directed broadcast address for a prefix `<= 30`.
    SubnetAddressNotUsable {
        /// Offending IPv4 address.
        addr: [u8; 4],
        /// Subnet prefix length.
        prefix_len: u8,
    },
    /// External path MTU is below [`MIN_EXT_MTU`] (`576`).
    InvalidMtu {
        /// Observed `ext_mtu`.
        mtu: u16,
        /// Minimum allowed MTU ([`MIN_EXT_MTU`]).
        min: u16,
    },
    /// External TCP MSS is below [`MIN_TCP_MSS`] (`536`) or exceeds `ext_mtu - 40`.
    InvalidMss {
        /// Observed `ext_mss`.
        mss: u16,
        /// Maximum allowed MSS (`ext_mtu - 40`).
        max: u16,
    },
    /// `smoltcp` interface IP address table had insufficient capacity.
    AddressTableFull,
    /// `smoltcp` interface route table had insufficient capacity.
    RouteTableFull,
    /// `NetDevice::ext_mtu()` does not match `L3Config::ext_mtu()`.
    DeviceMtuMismatch {
        /// Configured `ext_mtu` in [`L3Config`].
        config_mtu: u16,
        /// `ext_mtu` configured on [`NetDevice`](crate::NetDevice).
        device_mtu: u16,
    },
    /// `NetDevice::ext_mss()` does not match `L3Config::ext_mss()`.
    DeviceMssMismatch {
        /// Configured `ext_mss` in [`L3Config`].
        config_mss: u16,
        /// `ext_mss` configured on [`NetDevice`](crate::NetDevice).
        device_mss: u16,
    },
}

impl fmt::Display for L3ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBootInfo(err) => write!(f, "invalid BootInfo page: {err:?}"),
            Self::InvalidGuestAddr(ip) => write!(f, "invalid guest IPv4 address: {ip:?}"),
            Self::InvalidGatewayAddr(ip) => write!(f, "invalid gateway IPv4 address: {ip:?}"),
            Self::GuestEqualsGateway(ip) => {
                write!(f, "guest IPv4 address equals gateway: {ip:?}")
            }
            Self::InvalidPrefixLen(len) => write!(f, "invalid IPv4 prefix length: {len}"),
            Self::SubnetAddressNotUsable { addr, prefix_len } => write!(
                f,
                "IPv4 address {addr:?} is network/broadcast for /{prefix_len}"
            ),
            Self::InvalidMtu { mtu, min } => {
                write!(f, "invalid ext_mtu={mtu}, must be >= {min}")
            }
            Self::InvalidMss { mss, max } => {
                write!(f, "invalid ext_mss={mss}, must be in {MIN_TCP_MSS}..={max}")
            }
            Self::AddressTableFull => f.write_str("smoltcp IP address table is full"),
            Self::RouteTableFull => f.write_str("smoltcp route table is full"),
            Self::DeviceMtuMismatch {
                config_mtu,
                device_mtu,
            } => write!(
                f,
                "device ext_mtu={device_mtu} does not match config ext_mtu={config_mtu}"
            ),
            Self::DeviceMssMismatch {
                config_mss,
                device_mss,
            } => write!(
                f,
                "device ext_mss={device_mss} does not match config ext_mss={config_mss}"
            ),
        }
    }
}

impl core::error::Error for L3ConfigError {}

/// Validated point-to-point L3 IPv4 interface configuration derived from [`BootInfo`].
///
/// Implements a custom [`fmt::Debug`] that redacts `random_seed` so logs do not expose the
/// TCP ISN PRNG seed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct L3Config {
    ipv4_addr: [u8; 4],
    ipv4_prefix_len: u8,
    ipv4_gateway: [u8; 4],
    ext_mtu: u16,
    ext_mss: u16,
    random_seed: u64,
}

impl fmt::Debug for L3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("L3Config")
            .field("ipv4_addr", &self.ipv4_addr)
            .field("ipv4_prefix_len", &self.ipv4_prefix_len)
            .field("ipv4_gateway", &self.ipv4_gateway)
            .field("ext_mtu", &self.ext_mtu)
            .field("ext_mss", &self.ext_mss)
            .field("random_seed", &"[redacted]")
            .finish()
    }
}

impl L3Config {
    /// Validates and constructs an [`L3Config`] from a [`BootInfo`] page and a caller-supplied
    /// `random_seed`.
    ///
    /// Callers must supply unpredictable per-boot entropy (for example from a CSPRNG/hardware
    /// entropy source) for `random_seed`, because `smoltcp` derives TCP initial sequence
    /// numbers, IP IDs, and ephemeral identifiers from it.
    ///
    /// ```compile_fail
    /// use hv_abi::BootInfo;
    /// use net_core::L3Config;
    /// let bi = BootInfo::zeroed();
    /// let _ = L3Config::from_boot_info(&bi);
    /// ```
    pub fn from_boot_info(boot_info: &BootInfo, random_seed: u64) -> Result<Self, L3ConfigError> {
        boot_info
            .validate()
            .map_err(L3ConfigError::InvalidBootInfo)?;
        Self::new(
            boot_info.ipv4_addr,
            boot_info.ipv4_prefix_len,
            boot_info.ipv4_gateway,
            boot_info.ext_mtu,
            boot_info.ext_mss,
            random_seed,
        )
    }

    /// Validates and constructs an [`L3Config`] from explicit IPv4, MTU, MSS, and PRNG seed
    /// fields.
    ///
    /// Callers must supply unpredictable per-boot entropy for `random_seed` so TCP initial
    /// sequence numbers and ephemeral IDs do not repeat across boots.
    ///
    /// Rejects:
    /// - `ipv4_addr` or `ipv4_gateway` in `0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/4`, or `240.0.0.0/4`
    ///   (covering unspecified, loopback, multicast, reserved, and limited broadcast `255.255.255.255`)
    /// - `ipv4_addr == ipv4_gateway`
    /// - `ipv4_prefix_len == 0 || ipv4_prefix_len > 32`
    /// - Subnet network or directed broadcast addresses for prefixes `<= 30` (checking the
    ///   gateway only when it lies inside the guest's subnet)
    /// - `ext_mtu < hv_abi::MIN_EXT_MTU` (`576`)
    /// - `ext_mss < MIN_TCP_MSS` (`536`) or `ext_mss > ext_mtu - 40`
    pub const fn new(
        ipv4_addr: [u8; 4],
        ipv4_prefix_len: u8,
        ipv4_gateway: [u8; 4],
        ext_mtu: u16,
        ext_mss: u16,
        random_seed: u64,
    ) -> Result<Self, L3ConfigError> {
        if ipv4_prefix_len == 0 || ipv4_prefix_len > 32 {
            return Err(L3ConfigError::InvalidPrefixLen(ipv4_prefix_len));
        }
        if !is_usable_unicast_ipv4(ipv4_addr) {
            return Err(L3ConfigError::InvalidGuestAddr(ipv4_addr));
        }
        if !is_usable_unicast_ipv4(ipv4_gateway) {
            return Err(L3ConfigError::InvalidGatewayAddr(ipv4_gateway));
        }
        if ipv4_eq(ipv4_addr, ipv4_gateway) {
            return Err(L3ConfigError::GuestEqualsGateway(ipv4_addr));
        }
        if ipv4_prefix_len <= 30 {
            if is_subnet_network_or_broadcast(ipv4_addr, ipv4_prefix_len) {
                return Err(L3ConfigError::SubnetAddressNotUsable {
                    addr: ipv4_addr,
                    prefix_len: ipv4_prefix_len,
                });
            }
            if in_same_subnet(ipv4_addr, ipv4_gateway, ipv4_prefix_len)
                && is_subnet_network_or_broadcast(ipv4_gateway, ipv4_prefix_len)
            {
                return Err(L3ConfigError::SubnetAddressNotUsable {
                    addr: ipv4_gateway,
                    prefix_len: ipv4_prefix_len,
                });
            }
        }
        if ext_mtu < MIN_EXT_MTU {
            return Err(L3ConfigError::InvalidMtu {
                mtu: ext_mtu,
                min: MIN_EXT_MTU,
            });
        }
        let max_mss = ext_mtu.saturating_sub(IPV4_TCP_BASE_HDR_LEN);
        if ext_mss < MIN_TCP_MSS || ext_mss > max_mss {
            return Err(L3ConfigError::InvalidMss {
                mss: ext_mss,
                max: max_mss,
            });
        }

        Ok(Self {
            ipv4_addr,
            ipv4_prefix_len,
            ipv4_gateway,
            ext_mtu,
            ext_mss,
            random_seed,
        })
    }

    /// Returns the guest IPv4 address octets.
    pub const fn ipv4_octets(&self) -> [u8; 4] {
        self.ipv4_addr
    }

    /// Returns the guest IPv4 address as a `smoltcp` [`Ipv4Address`].
    pub const fn ipv4_addr(&self) -> Ipv4Address {
        Ipv4Address::new(
            self.ipv4_addr[0],
            self.ipv4_addr[1],
            self.ipv4_addr[2],
            self.ipv4_addr[3],
        )
    }

    /// Returns the IPv4 subnet prefix length (`1..=32`).
    pub const fn ipv4_prefix_len(&self) -> u8 {
        self.ipv4_prefix_len
    }

    /// Returns the guest IPv4 CIDR assignment (`ipv4_addr/ipv4_prefix_len`).
    pub const fn ipv4_cidr(&self) -> Ipv4Cidr {
        Ipv4Cidr::new(self.ipv4_addr(), self.ipv4_prefix_len)
    }

    /// Returns the default IPv4 gateway octets.
    pub const fn gateway_octets(&self) -> [u8; 4] {
        self.ipv4_gateway
    }

    /// Returns the default IPv4 gateway as a `smoltcp` [`Ipv4Address`].
    pub const fn gateway_addr(&self) -> Ipv4Address {
        Ipv4Address::new(
            self.ipv4_gateway[0],
            self.ipv4_gateway[1],
            self.ipv4_gateway[2],
            self.ipv4_gateway[3],
        )
    }

    /// Returns the external path MTU in bytes (`>= 576`).
    pub const fn ext_mtu(&self) -> u16 {
        self.ext_mtu
    }

    /// Returns the external TCP MSS in bytes (`1..=ext_mtu - 40`).
    pub const fn ext_mss(&self) -> u16 {
        self.ext_mss
    }

    /// Returns the configured `smoltcp` random seed.
    pub const fn random_seed(&self) -> u64 {
        self.random_seed
    }
}

/// Returns `true` if `addr` is not in `0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/4`, or
/// `240.0.0.0/4` (including `255.255.255.255`).
const fn is_usable_unicast_ipv4(addr: [u8; 4]) -> bool {
    let first = addr[0];
    first != 0 && first != 127 && first < 224
}

const fn ipv4_eq(a: [u8; 4], b: [u8; 4]) -> bool {
    a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3]
}

const fn prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

const fn is_subnet_network_or_broadcast(addr: [u8; 4], prefix_len: u8) -> bool {
    let raw = u32::from_be_bytes(addr);
    let host_mask = !prefix_mask(prefix_len);
    let host = raw & host_mask;
    host == 0 || host == host_mask
}

const fn in_same_subnet(a: [u8; 4], b: [u8; 4], prefix_len: u8) -> bool {
    let mask = prefix_mask(prefix_len);
    (u32::from_be_bytes(a) & mask) == (u32::from_be_bytes(b) & mask)
}
