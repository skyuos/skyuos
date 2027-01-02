//! Linux x86-64 `errno` definitions and conversions from frame errors.

use core::fmt;

use frame_api::FrameError;
use hv_abi::HvStatus;
use net_core::SocketError;
use snapfs_core::FsError;

/// Linux x86-64 error numbers returned negated in `RAX` on syscall failure.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Errno {
    /// Operation not permitted.
    EPERM = 1,
    /// No such file or directory.
    ENOENT = 2,
    /// No such process.
    ESRCH = 3,
    /// Interrupted system call.
    EINTR = 4,
    /// Input/output error.
    EIO = 5,
    /// No such device or address.
    ENXIO = 6,
    /// Argument list too long.
    E2BIG = 7,
    /// Exec format error.
    ENOEXEC = 8,
    /// Bad file descriptor.
    EBADF = 9,
    /// No child processes.
    ECHILD = 10,
    /// Resource temporarily unavailable (`EWOULDBLOCK`).
    EAGAIN = 11,
    /// Cannot allocate memory.
    ENOMEM = 12,
    /// Permission denied.
    EACCES = 13,
    /// Bad address.
    EFAULT = 14,
    /// Device or resource busy.
    EBUSY = 16,
    /// File exists.
    EEXIST = 17,
    /// Link between two file systems.
    EXDEV = 18,
    /// No such device.
    ENODEV = 19,
    /// Not a directory.
    ENOTDIR = 20,
    /// Is a directory.
    EISDIR = 21,
    /// Invalid argument.
    EINVAL = 22,
    /// File table overflow.
    ENFILE = 23,
    /// Too many open files.
    EMFILE = 24,
    /// Inappropriate ioctl for device.
    ENOTTY = 25,
    /// File too large.
    EFBIG = 27,
    /// No space left on device.
    ENOSPC = 28,
    /// Illegal seek.
    ESPIPE = 29,
    /// Read-only file system.
    EROFS = 30,
    /// Broken pipe.
    EPIPE = 32,
    /// Numerical argument out of domain.
    EDOM = 33,
    /// Numerical result out of range.
    ERANGE = 34,
    /// Resource deadlock would occur.
    EDEADLK = 35,
    /// File name too long.
    ENAMETOOLONG = 36,
    /// No locks available.
    ENOLCK = 37,
    /// Function not implemented.
    ENOSYS = 38,
    /// Directory not empty.
    ENOTEMPTY = 39,
    /// Too many symbolic links encountered.
    ELOOP = 40,
    /// Value too large for defined data type.
    EOVERFLOW = 75,
    /// Socket operation on non-socket.
    ENOTSOCK = 88,
    /// Destination address required.
    EDESTADDRREQ = 89,
    /// Message too long.
    EMSGSIZE = 90,
    /// Protocol wrong type for socket.
    EPROTOTYPE = 91,
    /// Protocol not available.
    ENOPROTOOPT = 92,
    /// Protocol not supported.
    EPROTONOSUPPORT = 93,
    /// Socket type not supported.
    ESOCKTNOSUPPORT = 94,
    /// Operation not supported on transport endpoint.
    EOPNOTSUPP = 95,
    /// Address family not supported by protocol.
    EAFNOSUPPORT = 97,
    /// Address already in use.
    EADDRINUSE = 98,
    /// Cannot assign requested address.
    EADDRNOTAVAIL = 99,
    /// Connection reset by peer.
    ECONNRESET = 104,
    /// No buffer space available.
    ENOBUFS = 105,
    /// Transport endpoint is already connected.
    EISCONN = 106,
    /// Transport endpoint is not connected.
    ENOTCONN = 107,
    /// Too many references: cannot splice.
    ETOOMANYREFS = 109,
    /// Connection timed out.
    ETIMEDOUT = 110,
    /// Connection refused.
    ECONNREFUSED = 111,
    /// Operation already in progress.
    EALREADY = 114,
    /// Operation now in progress.
    EINPROGRESS = 115,
    /// A symbolic link leads from SnapFS to `/dev` or `/proc`. No program gets to see this. The
    /// system call starts over, and looks for such links in the first place.
    LeavesFs = 4096,
}

impl Errno {
    /// Returns the positive Linux errno code as an `i32`.
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Encodes this error in the Linux x86-64 syscall return convention (`-(code as i64) as u64`).
    pub const fn to_linux_ret(self) -> u64 {
        -(self as i64) as u64
    }
}

impl fmt::Display for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?} ({})", self.as_i32())
    }
}

impl core::error::Error for Errno {}

impl From<HvStatus> for Errno {
    /// Maps a non-`Ok` [`HvStatus`] code to the matching Linux [`Errno`].
    ///
    /// Mapping:
    /// - [`HvStatus::Eperm`] → [`Errno::EPERM`]
    /// - [`HvStatus::Eio`] → [`Errno::EIO`]
    /// - [`HvStatus::Enomem`] → [`Errno::ENOMEM`]
    /// - [`HvStatus::Efault`] → [`Errno::EFAULT`]
    /// - [`HvStatus::Ebusy`] → [`Errno::EBUSY`]
    /// - [`HvStatus::Einval`] → [`Errno::EINVAL`]
    /// - [`HvStatus::Enosys`] → [`Errno::ENOSYS`]
    /// - [`HvStatus::Ok`] → [`Errno::EINVAL`] (unexpected when converting an error status)
    fn from(status: HvStatus) -> Self {
        match status {
            HvStatus::Eperm => Self::EPERM,
            HvStatus::Eio => Self::EIO,
            HvStatus::Enomem => Self::ENOMEM,
            HvStatus::Efault => Self::EFAULT,
            HvStatus::Ebusy => Self::EBUSY,
            HvStatus::Einval | HvStatus::Ok => Self::EINVAL,
            HvStatus::Enosys => Self::ENOSYS,
        }
    }
}

impl From<FrameError> for Errno {
    /// Maps a [`FrameError`] from the trusted frame boundary to a Linux [`Errno`].
    ///
    /// Mapping:
    /// - [`FrameError::Hypercall`] → delegated to `From<HvStatus>`
    /// - [`FrameError::OutOfBounds`] | [`FrameError::Fault`] → [`Errno::EFAULT`]
    /// - [`FrameError::Unaligned`] | [`FrameError::InvalidAsid`] | [`FrameError::InvalidRange`]
    ///   | [`FrameError::InvalidRecord`] → [`Errno::EINVAL`]
    /// - [`FrameError::NoMemory`] → [`Errno::ENOMEM`]
    /// - [`FrameError::InvalidState`] → [`Errno::EAGAIN`]
    fn from(err: FrameError) -> Self {
        match err {
            FrameError::Hypercall(status) => Self::from(status),
            FrameError::OutOfBounds | FrameError::Fault => Self::EFAULT,
            FrameError::Unaligned
            | FrameError::InvalidAsid
            | FrameError::InvalidRange
            | FrameError::InvalidRecord => Self::EINVAL,
            FrameError::NoMemory => Self::ENOMEM,
            FrameError::InvalidState => Self::EAGAIN,
        }
    }
}

impl From<FsError> for Errno {
    /// Maps a [`FsError`] from `snapfs-core` to the matching Linux [`Errno`].
    ///
    /// Mapping:
    /// - [`FsError::NotFound`] | [`FsError::StaleHandle`] → [`Errno::ENOENT`]
    /// - [`FsError::AlreadyExists`] → [`Errno::EEXIST`]
    /// - [`FsError::NotDirectory`] → [`Errno::ENOTDIR`]
    /// - [`FsError::IsDirectory`] → [`Errno::EISDIR`]
    /// - [`FsError::DirectoryLink`] → [`Errno::EPERM`]
    /// - [`FsError::DirectoryNotEmpty`] → [`Errno::ENOTEMPTY`]
    /// - [`FsError::InvalidArgument`] → [`Errno::EINVAL`]
    /// - [`FsError::NameTooLong`] → [`Errno::ENAMETOOLONG`]
    /// - [`FsError::NoSpace`] → [`Errno::ENOSPC`]
    /// - [`FsError::OutOfMemory`] → [`Errno::ENOMEM`]
    /// - [`FsError::VolumeFailed`] | [`FsError::Io`] | wrapped I/O or structural errors
    ///   → [`Errno::EIO`]
    fn from(err: FsError) -> Self {
        match err {
            FsError::NotFound | FsError::StaleHandle => Self::ENOENT,
            FsError::AlreadyExists => Self::EEXIST,
            FsError::NotDirectory => Self::ENOTDIR,
            FsError::IsDirectory => Self::EISDIR,
            FsError::DirectoryLink => Self::EPERM,
            FsError::DirectoryNotEmpty => Self::ENOTEMPTY,
            FsError::InvalidArgument => Self::EINVAL,
            FsError::NameTooLong => Self::ENAMETOOLONG,
            FsError::TooManySymlinks => Self::ELOOP,
            FsError::Exit => Self::LeavesFs,
            FsError::NoSpace => Self::ENOSPC,
            FsError::OutOfMemory => Self::ENOMEM,
            FsError::VolumeFailed
            | FsError::Io(_)
            | FsError::Txg(_)
            | FsError::Dir(_)
            | FsError::ObjSet(_)
            | FsError::Tree(_)
            | FsError::Cow(_)
            | FsError::IntentLog(_)
            | FsError::IntentOpCodec(_) => Self::EIO,
        }
    }
}

impl From<SocketError> for Errno {
    /// Maps a [`SocketError`] from `net-core` to the matching Linux [`Errno`].
    fn from(err: SocketError) -> Self {
        match err {
            SocketError::BadFileDescriptor => Self::EBADF,
            SocketError::WouldBlock => Self::EAGAIN,
            SocketError::AccessDenied => Self::EACCES,
            SocketError::InvalidArgument => Self::EINVAL,
            SocketError::TooManySystemFiles => Self::ENFILE,
            SocketError::TooManyOpenFiles => Self::EMFILE,
            SocketError::BrokenPipe => Self::EPIPE,
            SocketError::DestinationAddressRequired => Self::EDESTADDRREQ,
            SocketError::MessageTooLong => Self::EMSGSIZE,
            SocketError::NoProtocolOption => Self::ENOPROTOOPT,
            SocketError::ProtocolNotSupported => Self::EPROTONOSUPPORT,
            SocketError::NotSupported => Self::EOPNOTSUPP,
            SocketError::AddressFamilyNotSupported => Self::EAFNOSUPPORT,
            SocketError::AddressInUse => Self::EADDRINUSE,
            SocketError::AddressNotAvailable => Self::EADDRNOTAVAIL,
            SocketError::ConnectionReset => Self::ECONNRESET,
            SocketError::NoBufferSpace => Self::ENOBUFS,
            SocketError::AlreadyConnected => Self::EISCONN,
            SocketError::NotConnected => Self::ENOTCONN,
            SocketError::TimedOut => Self::ETIMEDOUT,
            SocketError::ConnectionRefused => Self::ECONNREFUSED,
            SocketError::AlreadyInProgress => Self::EALREADY,
            SocketError::InProgress => Self::EINPROGRESS,
        }
    }
}
