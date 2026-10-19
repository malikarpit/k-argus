//! # ipc.rs
//! SCM_RIGHTS File Descriptor Passing for Unprivileged PEP Map Delegation.
//! Conforms to Section 5.1 and ADR-0006.

use std::io;
use std::os::unix::io::{FromRawFd, OwnedFd, RawFd};

/// Sends a file descriptor over a Unix Domain Socket using SCM_RIGHTS.
pub fn send_fd(socket_fd: RawFd, fd_to_send: RawFd) -> io::Result<()> {
    #[cfg(unix)]
    unsafe {
        let mut dummy: u8 = 0x42;
        let mut iov = libc::iovec {
            iov_base: (&mut dummy as *mut u8).cast(),
            iov_len: 1,
        };

        const CMSG_SPACE: usize =
            unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize };
        let mut cmsg_buf = [0u8; CMSG_SPACE];

        let mut msghdr: libc::msghdr = std::mem::zeroed();
        msghdr.msg_iov = &mut iov;
        msghdr.msg_iovlen = 1;
        msghdr.msg_control = cmsg_buf.as_mut_ptr().cast();
        msghdr.msg_controllen = cmsg_buf.len() as _;

        let cmsg = libc::CMSG_FIRSTHDR(&msghdr);
        if cmsg.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "CMSG_FIRSTHDR returned null",
            ));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;

        let data_ptr = libc::CMSG_DATA(cmsg).cast::<RawFd>();
        std::ptr::write_unaligned(data_ptr, fd_to_send);

        let sent = libc::sendmsg(socket_fd, &msghdr, 0);
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = (socket_fd, fd_to_send);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SCM_RIGHTS requires Unix OS",
        ))
    }
}

/// Receives a file descriptor over a Unix Domain Socket using SCM_RIGHTS.
pub fn recv_fd(socket_fd: RawFd) -> io::Result<OwnedFd> {
    #[cfg(unix)]
    unsafe {
        let mut dummy: u8 = 0;
        let mut iov = libc::iovec {
            iov_base: (&mut dummy as *mut u8).cast(),
            iov_len: 1,
        };

        const CMSG_SPACE: usize =
            unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize };
        let mut cmsg_buf = [0u8; CMSG_SPACE];

        let mut msghdr: libc::msghdr = std::mem::zeroed();
        msghdr.msg_iov = &mut iov;
        msghdr.msg_iovlen = 1;
        msghdr.msg_control = cmsg_buf.as_mut_ptr().cast();
        msghdr.msg_controllen = cmsg_buf.len() as _;

        #[cfg(target_os = "linux")]
        let flags = libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = 0;

        let recvd = libc::recvmsg(socket_fd, &mut msghdr, flags);
        if recvd < 0 {
            return Err(io::Error::last_os_error());
        }

        let cmsg = libc::CMSG_FIRSTHDR(&msghdr);
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "No SCM_RIGHTS descriptor received",
            ));
        }

        let data_ptr = libc::CMSG_DATA(cmsg).cast::<RawFd>();
        let received_fd = std::ptr::read_unaligned(data_ptr);
        if received_fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid descriptor received",
            ));
        }

        #[cfg(not(target_os = "linux"))]
        {
            let res = libc::fcntl(received_fd, libc::F_SETFD, libc::FD_CLOEXEC);
            if res < 0 {
                let err = io::Error::last_os_error();
                libc::close(received_fd);
                return Err(err);
            }
        }

        Ok(OwnedFd::from_raw_fd(received_fd))
    }

    #[cfg(not(unix))]
    {
        let _ = socket_fd;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SCM_RIGHTS requires Unix OS",
        ))
    }
}
