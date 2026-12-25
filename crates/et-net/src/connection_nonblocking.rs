use std::io::{self, Read, Write};
use std::net::TcpStream;
#[cfg(windows)]
use std::time::Duration;
use std::time::Instant;

use et_core::backed_reader::{BackedReader, ReadItem};
use et_core::packet::Packet;

use crate::connection::ConnError;

// Darwin and Windows live writes keep nonblocking mode set on the shared socket. Preserve the
// Connection's synchronous API without toggling flags on another clone.
pub(crate) fn read_blocking(mut stream: &TcpStream, buffer: &mut [u8]) -> io::Result<usize> {
    #[cfg(target_vendor = "apple")]
    return blocking_io(
        stream,
        rustix::event::PollFlags::IN,
        stream.read_timeout()?,
        || stream.read(buffer),
    );
    #[cfg(windows)]
    return blocking_io(stream, Readiness::Read, stream.read_timeout()?, || {
        stream.read(buffer)
    });
    #[cfg(not(any(target_vendor = "apple", windows)))]
    stream.read(buffer)
}

pub(crate) fn write_blocking(mut stream: &TcpStream, buffer: &[u8]) -> io::Result<usize> {
    #[cfg(target_vendor = "apple")]
    return blocking_io(
        stream,
        rustix::event::PollFlags::OUT,
        stream.write_timeout()?,
        || stream.write(buffer),
    );
    #[cfg(windows)]
    return blocking_io(stream, Readiness::Write, stream.write_timeout()?, || {
        stream.write(buffer)
    });
    #[cfg(not(any(target_vendor = "apple", windows)))]
    stream.write(buffer)
}

#[cfg(windows)]
#[derive(Clone, Copy)]
enum Readiness {
    Read,
    Write,
}

/// Wait until a nonblocking socket may make progress. Error and hangup events
/// also wake the caller so the actual I/O operation reports the socket error.
#[cfg(windows)]
fn wait_ready(
    stream: &TcpStream,
    readiness: Readiness,
    deadline: Option<Instant>,
) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use winapi::um::winsock2::{POLLIN, POLLOUT, WSAPOLLFD};

    let mut descriptors = [WSAPOLLFD {
        fd: stream.as_raw_socket() as _,
        events: match readiness {
            Readiness::Read => POLLIN,
            Readiness::Write => POLLOUT,
        },
        revents: 0,
    }];
    loop {
        let timeout = match deadline {
            None => -1,
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                // WSAPoll takes integral milliseconds; round up so an absolute
                // deadline is never shortened by a sub-millisecond remainder.
                let has_fractional_millisecond = remaining.subsec_nanos() % 1_000_000 != 0;
                i32::try_from(
                    remaining
                        .as_millis()
                        .saturating_add(u128::from(has_fractional_millisecond)),
                )
                .unwrap_or(i32::MAX)
            }
        };
        match winapi_wsapoll::wsa_poll(&mut descriptors, timeout) {
            // A capped poll interval is not the caller's absolute deadline.
            Ok(0) if deadline.is_some_and(|deadline| Instant::now() < deadline) => continue,
            Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(windows)]
fn blocking_io(
    stream: &TcpStream,
    readiness: Readiness,
    timeout: Option<Duration>,
    mut operation: impl FnMut() -> io::Result<usize>,
) -> io::Result<usize> {
    let deadline = timeout.map(|timeout| Instant::now() + timeout);
    loop {
        match operation() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                wait_ready(stream, readiness, deadline)?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

#[cfg(windows)]
pub(crate) fn wait_readable(stream: &TcpStream, deadline: Instant) -> io::Result<()> {
    wait_ready(stream, Readiness::Read, Some(deadline))
}

pub(crate) fn wait_writable(stream: &TcpStream, deadline: Instant) -> io::Result<()> {
    #[cfg(unix)]
    {
        use rustix::event::{poll, PollFd, PollFlags, Timespec};
        let mut descriptors = [PollFd::new(stream, PollFlags::OUT)];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let timeout = Timespec::try_from(remaining)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "write poll range"))?;
            match poll(&mut descriptors, Some(&timeout)) {
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(_) => return Ok(()),
                Err(rustix::io::Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    #[cfg(windows)]
    wait_ready(stream, Readiness::Write, Some(deadline))
}

#[cfg(target_vendor = "apple")]
fn blocking_io(
    stream: &TcpStream,
    events: rustix::event::PollFlags,
    timeout: Option<std::time::Duration>,
    mut operation: impl FnMut() -> io::Result<usize>,
) -> io::Result<usize> {
    use rustix::event::{poll, PollFd, Timespec};
    use std::time::Instant;

    let deadline = timeout.map(|timeout| Instant::now() + timeout);
    loop {
        match operation() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            result => return result,
        }
        loop {
            let remaining = deadline
                .map(|deadline| {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(io::Error::from(io::ErrorKind::TimedOut));
                    }
                    Timespec::try_from(remaining).map_err(io::Error::other)
                })
                .transpose()?;
            let mut descriptors = [PollFd::new(stream, events)];
            match poll(&mut descriptors, remaining.as_ref()) {
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(_) => break,
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }
}

fn recv_nonblocking(stream: &TcpStream, reader: &mut BackedReader) -> io::Result<usize> {
    #[cfg(unix)]
    {
        let (buf, _limit) = reader.prepare_socket_read_spare();
        rustix::net::recv(
            stream,
            rustix::buffer::spare_capacity(buf),
            rustix::net::RecvFlags::DONTWAIT,
        )
        .map(|(count, _)| count)
        .map_err(io::Error::from)
    }
    #[cfg(windows)]
    {
        let buffer = reader.prepare_socket_read();
        stream.set_nonblocking(true)?;
        (&*stream).read(buffer)
    }
}

pub(crate) fn try_read(
    stream: &TcpStream,
    reader: &mut BackedReader,
) -> Result<Option<Packet>, ConnError> {
    for _ in 0..4 {
        match reader.pop()? {
            ReadItem::Packet(packet) => return Ok(Some(packet)),
            ReadItem::NeedMore => {}
        }
        match recv_nonblocking(stream, reader) {
            Ok(0) => return Err(ConnError::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(count) => reader.commit_socket_read(count),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return Ok(None),
            Err(error) => return Err(ConnError::Io(error)),
        }
    }
    match reader.pop()? {
        ReadItem::Packet(packet) => Ok(Some(packet)),
        ReadItem::NeedMore => Ok(None),
    }
}

pub(crate) fn try_read_with<R>(
    stream: &TcpStream,
    reader: &mut BackedReader,
    f: impl FnOnce(u8, &[u8]) -> R,
) -> Result<Option<R>, ConnError> {
    let mut f = Some(f);
    for _ in 0..4 {
        if let Some(value) = reader.pop_with(|header, payload| {
            f.take().expect("pop_with invokes closure once")(header, payload)
        })? {
            return Ok(Some(value));
        }
        match recv_nonblocking(stream, reader) {
            Ok(0) => return Err(ConnError::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(count) => reader.commit_socket_read(count),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return Ok(None),
            Err(error) => return Err(ConnError::Io(error)),
        }
    }
    reader
        .pop_with(|header, payload| {
            f.take().expect("pop_with invokes closure once")(header, payload)
        })
        .map_err(ConnError::Read)
}
