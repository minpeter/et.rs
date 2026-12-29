use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use et_core::framing::MAX_PROTO_LEN;
use prost::Message;

use crate::connection_nonblocking::{read_blocking, write_blocking};

/// Idle-gap timeout used by [`read_exact_with_deadlines`] when the caller
/// asks for EternalTerminal `readAll(..., true)` behavior. Progress resets
/// this timer; a slow trickle can keep it from firing.
pub const SOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Absolute read deadline used with [`SOCKET_IDLE_TIMEOUT`]. Unlike the idle
/// timeout, this is never reset when bytes arrive (ANT-2026-5PETM5BV).
pub const SOCKET_ABSOLUTE_TIMEOUT: Duration = Duration::from_secs(60);

pub fn write_proto<W: Write, M: Message>(writer: &mut W, message: &M) -> io::Result<()> {
    write_proto_limited(writer, message, MAX_PROTO_LEN)
}

pub fn write_proto_limited<W: Write, M: Message>(
    writer: &mut W,
    message: &M,
    max_len: i64,
) -> io::Result<()> {
    let encoded_len = message.encoded_len();
    let length = i64::try_from(encoded_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "message too large"))?;
    if !(0..=max_len).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "message length exceeds configured limit",
        ));
    }
    let mut buffer = Vec::with_capacity(8 + encoded_len);
    buffer.extend_from_slice(&length.to_le_bytes());
    message.encode(&mut buffer).map_err(io::Error::other)?;
    writer.write_all(&buffer)?;
    writer.flush()
}

pub fn read_proto<R: Read, M: Message + Default>(reader: &mut R) -> io::Result<M> {
    read_proto_limited(reader, MAX_PROTO_LEN)
}

pub fn read_proto_limited<R: Read, M: Message + Default>(
    reader: &mut R,
    max_len: i64,
) -> io::Result<M> {
    let mut length_buffer = [0u8; 8];
    reader.read_exact(&mut length_buffer)?;
    let length = i64::from_le_bytes(length_buffer);
    if !(0..=max_len).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame length out of bounds",
        ));
    }
    let frame_len = usize::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative frame length"))?;
    let buffer = read_body(reader, frame_len, |reader, chunk| reader.read_exact(chunk))?;
    M::decode(&*buffer).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub fn write_proto_limited_deadline<M: Message>(
    stream: &mut TcpStream,
    message: &M,
    max_len: i64,
    deadline: Instant,
) -> io::Result<()> {
    let encoded_len = message.encoded_len();
    let length = i64::try_from(encoded_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "message too large"))?;
    if !(0..=max_len).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "message length exceeds configured limit",
        ));
    }
    let mut buffer = Vec::with_capacity(8 + encoded_len);
    buffer.extend_from_slice(&length.to_le_bytes());
    message.encode(&mut buffer).map_err(io::Error::other)?;
    write_all_deadline(stream, &buffer, deadline)
}

pub fn read_proto_limited_deadline<M: Message + Default>(
    stream: &mut TcpStream,
    max_len: i64,
    deadline: Instant,
) -> io::Result<M> {
    let buffer = read_frame_limited_deadline(stream, max_len, deadline)?;
    M::decode(&*buffer).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub fn read_frame_limited_deadline(
    stream: &mut TcpStream,
    max_len: i64,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let mut length_buffer = [0u8; 8];
    read_exact_deadline(stream, &mut length_buffer, deadline)?;
    let length = i64::from_le_bytes(length_buffer);
    if !(0..=max_len).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame length out of bounds",
        ));
    }
    let frame_len = usize::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative frame length"))?;
    read_body(stream, frame_len, |stream, chunk| {
        read_exact_deadline(stream, chunk, deadline)
    })
}

/// Grow a framed body in 64 KiB chunks as bytes arrive. One absolute deadline
/// covers the whole body; the declared length is never reserved up front
/// (upstream #890 / 9c69c81).
const PROTO_READ_CHUNK: usize = 64 * 1024;

fn read_body<R, F>(reader: &mut R, length: usize, mut read_exact: F) -> io::Result<Vec<u8>>
where
    F: FnMut(&mut R, &mut [u8]) -> io::Result<()>,
{
    let mut result = Vec::new();
    while result.len() < length {
        let count = (length - result.len()).min(PROTO_READ_CHUNK);
        let offset = result.len();
        result.resize(offset + count, 0);
        read_exact(reader, &mut result[offset..])?;
    }
    Ok(result)
}

fn read_exact_deadline(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    read_exact_with_deadlines(stream, buffer, Some(SOCKET_IDLE_TIMEOUT), Some(deadline))
}

/// Read exactly `buffer.len()` bytes, enforcing an idle-gap timeout and/or an
/// absolute deadline on every loop iteration so a slow trickle cannot reset
/// the timer forever (EternalTerminal #784 / ANT-2026-5PETM5BV).
pub fn read_exact_with_deadlines(
    stream: &mut TcpStream,
    mut buffer: &mut [u8],
    idle: Option<Duration>,
    absolute: Option<Instant>,
) -> io::Result<()> {
    let mut idle_deadline = idle.and_then(|idle| Instant::now().checked_add(idle));
    let mut last_timeout: Option<Duration> = None;
    while !buffer.is_empty() {
        let now = Instant::now();
        if idle_deadline.is_some_and(|idle| now >= idle)
            || absolute.is_some_and(|absolute| now >= absolute)
        {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "socket timeout"));
        }
        let next = match (idle_deadline, absolute) {
            (Some(idle), Some(absolute)) => Some(idle.min(absolute)),
            (Some(idle), None) => Some(idle),
            (None, Some(absolute)) => Some(absolute),
            (None, None) => None,
        };
        if let Some(next) = next {
            set_read_deadline_timeout(stream, now, next, &mut last_timeout)?;
        }
        match read_blocking(stream, buffer) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => {
                buffer = &mut buffer[count..];
                idle_deadline = idle.and_then(|idle| Instant::now().checked_add(idle));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if next.is_some()
                    && matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                // SO_RCVTIMEO and non-blocking reads surface as WouldBlock /
                // TimedOut. Recheck Instant deadlines on the next iteration
                // so a trickle cannot reset the absolute timer (ET #784).
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_all_deadline(
    stream: &mut TcpStream,
    mut buffer: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut last_timeout: Option<Duration> = None;
    while !buffer.is_empty() {
        let now = Instant::now();
        set_write_deadline_timeout(stream, now, deadline, &mut last_timeout)?;
        match write_blocking(stream, buffer) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => buffer = &buffer[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

const TIMEOUT_UPDATE_THRESHOLD: Duration = Duration::from_millis(50);
const TIMEOUT_ALWAYS_REFRESH_BELOW: Duration = Duration::from_millis(100);

fn should_update_timeout(last: Option<Duration>, remaining: Duration) -> bool {
    match last {
        None => true,
        Some(_) if remaining <= TIMEOUT_ALWAYS_REFRESH_BELOW => true,
        Some(prev) => prev.abs_diff(remaining) >= TIMEOUT_UPDATE_THRESHOLD,
    }
}

fn set_read_deadline_timeout(
    stream: &TcpStream,
    now: Instant,
    deadline: Instant,
    last: &mut Option<Duration>,
) -> io::Result<()> {
    let remaining = deadline
        .checked_duration_since(now)
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "frame deadline elapsed"))?;
    if should_update_timeout(*last, remaining) {
        stream.set_read_timeout(Some(remaining))?;
        *last = Some(remaining);
    }
    Ok(())
}

fn set_write_deadline_timeout(
    stream: &TcpStream,
    now: Instant,
    deadline: Instant,
    last: &mut Option<Duration>,
) -> io::Result<()> {
    let remaining = deadline
        .checked_duration_since(now)
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "frame deadline elapsed"))?;
    if should_update_timeout(*last, remaining) {
        stream.set_write_timeout(Some(remaining))?;
        *last = Some(remaining);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use et_core::proto::SequenceHeader;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn write_read_roundtrip() {
        let mut buffer = Vec::new();
        let message = SequenceHeader {
            sequence_number: Some(42),
            reset: None,
            reset_salt: None,
        };
        write_proto(&mut buffer, &message).unwrap();
        let back: SequenceHeader = read_proto(&mut std::io::Cursor::new(&buffer)).unwrap();
        assert_eq!(back.sequence_number, Some(42));
    }

    #[test]
    fn body_larger_than_one_chunk_roundtrips_without_a_single_reservation() {
        let payload = vec![0xabu8; 70_000];
        let mut framed = (payload.len() as i64).to_le_bytes().to_vec();
        framed.extend_from_slice(&payload);
        let body = super::read_body(
            &mut std::io::Cursor::new(&framed[8..]),
            payload.len(),
            |reader, chunk| reader.read_exact(chunk),
        )
        .unwrap();
        assert_eq!(body, payload);
        assert!(payload.len() > super::PROTO_READ_CHUNK);
    }

    #[test]
    fn rejects_negative_and_oversized_lengths() {
        for length in [-1, MAX_PROTO_LEN + 1] {
            let result: io::Result<SequenceHeader> =
                read_proto(&mut std::io::Cursor::new(length.to_le_bytes()));
            assert!(result.is_err());
        }
    }

    #[test]
    fn limited_writer_rejects_before_writing() {
        let mut buffer = Vec::new();
        let message = SequenceHeader {
            sequence_number: Some(42),
            reset: None,
            reset_salt: None,
        };
        assert!(write_proto_limited(&mut buffer, &message, 0).is_err());
        assert!(buffer.is_empty());
    }

    #[test]
    fn deadline_reader_rejects_a_drip_fed_prefix() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let (first_tx, first_rx) = std::sync::mpsc::sync_channel(1);
        let writer = thread::spawn(move || {
            for (index, byte) in 1i64.to_le_bytes().into_iter().enumerate() {
                client.write_all(&[byte]).unwrap();
                if index == 0 {
                    first_tx.send(()).unwrap();
                }
                thread::sleep(Duration::from_millis(40));
            }
            release_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        });
        first_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let started = Instant::now();
        let error = read_proto_limited_deadline::<SequenceHeader>(
            &mut server,
            MAX_PROTO_LEN,
            Instant::now() + Duration::from_millis(50),
        )
        .unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(started.elapsed() < Duration::from_millis(200));
        release_tx.send(()).unwrap();
        writer.join().unwrap();
    }

    #[test]
    fn absolute_deadline_fires_under_per_byte_trickle() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let trickle_stop = stop.clone();
        let writer = thread::spawn(move || {
            while !trickle_stop.load(std::sync::atomic::Ordering::Relaxed) {
                if client.write_all(b"x").is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(80));
            }
        });
        let started = Instant::now();
        let mut buffer = [0u8; 256];
        let error = read_exact_with_deadlines(
            &mut server,
            &mut buffer,
            Some(Duration::from_secs(30)),
            Some(Instant::now() + Duration::from_millis(400)),
        )
        .unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "absolute deadline waited {:?}; trickle reset the idle timer",
            started.elapsed()
        );
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap();
    }
}
