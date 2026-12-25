//! Bounded, nonblocking Unix bridge. Daemon EOF remains observable when the
//! terminal stops reading; final output and ST are drained for a bounded time.
use crate::framing::{Lines, MAX_QUEUE};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// EternalTerminal #947: on macOS, `poll(2)` on `/dev/tty` stdin returns
/// `POLLNVAL` even though the terminal is readable. Fall back to `output`
/// when both descriptors are ttys and `output` was not opened write-only.
fn should_fallback_to_stdout_tty(
    input_poll_nval: bool,
    input_is_tty: bool,
    output_is_tty: bool,
    output_flags: Option<OFlags>,
) -> bool {
    input_poll_nval
        && input_is_tty
        && output_is_tty
        && output_flags.is_some_and(|flags| (flags & OFlags::ACCMODE) != OFlags::WRONLY)
}

fn probe_poll_nval(fd: BorrowedFd<'_>) -> bool {
    let mut probe = [PollFd::new(&fd, PollFlags::IN)];
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    loop {
        match poll(&mut probe, Some(&zero)) {
            Ok(count) => return count > 0 && probe[0].revents().contains(PollFlags::NVAL),
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputNvalAction {
    FallbackToOutput,
    CloseInput,
}

fn classify_input_nval(
    already_using_output: bool,
    input_is_tty: bool,
    output_is_tty: bool,
    output_flags: Option<OFlags>,
) -> InputNvalAction {
    if !already_using_output
        && should_fallback_to_stdout_tty(true, input_is_tty, output_is_tty, output_flags)
    {
        InputNvalAction::FallbackToOutput
    } else {
        InputNvalAction::CloseInput
    }
}

pub fn run(
    stream: &mut UnixStream,
    input: &mut (impl Read + AsFd),
    output: &mut (impl Write + AsFd),
) -> io::Result<()> {
    let input_flags = fcntl_getfl(&*input)?;
    let output_flags = fcntl_getfl(&*output)?;
    let use_output_for_input = should_fallback_to_stdout_tty(
        probe_poll_nval(input.as_fd()),
        rustix::termios::isatty(&*input),
        rustix::termios::isatty(&*output),
        Some(output_flags),
    );
    fcntl_setfl(&*input, input_flags | OFlags::NONBLOCK)?;
    if let Err(error) = fcntl_setfl(&*output, output_flags | OFlags::NONBLOCK) {
        fcntl_setfl(&*input, input_flags)?;
        return Err(error.into());
    }
    let result = relay(stream, input, output, use_output_for_input);
    if result.is_err() {
        let _ = output.write(crate::codes::LEAVE_HTM_MODE);
    }
    // Do not leave control commands for `htm; exec $SHELL` to consume.
    let flush_fd = if use_output_for_input {
        output.as_fd()
    } else {
        input.as_fd()
    };
    if rustix::termios::isatty(flush_fd) {
        let _ = rustix::termios::tcflush(flush_fd, rustix::termios::QueueSelector::IFlush);
    }
    let restore_in = fcntl_setfl(&*input, input_flags).map_err(io::Error::from);
    let restore_out = fcntl_setfl(&*output, output_flags).map_err(io::Error::from);
    result.and(restore_in).and(restore_out)
}

fn relay(
    stream: &mut UnixStream,
    input: &mut (impl Read + AsFd),
    output: &mut (impl Write + AsFd),
    mut use_output_for_input: bool,
) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let mut to_daemon = VecDeque::new();
    let mut to_terminal = VecDeque::from(crate::codes::ENTER_HTM_MODE.to_vec());
    let mut lines = Lines::default();
    let mut stopping = None;
    let mut input_closed = false;
    let mut daemon_closed = false;
    let mut buffer = [0; 4096];
    loop {
        if daemon_closed && stopping.is_none() {
            stopping = Some(Instant::now());
        }
        if let Some(start) = stopping {
            if (to_terminal.is_empty() && to_daemon.is_empty())
                || start.elapsed() >= Duration::from_millis(250)
            {
                // Best effort, never turn a dead terminal into a stuck bridge.
                let _ = output.write(crate::codes::LEAVE_HTM_MODE);
                let _ = output.flush();
                return Ok(());
            }
        }
        let want_input =
            !input_closed && stopping.is_none() && to_daemon.len() < MAX_QUEUE - buffer.len();
        let (stream_events, input_events, output_events) = {
            let mut polls = Vec::with_capacity(3);
            polls.push(PollFd::new(
                &*stream,
                PollFlags::IN
                    | if to_daemon.is_empty() {
                        PollFlags::empty()
                    } else {
                        PollFlags::OUT
                    },
            ));
            // Omit `input` whenever it is closed or superseded by `output`:
            // `poll(2)` still returns `POLLNVAL` even for an empty event mask.
            let input_index = if !use_output_for_input && want_input {
                let index = polls.len();
                polls.push(PollFd::new(&*input, PollFlags::IN));
                Some(index)
            } else {
                None
            };
            let output_index = polls.len();
            let mut output_poll = if to_terminal.is_empty() {
                PollFlags::empty()
            } else {
                PollFlags::OUT
            };
            if use_output_for_input && want_input {
                output_poll |= PollFlags::IN;
            }
            polls.push(PollFd::new(&*output, output_poll));
            match poll(
                &mut polls,
                Some(&Timespec {
                    tv_sec: 0,
                    tv_nsec: 10_000_000,
                }),
            ) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
            let stream_events = polls[0].revents();
            let output_events = polls[output_index].revents();
            let input_events = if !want_input {
                PollFlags::empty()
            } else if use_output_for_input {
                output_events
            } else {
                input_index.map_or(PollFlags::empty(), |index| polls[index].revents())
            };
            (stream_events, input_events, output_events)
        };
        if !input_closed && input_events.contains(PollFlags::NVAL) {
            match classify_input_nval(
                use_output_for_input,
                rustix::termios::isatty(&*input),
                rustix::termios::isatty(&*output),
                fcntl_getfl(&*output).ok(),
            ) {
                InputNvalAction::FallbackToOutput => use_output_for_input = true,
                InputNvalAction::CloseInput => input_closed = true,
            }
        } else if input_events.intersects(PollFlags::IN | PollFlags::HUP) && !input_closed {
            let read_result = if use_output_for_input {
                rustix::io::read(output.as_fd(), &mut buffer).map_err(io::Error::from)
            } else {
                input.read(&mut buffer)
            };
            match read_result {
                Ok(0) => input_closed = true,
                Ok(n) => {
                    // Detect detach locally; a wedged daemon cannot prevent exit.
                    for line in lines.feed(&buffer[..n])? {
                        let detach = line.trim().is_empty()
                            || crate::framing::parse(&line).is_ok_and(|commands| {
                                commands.iter().any(|words| {
                                    matches!(
                                        words.first().map(String::as_str),
                                        None | Some("detach-client" | "detach" | "exit")
                                    )
                                })
                            });
                        if to_daemon.len() + line.len() + 1 > MAX_QUEUE {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "command queue full",
                            ));
                        }
                        to_daemon.extend(line.bytes());
                        to_daemon.push_back(b'\n');
                        if detach {
                            stopping = Some(Instant::now());
                            input_closed = true;
                            break;
                        }
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        if !to_daemon.is_empty() {
            drain(stream, &mut to_daemon)?;
        }
        if input_closed && to_daemon.is_empty() && stopping.is_none() {
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
        if stream_events.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
            && !daemon_closed
        {
            match stream.read(&mut buffer) {
                Ok(0) => daemon_closed = true,
                Ok(n) => {
                    if to_terminal.len() + n <= MAX_QUEUE {
                        to_terminal.extend(&buffer[..n]);
                    } else {
                        stopping = Some(Instant::now());
                        daemon_closed = true;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        if output_events.contains(PollFlags::OUT) {
            drain(output, &mut to_terminal)?;
        }
        if output_events.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL) {
            return Ok(());
        }
    }
}

fn drain(writer: &mut impl Write, queue: &mut VecDeque<u8>) -> io::Result<()> {
    while !queue.is_empty() {
        match writer.write(queue.as_slices().0) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                queue.drain(..n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub struct Stdin(pub std::io::Stdin);
impl Read for Stdin {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.0.lock().read(bytes)
    }
}
impl AsFd for Stdin {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn final_data_is_drained_before_st_on_hup() {
        let (mut client, mut daemon) = UnixStream::pair().unwrap();
        let (mut input, _stdin) = UnixStream::pair().unwrap();
        let (mut output, mut terminal) = UnixStream::pair().unwrap();
        daemon.write_all(b"%output %0 final\\012\n%exit\n").unwrap();
        drop(daemon);
        run(&mut client, &mut input, &mut output).unwrap();
        drop(output);
        let mut bytes = Vec::new();
        terminal.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"\x1bP1000p%output %0 final\\012\n%exit\n\x1b\\");
    }

    #[test]
    fn wedged_terminal_does_not_hide_daemon_eof() {
        let (mut client, mut daemon) = UnixStream::pair().unwrap();
        let (mut input, _stdin) = UnixStream::pair().unwrap();
        let (mut output, _terminal) = UnixStream::pair().unwrap();
        output.set_nonblocking(true).unwrap();
        while output.write(&[b'x'; 16384]).is_ok() {}
        daemon.write_all(b"%exit\n").unwrap();
        drop(daemon);
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            send.send(run(&mut client, &mut input, &mut output))
                .unwrap();
        });
        receive
            .recv_timeout(Duration::from_secs(2))
            .expect("blocked stdout prevented exit")
            .unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn poll_nval_selects_readable_tty_output_fallback_and_disables_unpollable_input() {
        assert!(should_fallback_to_stdout_tty(
            true,
            true,
            true,
            Some(OFlags::RDWR)
        ));
        assert!(should_fallback_to_stdout_tty(
            true,
            true,
            true,
            Some(OFlags::RDONLY)
        ));
        assert!(!should_fallback_to_stdout_tty(
            true,
            true,
            true,
            Some(OFlags::WRONLY)
        ));
        assert!(!should_fallback_to_stdout_tty(
            true,
            true,
            false,
            Some(OFlags::RDWR)
        ));
        assert!(!should_fallback_to_stdout_tty(
            true,
            false,
            true,
            Some(OFlags::RDWR)
        ));
        assert!(!should_fallback_to_stdout_tty(
            false,
            true,
            true,
            Some(OFlags::RDWR)
        ));
        assert!(!should_fallback_to_stdout_tty(true, true, true, None));

        assert_eq!(
            classify_input_nval(false, true, true, Some(OFlags::RDWR)),
            InputNvalAction::FallbackToOutput
        );
        assert_eq!(
            classify_input_nval(true, true, true, Some(OFlags::RDWR)),
            InputNvalAction::CloseInput
        );
        assert_eq!(
            classify_input_nval(false, true, false, Some(OFlags::RDWR)),
            InputNvalAction::CloseInput
        );
        assert_eq!(
            classify_input_nval(false, true, true, Some(OFlags::WRONLY)),
            InputNvalAction::CloseInput
        );

        let (stream, _peer) = UnixStream::pair().unwrap();
        assert!(!probe_poll_nval(stream.as_fd()));
    }

    #[test]
    fn output_fallback_reads_commands_from_readable_output_descriptor() {
        let (mut client, mut daemon) = UnixStream::pair().unwrap();
        let (mut input, _stdin) = UnixStream::pair().unwrap();
        let (mut output, mut terminal) = UnixStream::pair().unwrap();
        output.set_nonblocking(true).unwrap();
        terminal.write_all(b"list-sessions\ndetach\n").unwrap();
        let worker = std::thread::spawn(move || relay(&mut client, &mut input, &mut output, true));
        let mut received = String::new();
        daemon
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        daemon.read_to_string(&mut received).unwrap();
        assert_eq!(received, "list-sessions\ndetach\n");
        drop(daemon);
        worker.join().unwrap().unwrap();
    }
}
