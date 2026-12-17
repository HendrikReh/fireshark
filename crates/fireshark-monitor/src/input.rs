//! Frame-counted handoff from the source to the decoder.
use super::{
    Duration, Frame, Instant,
    source::{self, Counters},
};
use std::sync::{
    atomic::Ordering::Relaxed,
    mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError},
};

type Sample = (Frame, Option<u64>);
type Block = Vec<Sample>;

// At 1 Gbit/s this groups about 16 µs of minimum-sized frames. The
// scheduler also hands off partial groups before sleeping.
const GROUP: usize = 32;
// Bound tolerance to the original schedule, never a new timeout per retry.
const GRACE: Duration = Duration::from_millis(1);

pub(super) enum Input {
    Direct(SyncSender<Sample>),
    Paced {
        ready: SyncSender<(Instant, Block)>,
        completed: Receiver<(usize, Block)>,
        current: Block,
        free: usize,
        recovered: u64,
        expired: u64,
    },
}

pub(super) enum Reader {
    Direct(Receiver<Sample>),
    Paced {
        ready: Receiver<(Instant, Block)>,
        max_queue: Duration,
        max_decode: Duration,
        cpu_at_max: Option<u64>,
        recycle: SyncSender<(usize, Block)>,
    },
}

pub(super) fn channel(capacity: usize, paced: bool) -> (Input, Reader) {
    if !paced {
        let (tx, rx) = mpsc::sync_channel(capacity);
        return (Input::Direct(tx), Reader::Direct(rx));
    }
    // Even single-frame groups must fit. Each outstanding frame owns one
    // credit through decoding, including the group still being assembled.
    let (send, ready) = mpsc::sync_channel(capacity);
    let (recycle, completed) = mpsc::sync_channel(capacity);
    (
        Input::Paced {
            ready: send,
            completed,
            current: Block::new(),
            free: capacity,
            recovered: 0,
            expired: 0,
        },
        Reader::Paced {
            ready,
            recycle,
            max_queue: Duration::ZERO,
            max_decode: Duration::ZERO,
            cpu_at_max: None,
        },
    )
}

// A delayed reader may already be past the cutoff. Never restart the
// schedule or grant a fresh millisecond for each frame in a backlog.
fn wait_for_space(
    completed: &Receiver<(usize, Block)>,
    due: Option<Instant>,
    expired: &mut u64,
) -> Result<(usize, Block), RecvTimeoutError> {
    let until = due.ok_or(RecvTimeoutError::Timeout)? + GRACE;
    let wait = until.saturating_duration_since(Instant::now());
    if wait.is_zero() {
        *expired += 1;
        return Err(RecvTimeoutError::Timeout);
    }
    completed.recv_timeout(wait)
}

impl Input {
    pub fn push(
        &mut self,
        frame: Frame,
        ts: Option<u64>,
        due: Option<Instant>,
        stats: &Counters,
    ) -> bool {
        let (completed, current, free, recovered, expired) = match self {
            Self::Direct(send) => return source::enqueue(send, frame, ts, stats),
            Self::Paced {
                completed,
                current,
                free,
                recovered,
                expired,
                ..
            } => (completed, current, free, recovered, expired),
        };
        stats.received.fetch_add(1, Relaxed);
        if current.is_empty() {
            let returned = match completed.try_recv() {
                Ok(block) => Some(block),
                Err(TryRecvError::Disconnected) => return false,
                Err(TryRecvError::Empty) if *free > 0 => None,
                Err(TryRecvError::Empty) => match wait_for_space(completed, due, expired) {
                    Ok(block) => {
                        *recovered += 1;
                        Some(block)
                    }
                    Err(RecvTimeoutError::Disconnected) => return false,
                    Err(RecvTimeoutError::Timeout) => {
                        stats.queue_loss.fetch_add(1, Relaxed);
                        return true;
                    }
                },
            };
            if let Some((count, buffer)) = returned {
                *free += count;
                *current = buffer;
                // After a stall there may be many returned short groups.
                // Reclaim enough slots for one full group in a single pass.
                // Never wait for more space once even one slot is free.
                while *free < GROUP {
                    let Ok((slots, spare)) = completed.try_recv() else {
                        break;
                    };
                    *free += slots;
                    if spare.capacity() > current.capacity() {
                        *current = spare;
                    }
                }
            }
            current.reserve_exact(GROUP.min(*free));
        }
        *free -= 1;
        current.push((frame, ts));
        (current.len() < GROUP && *free > 0) || self.flush()
    }

    pub fn expired(&self) -> u64 {
        match self {
            Self::Direct(_) => 0,
            Self::Paced { expired, .. } => *expired,
        }
    }

    pub fn recovered(&self) -> u64 {
        match self {
            Self::Direct(_) => 0,
            Self::Paced { recovered, .. } => *recovered,
        }
    }

    pub fn flush(&mut self) -> bool {
        if let Self::Paced { ready, current, .. } = self
            && !current.is_empty()
        {
            // Reserve only as many slots as we used for sparse or partial groups.
            current.shrink_to_fit();
            return ready
                .try_send((Instant::now(), std::mem::take(current)))
                .is_ok();
        }
        true
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        // Preserve accepted frames even if the following record fails to parse.
        self.flush();
    }
}

fn receive<T>(rx: &Receiver<T>) -> Result<T, RecvTimeoutError> {
    match rx.try_recv() {
        Ok(item) => Ok(item),
        Err(TryRecvError::Disconnected) => Err(RecvTimeoutError::Disconnected),
        Err(TryRecvError::Empty) => rx.recv_timeout(Duration::from_millis(250)),
    }
}

// The optional probe samples each group on the decoder thread. Keep these
// clock calls out of ordinary release builds and out of the replay reader.
#[cfg(feature = "replay-profile")]
fn thread_cpu_ns() -> Option<u64> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let mut time = std::mem::MaybeUninit::uninit();
        // SAFETY: the thread CPU clock identifies the caller and time is a
        // writable timespec. Only read it on success.
        if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, time.as_mut_ptr()) } == 0 {
            let time = unsafe { time.assume_init() };
            return Some(time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64);
        }
    }
    None
}

impl Reader {
    pub fn report(&self, timing: &mut super::ReplayTiming) {
        if let Self::Paced {
            max_queue,
            max_decode,
            cpu_at_max,
            ..
        } = self
        {
            timing.cpu_at_max_decode_ns = *cpu_at_max;
            timing.max_queue_ns = max_queue.as_nanos() as u64;
            timing.max_decode_ns = max_decode.as_nanos() as u64;
        }
    }

    pub fn visit(
        &mut self,
        mut process: impl FnMut(&Frame, Option<u64>),
    ) -> Result<(), RecvTimeoutError> {
        match self {
            Self::Direct(rx) => {
                let (frame, ts) = receive(rx)?;
                process(&frame, ts);
            }
            Self::Paced {
                ready,
                recycle,
                max_queue,
                max_decode,
                cpu_at_max: _cpu_at_max,
            } => {
                let (sent, mut block) = receive(ready)?;
                #[cfg(feature = "replay-profile")]
                let cpu = thread_cpu_ns();
                let begin = Instant::now();
                *max_queue = (*max_queue).max(begin.saturating_duration_since(sent));
                for (frame, ts) in &block {
                    process(frame, *ts);
                }
                let count = block.len();
                block.clear();
                let elapsed = begin.elapsed();
                if elapsed > *max_decode {
                    *max_decode = elapsed;
                    #[cfg(feature = "replay-profile")]
                    {
                        *_cpu_at_max = cpu.and_then(|start| thread_cpu_ns()?.checked_sub(start));
                    }
                }
                let _ = recycle.try_send((count, block));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(i: u8) -> Frame {
        Frame::builder().data(vec![i; 64]).build().unwrap()
    }

    #[test]
    fn only_a_current_deadline_can_recover_a_waiting_frame() {
        let (send, completed) = mpsc::sync_channel(1);
        send.try_send((1, Block::new())).unwrap();
        let mut expired = 0;
        let past = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            wait_for_space(&completed, Some(past), &mut expired),
            Err(RecvTimeoutError::Timeout)
        );
        assert_eq!(
            wait_for_space(&completed, None, &mut expired),
            Err(RecvTimeoutError::Timeout)
        );
        assert_eq!(
            wait_for_space(
                &completed,
                Some(Instant::now() + Duration::from_secs(1)),
                &mut expired
            )
            .unwrap()
            .0,
            1
        );
        assert_eq!(expired, 1);
        drop(send);
        assert_eq!(
            wait_for_space(
                &completed,
                Some(Instant::now() + Duration::from_secs(1)),
                &mut expired
            ),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn short_groups_share_the_frame_limit_and_drain_in_order() {
        let (mut send, mut recv) = channel(37, true);
        let counts = Counters::default();
        let past = Some(Instant::now() - Duration::from_secs(1));
        for n in 0..=37 {
            assert!(send.push(frame(n), Some(u64::from(n)), past, &counts));
            if n == 0 || n == 3 {
                assert!(send.flush());
            }
        }
        assert_eq!(send.expired(), 1);
        // Exactly 37 frames fit including the incomplete final group. The
        // next deadline has expired, so loss must remain visible.
        assert_eq!(counts.queue_loss.load(Relaxed), 1);
        let mut order = Vec::new();
        let mut collect = |frame: &Frame, time| {
            let n = frame.data()[0];
            assert_eq!(time, Some(u64::from(n)));
            order.push(n);
        };
        recv.visit(&mut collect).unwrap();
        assert!(send.push(frame(38), Some(38), past, &counts));
        drop(send);
        while recv.visit(&mut collect).is_ok() {}
        assert_eq!(order, (0..37).chain([38]).collect::<Vec<_>>());
        assert_eq!(counts.received.load(Relaxed), 39);
        assert_eq!(counts.queue_loss.load(Relaxed), 1);
    }

    #[test]
    fn short_returns_do_not_force_single_frame_groups_after_a_stall() {
        let (mut send, mut recv) = channel(GROUP, true);
        let counts = Counters::default();
        let past = Some(Instant::now() - Duration::from_secs(1));
        // A series of pacing sleeps split the input into singleton groups.
        // Simulate the decoder resuming after the whole queue has filled.
        for n in 0..GROUP {
            assert!(send.push(frame(n as u8), None, past, &counts));
            assert!(send.flush());
        }
        for _ in 0..GROUP {
            recv.visit(|_, _| {}).unwrap();
        }
        // The reader is now catching up. All slots are available at once.
        for n in 0..GROUP {
            assert!(send.push(frame(n as u8), Some(n as u64), past, &counts));
        }
        drop(send);
        let mut received = 0;
        recv.visit(|f, ts| {
            assert_eq!(f.data()[0], received as u8);
            assert_eq!(ts, Some(received));
            received += 1;
        })
        .unwrap();
        assert_eq!(received, GROUP as u64);
        assert_eq!(counts.queue_loss.load(Relaxed), 0);
    }

    #[test]
    fn a_partial_group_survives_producer_exit() {
        let (mut send, mut recv) = channel(64, true);
        let counts = Counters::default();
        for n in 0..5 {
            assert!(send.push(frame(n), None, Some(Instant::now()), &counts));
        }
        drop(send);
        let mut n = 0;
        recv.visit(|f, ts| {
            assert_eq!(f.data(), [n; 64]);
            assert_eq!(ts, None);
            n += 1;
        })
        .unwrap();
        assert_eq!(n, 5);
        assert_eq!(
            recv.visit(|_, _| panic!("duplicate")),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn full_unpaced_queue_drops_immediately_and_does_not_retry() {
        let (mut send, mut recv) = channel(1, false);
        let counts = Counters::default();
        for i in [1, 2] {
            assert!(send.push(frame(i), Some(11), None, &counts));
        }
        assert_eq!(counts.queue_loss.load(Relaxed), 1);
        assert_eq!(send.recovered(), 0);
        assert_eq!(send.expired(), 0);
        recv.visit(|f, ts| {
            assert_eq!(f.data(), [1; 64]);
            assert_eq!(ts, Some(11));
        })
        .unwrap();
    }
}
