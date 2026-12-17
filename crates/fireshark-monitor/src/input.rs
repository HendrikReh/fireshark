//! Frame-counted handoff from the source to the decoder.
use super::{
    Duration, Frame, Instant,
    source::{self, Counters},
};
use std::sync::{
    atomic::Ordering::Relaxed,
    mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError},
};

pub(super) type Sample = (Frame, Option<u64>);
type Block = Vec<Sample>;
type Assist = Box<dyn FnMut(&[Sample]) -> bool + Send>;

// At 1 Gbit/s this groups about 16 µs of minimum-sized frames. The
// scheduler also hands off partial groups before sleeping.
const GROUP: usize = 32;
// Bound tolerance to the original schedule, never a new timeout per retry.
const GRACE: Duration = Duration::from_millis(1);

// Falling behind once can be a scheduling pause. Check progress against
// the original wire clock over successive windows before giving the work
// back to the dedicated decoder. This never changes the admission cutoff.
#[derive(Default)]
pub(super) struct CatchUp {
    window: Option<(Instant, Duration)>,
    slipping: bool,
}

impl CatchUp {
    fn can_help(&mut self, now: Instant, due: Instant) -> bool {
        let lag = now.saturating_duration_since(due);
        if lag < GRACE {
            *self = Self::default();
            return true;
        }
        let (start, initial) = *self.window.get_or_insert((now, lag));
        if now.duration_since(start) < 2 * GRACE {
            return true;
        }
        // Once offloaded, stay parallel until the backlog shrinks.
        if lag >= initial && self.slipping {
            return false;
        }
        self.window = Some((now, lag));
        self.slipping = lag >= initial;
        true
    }
}

#[derive(Default)]
pub(super) struct Peak {
    wall: Duration,
    cpu: Option<u64>,
}

impl Peak {
    fn measure(&mut self, run: impl FnOnce() -> bool) -> bool {
        #[cfg(feature = "replay-profile")]
        let cpu = thread_cpu_ns();
        let start = Instant::now();
        if !run() {
            return false;
        }
        let elapsed = start.elapsed();
        if elapsed > self.wall {
            self.wall = elapsed;
            #[cfg(feature = "replay-profile")]
            {
                self.cpu = cpu.and_then(|start| thread_cpu_ns()?.checked_sub(start));
            }
        }
        true
    }

    fn report(&self, timing: &mut super::ReplayTiming) {
        let ns = self.wall.as_nanos() as u64;
        if ns > timing.max_decode_ns {
            timing.max_decode_ns = ns;
            timing.cpu_at_max_decode_ns = self.cpu;
        }
    }
}

pub(super) enum Input {
    Direct(SyncSender<Sample>),
    Paced {
        ready: SyncSender<(Instant, Block)>,
        completed: Receiver<(usize, Block)>,
        current: Block,
        assist: Option<Assist>,
        catchup: CatchUp,
        peak: Peak,
        due: Option<Instant>,
        capacity: usize,
        inline: u64,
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
        peak: Peak,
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
            assist: None,
            catchup: CatchUp::default(),
            peak: Peak::default(),
            due: None,
            capacity,
            inline: 0,
            free: capacity,
            recovered: 0,
            expired: 0,
        },
        Reader::Paced {
            ready,
            recycle,
            max_queue: Duration::ZERO,
            peak: Peak::default(),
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
        let (completed, current, free, recovered, expired, capacity, last_due) = match self {
            Self::Direct(send) => return source::enqueue(send, frame, ts, stats),
            Self::Paced {
                completed,
                current,
                free,
                recovered,
                expired,
                capacity,
                due: last_due,
                ..
            } => (
                completed, current, free, recovered, expired, capacity, last_due,
            ),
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
                // Reclaim all available slots without waiting. Otherwise a
                // stale credit could hide an idle decoder indefinitely.
                while *free < *capacity {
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
        *last_due = due;
        *free -= 1;
        current.push((frame, ts));
        (current.len() < GROUP && *free > 0) || self.flush()
    }

    pub fn assist(&mut self, run: Assist) {
        if let Self::Paced { assist, .. } = self {
            *assist = Some(run);
        }
    }

    pub fn report(&self, timing: &mut super::ReplayTiming) {
        if let Self::Paced { inline, peak, .. } = self {
            timing.inline_frames = *inline;
            peak.report(timing);
        }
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
        if let Self::Paced {
            ready,
            current,
            free,
            capacity,
            inline,
            assist,
            due,
            catchup,
            peak,
            ..
        } = self
            && !current.is_empty()
        {
            // The producer holds credits for this group. If every other
            // credit is back, no older frames can be queued or in flight.
            if *free > 0
                && *free + current.len() == *capacity
                && let Some(run) = assist
                && due.is_some_and(|d| catchup.can_help(Instant::now(), d))
                && peak.measure(|| {
                    if !run(current) {
                        return false;
                    }
                    *inline += current.len() as u64;
                    *free += current.len();
                    current.clear();
                    true
                })
            {
                return true;
            }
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

// Measure CPU on whichever thread runs the group. Ordinary builds omit
// both clock calls.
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
            max_queue, peak, ..
        } = self
        {
            timing.max_queue_ns = max_queue.as_nanos() as u64;
            peak.report(timing);
        }
    }

    #[cfg(test)]
    pub fn visit(
        &mut self,
        mut process: impl FnMut(&Frame, Option<u64>),
    ) -> Result<(), RecvTimeoutError> {
        self.visit_group(|block| {
            for (frame, ts) in block {
                process(frame, *ts);
            }
        })
    }

    pub fn visit_group(&mut self, process: impl FnOnce(&[Sample])) -> Result<(), RecvTimeoutError> {
        match self {
            Self::Direct(rx) => {
                let item = receive(rx)?;
                process(std::slice::from_ref(&item));
            }
            Self::Paced {
                ready,
                recycle,
                max_queue,
                peak,
            } => {
                let (sent, mut block) = receive(ready)?;
                *max_queue = (*max_queue).max(sent.elapsed());
                let count = block.len();
                peak.measure(|| {
                    process(&block);
                    block.clear();
                    true
                });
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
    fn sustained_lateness_switches_to_parallel_until_progress_resumes() {
        let start = Instant::now();
        let mut progress = CatchUp::default();
        let mut sample = |elapsed, lag| {
            let now = start + Duration::from_millis(elapsed);
            progress.can_help(now, now - Duration::from_millis(lag))
        };
        assert!(sample(0, 0));
        assert!(sample(2, 2));
        assert!(sample(4, 3));
        assert!(!sample(6, 4));
        assert!(!sample(7, 4));
        assert!(sample(8, 2));
        assert!(sample(9, 0));
        assert!(sample(12, 3));
        assert!(sample(14, 2));
        assert!(sample(16, 1));
    }

    #[test]
    fn inline_groups_wait_for_every_older_credit_and_keep_receipt_times() {
        let (mut send, mut recv) = channel(128, true);
        let counts = Counters::default();
        let due = Some(Instant::now() + Duration::from_secs(10));
        let mut busy = true;
        send.assist(Box::new(move |block| {
            // Simulate a checkpoint taking the decoder on the first attempt.
            if std::mem::take(&mut busy) {
                return false;
            }
            assert_eq!(block.len(), 1);
            assert_eq!(block[0].0.data(), [4; 64]);
            assert_eq!(block[0].1, Some(104));
            true
        }));
        for n in 0..3 {
            assert!(send.push(frame(n), Some(100 + n as u64), due, &counts));
            assert!(send.flush());
        }
        recv.visit(|f, _| assert_eq!(f.data(), [0; 64])).unwrap();
        assert!(send.push(frame(3), Some(103), due, &counts));
        assert!(send.flush());
        for n in 1..4 {
            recv.visit(|f, t| {
                assert_eq!(f.data(), [n; 64]);
                assert_eq!(t, Some(100 + n as u64));
            })
            .unwrap();
        }
        assert!(send.push(frame(4), Some(104), due, &counts));
        assert!(send.flush());
        let mut timing = super::super::ReplayTiming::default();
        send.report(&mut timing);
        assert_eq!(timing.inline_frames, 1);
        assert!(matches!(send, Input::Paced { free: 128, .. }));
        drop(send);
        assert_eq!(
            recv.visit(|_, _| panic!("duplicate")),
            Err(RecvTimeoutError::Disconnected)
        );
        assert_eq!(counts.queue_loss.load(Relaxed), 0);
    }

    #[test]
    fn reader_cannot_bypass_a_full_queue() {
        let (mut send, _recv) = channel(GROUP, true);
        let counts = Counters::default();
        send.assist(Box::new(|_| panic!("no spare slot")));
        let past = Some(Instant::now() - Duration::from_secs(1));
        for n in 0..=GROUP {
            assert!(send.push(frame(n as u8), None, past, &counts));
        }
        assert_eq!(send.expired(), 1);
        assert_eq!(counts.queue_loss.load(Relaxed), 1);
    }

    #[test]
    fn slowest_group_keeps_its_own_cpu_measurement() {
        let mut timing = super::super::ReplayTiming::default();
        for (wall, cpu) in [(7, 5), (11, 3), (9, 8)] {
            Peak {
                wall: Duration::from_nanos(wall),
                cpu: Some(cpu),
            }
            .report(&mut timing);
        }
        assert_eq!(timing.max_decode_ns, 11);
        assert_eq!(timing.cpu_at_max_decode_ns, Some(3));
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
