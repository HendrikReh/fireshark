//! Frame-counted handoff from the source to the decoder.
#[cfg(feature = "replay-profile")]
use super::profile::{Reads, Stage, Start};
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

// At 1 Gbit/s the reader groups about 16 µs of minimum-sized frames,
// or 33 µs for recording. Always flush before a pacing sleep.
const GROUP: usize = 32;
const RECORDING_GROUP: usize = 64;
// Bound tolerance to the original schedule, never a new timeout per retry.
const GRACE: Duration = Duration::from_millis(1);

// Short wake delays can clear without a handoff. At 4 ms of reader lag,
// use the worker until the reader is back within one millisecond. These
// thresholds only select a decoder for already admitted groups.
#[derive(Default)]
pub(super) struct CatchUp {
    parallel: bool,
}

impl CatchUp {
    fn can_help(&mut self, lag: Duration) -> bool {
        if lag >= Duration::from_millis(4) {
            self.parallel = true;
        } else if lag < GRACE {
            self.parallel = false;
        }
        !self.parallel
    }
}

#[derive(Default)]
pub(super) struct Peak {
    wall: Duration,
    cpu: Option<u64>,
    #[cfg(feature = "replay-profile")]
    stage: Box<Stage>,
}

impl Peak {
    fn measure(&mut self, run: impl FnOnce() -> bool) -> bool {
        #[cfg(feature = "replay-profile")]
        let stamp = Start::now();
        #[cfg(feature = "replay-profile")]
        let start = stamp.wall;
        #[cfg(not(feature = "replay-profile"))]
        let start = Instant::now();
        if !run() {
            return false;
        }
        let elapsed = start.elapsed();
        #[cfg(feature = "replay-profile")]
        self.stage.record(stamp, elapsed);
        if elapsed > self.wall {
            self.wall = elapsed;
            #[cfg(feature = "replay-profile")]
            {
                self.cpu = self.stage.cpu_at_max_ns;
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
    Direct {
        send: SyncSender<Sample>,
        /// Wait for space instead of dropping the frame.
        wait: bool,
    },
    Paced {
        ready: SyncSender<(Instant, Block)>,
        completed: Receiver<(usize, Block)>,
        current: Block,
        #[cfg(feature = "replay-profile")]
        reading: Box<Reads>,
        group: usize,
        recording: bool,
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
        return (
            Input::Direct {
                send: tx,
                wait: false,
            },
            Reader::Direct(rx),
        );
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
            #[cfg(feature = "replay-profile")]
            reading: Box::default(),
            group: GROUP,
            recording: false,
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
    // Start only with a free credit. No span can cross a full-queue
    // wait, decoder handoff or pacing sleep. flush ends the current span.
    #[cfg(feature = "replay-profile")]
    pub fn begin_read(&mut self) {
        if let Self::Paced { reading, free, .. } = self
            && *free > 0
        {
            reading.active.get_or_insert_with(Start::now);
        }
    }

    #[inline]
    pub fn push(
        &mut self,
        frame: Frame,
        ts: Option<u64>,
        due: Option<Instant>,
        stats: &Counters,
    ) -> bool {
        let (completed, current, free, recovered, expired, capacity, last_due, group) = match self {
            Self::Direct { send, wait: false } => {
                return source::enqueue(send, frame, ts, stats);
            }
            Self::Direct { send, wait: true } => {
                stats.received.fetch_add(1, Relaxed);
                return send.send((frame, ts)).is_ok();
            }
            Self::Paced {
                completed,
                current,
                free,
                recovered,
                expired,
                capacity,
                due: last_due,
                group,
                ..
            } => (
                completed, current, free, recovered, expired, capacity, last_due, group,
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
            current.reserve_exact((*group).min(*free));
        }
        *last_due = due;
        *free -= 1;
        current.push((frame, ts));
        (current.len() < *group && *free > 0) || self.flush()
    }

    /// libpcap delivers live frames in bursts of up to 250 ms, which can exceed
    /// any queue. While the reader waits, the collector stops reading and the
    /// kernel buffers new frames. It counts those that it has to drop.
    pub fn wait_when_full(&mut self) {
        if let Self::Direct { wait, .. } = self {
            *wait = true;
        }
    }

    pub fn assist(&mut self, record: bool, run: Assist) {
        if let Self::Paced {
            group,
            recording,
            assist,
            ..
        } = self
        {
            *recording = record;
            *group = if record { RECORDING_GROUP } else { GROUP };
            *assist = Some(run);
        }
    }

    pub fn report(&self, timing: &mut super::ReplayTiming) {
        if let Self::Paced {
            inline,
            peak,
            #[cfg(feature = "replay-profile")]
            reading,
            ..
        } = self
        {
            timing.inline_frames = *inline;
            #[cfg(feature = "replay-profile")]
            {
                let profile = timing.profile.get_or_insert_with(Box::default);
                profile.reading = reading.stage.clone();
                profile.inline = peak.stage.as_ref().clone();
                profile.declined_groups = reading.declined;
            }
            peak.report(timing);
        }
    }

    pub fn expired(&self) -> u64 {
        match self {
            Self::Direct { .. } => 0,
            Self::Paced { expired, .. } => *expired,
        }
    }

    pub fn recovered(&self) -> u64 {
        match self {
            Self::Direct { .. } => 0,
            Self::Paced { recovered, .. } => *recovered,
        }
    }

    pub fn flush(&mut self) -> bool {
        #[cfg(feature = "replay-profile")]
        if let Self::Paced { reading, .. } = self
            && let Some(start) = reading.active.take()
        {
            reading.stage.finish(start);
        }
        if let Self::Paced {
            ready,
            current,
            free,
            capacity,
            inline,
            group,
            recording,
            assist,
            due,
            catchup,
            #[cfg(feature = "replay-profile")]
            reading,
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
                && due.is_some_and(|d| catchup.can_help(d.elapsed()))
                && peak.measure(|| {
                    if !run(current) {
                        #[cfg(feature = "replay-profile")]
                        {
                            reading.declined += 1;
                        }
                        return false;
                    }
                    *inline += current.len() as u64;
                    *free += current.len();
                    current.clear();
                    true
                })
            {
                if *recording {
                    *group = RECORDING_GROUP;
                }
                return true;
            }
            // Return credits more frequently when work is queued. Only
            // widen again after the reader finishes a group on its own.
            *group = GROUP;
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

impl Reader {
    pub fn report(&self, timing: &mut super::ReplayTiming) {
        if let Self::Paced {
            max_queue, peak, ..
        } = self
        {
            timing.max_queue_ns = max_queue.as_nanos() as u64;
            #[cfg(feature = "replay-profile")]
            {
                timing.profile.get_or_insert_with(Box::default).worker =
                    peak.stage.as_ref().clone();
            }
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

    // After one direct receive, spend at most 15 more frames on the
    // backlog before checking for a checkpoint. Do not remove any item
    // until the preceding one has been decoded.
    pub fn drain_ready(&self, mut process: impl FnMut(&Frame, Option<u64>) -> bool) {
        if let Self::Direct(rx) = self {
            for (frame, ts) in rx.try_iter().take(15) {
                if !process(&frame, ts) {
                    break;
                }
            }
        }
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
    fn live_bursts_larger_than_the_queue_are_kept_in_order() {
        let (mut send, mut recv) = channel(4, false);
        send.wait_when_full();
        let counts = Counters::default();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut send = send;
                for i in 0..200 {
                    assert!(send.push(frame(i), None, None, &counts));
                }
            });
            // Let the burst fill the queue before decoding starts.
            std::thread::sleep(Duration::from_millis(20));
            for i in 0..200 {
                recv.visit(|f, _| assert_eq!(f.data(), [i; 64])).unwrap();
            }
        });
        assert_eq!(counts.received.load(Relaxed), 200);
        assert_eq!(counts.queue_loss.load(Relaxed), 0);
    }

    #[test]
    fn waiting_live_reader_ends_when_the_decoder_is_gone() {
        let (mut send, recv) = channel(1, false);
        send.wait_when_full();
        let counts = Counters::default();
        assert!(send.push(frame(1), None, None, &counts));
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| send.push(frame(2), None, None, &counts));
            std::thread::sleep(Duration::from_millis(20));
            drop(recv);
            assert!(!waiting.join().unwrap());
        });
    }

    #[test]
    fn late_reader_resumes_help_only_after_catching_up() {
        let mut progress = CatchUp::default();
        let mut sample = |lag| progress.can_help(Duration::from_micros(lag));
        assert!(sample(0));
        assert!(sample(3_999));
        assert!(!sample(4_000));
        assert!(!sample(10_000));
        assert!(!sample(1_000));
        assert!(sample(999));
        assert!(sample(2_000));
    }

    #[test]
    fn inline_groups_wait_for_every_older_credit_and_keep_receipt_times() {
        let (mut send, mut recv) = channel(128, true);
        let counts = Counters::default();
        let due = Some(Instant::now() + Duration::from_secs(10));
        let mut busy = true;
        send.assist(
            false,
            Box::new(move |block| {
                // Simulate a checkpoint taking the decoder on the first attempt.
                if std::mem::take(&mut busy) {
                    return false;
                }
                assert_eq!(block.len(), 1);
                assert_eq!(block[0].0.data(), [4; 64]);
                assert_eq!(block[0].1, Some(104));
                true
            }),
        );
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
        #[cfg(feature = "replay-profile")]
        {
            let profile = timing.profile.as_ref().unwrap();
            assert_eq!(profile.declined_groups, 1);
            assert_eq!(profile.inline.samples, 1);
        }
        assert!(matches!(send, Input::Paced { free: 128, .. }));
        drop(send);
        assert_eq!(
            recv.visit(|_, _| panic!("duplicate")),
            Err(RecvTimeoutError::Disconnected)
        );
        assert_eq!(counts.queue_loss.load(Relaxed), 0);
    }

    #[test]
    fn recording_groups_flush_at_the_frame_limit_and_keep_receipts() {
        let counts = Counters::default();
        let limit = RECORDING_GROUP + 3;
        let (mut send, mut recv) = channel(limit, true);
        send.assist(true, Box::new(|_| false));
        let past = Some(Instant::now() - Duration::from_secs(1));
        for n in 0..=limit {
            assert!(send.push(frame(n as u8), Some(n as u64), past, &counts));
        }
        assert_eq!(counts.queue_loss.load(Relaxed), 1);
        let mut next = 0;
        for size in [RECORDING_GROUP, 3] {
            recv.visit_group(|block| {
                assert_eq!(block.len(), size);
                for (f, ts) in block {
                    assert_eq!(*ts, Some(next));
                    assert_eq!(f.data(), [next as u8; 64]);
                    next += 1;
                }
            })
            .unwrap();
        }
        assert_eq!(next, limit as u64);
    }

    #[test]
    fn recording_widens_only_after_a_successful_inline_group() {
        let counts = Counters::default();
        let (mut send, mut recv) = channel(128, true);
        let mut busy = true;
        send.assist(true, Box::new(move |_| !std::mem::take(&mut busy)));
        let due = Some(Instant::now() + Duration::from_secs(10));
        for n in 0..RECORDING_GROUP {
            assert!(send.push(frame(n as u8), Some(n as u64), due, &counts));
        }
        assert!(matches!(send, Input::Paced { group: GROUP, .. }));
        recv.visit_group(|block| assert_eq!(block.len(), RECORDING_GROUP))
            .unwrap();
        for n in 0..GROUP {
            assert!(send.push(frame(n as u8), Some(n as u64), due, &counts));
        }
        assert!(
            matches!(send, Input::Paced {group: RECORDING_GROUP, inline, ..} if inline == GROUP as u64)
        );
    }

    #[test]
    fn reader_cannot_bypass_a_full_queue() {
        let (mut send, _recv) = channel(GROUP, true);
        let counts = Counters::default();
        send.assist(false, Box::new(|_| panic!("no spare slot")));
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
                #[cfg(feature = "replay-profile")]
                stage: Box::default(),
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
    fn direct_drain_is_bounded_and_stops_before_removing_another_frame() {
        let (mut send, mut recv) = channel(20, false);
        let counts = Counters::default();
        for n in 0..21 {
            assert!(send.push(frame(n), Some(u64::from(n)), None, &counts));
        }
        assert_eq!(counts.queue_loss.load(Relaxed), 1);
        let mut seen = Vec::new();
        recv.visit(|_, ts| seen.push(ts.unwrap())).unwrap();
        recv.drain_ready(|f, ts| {
            assert_eq!(ts, Some(u64::from(f.data()[0])));
            seen.push(ts.unwrap());
            true
        });
        assert_eq!(seen, (0..16).collect::<Vec<_>>());
        recv.drain_ready(|_, ts| {
            seen.push(ts.unwrap());
            false
        });
        assert_eq!(seen.len(), 17);
        recv.drain_ready(|_, ts| {
            seen.push(ts.unwrap());
            true
        });
        assert_eq!(seen, (0..20).collect::<Vec<_>>());
        recv.drain_ready(|_, _| panic!("empty queue"));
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
