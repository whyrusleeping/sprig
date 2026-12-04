//! The three stages of signing and verification step 5 (spec sections 9
//! and 10), run over all repetitions.
//!
//! Per repetition `j`, `pre(j)` expands tapes; per batch of up to
//! [`BATCH`] consecutive repetitions, `mid` evaluates the bit-sliced
//! circuit; per repetition, `post` commits. `sink` then receives the
//! results in order of `j` on the calling thread, which absorbs them into
//! the challenge hash.
//!
//! With the `parallel` feature (the default), worker threads run the
//! stages while the calling thread runs `sink`. Without it, or when there
//! is a single batch, everything runs on the calling thread. The result
//! does not depend on the thread count: every stage is a pure function of
//! its inputs, and `sink` sees the same values in the same order.

use crate::mpc::BATCH;

/// Runs the stages for repetitions `0..count` and feeds `sink` in order,
/// stopping at the first error from `sink`.
pub(crate) fn run<A, B, C, E>(
    count: usize,
    pre: impl Fn(usize) -> A + Sync,
    mid: impl Fn(usize, Vec<A>) -> Vec<B> + Sync,
    post: impl Fn(usize, B) -> C + Sync,
    sink: impl FnMut(C) -> Result<(), E>,
) -> Result<(), E>
where
    A: Send,
    B: Send,
    C: Send,
{
    #[cfg(feature = "parallel")]
    {
        let workers = threads::workers(count);
        if workers > 0 {
            return threads::run(workers, count, pre, mid, post, sink);
        }
    }
    run_sequential(count, pre, mid, post, sink)
}

fn run_sequential<A, B, C, E>(
    count: usize,
    pre: impl Fn(usize) -> A,
    mid: impl Fn(usize, Vec<A>) -> Vec<B>,
    post: impl Fn(usize, B) -> C,
    mut sink: impl FnMut(C) -> Result<(), E>,
) -> Result<(), E> {
    for j0 in (0..count).step_by(BATCH) {
        let a: Vec<A> = (j0..count.min(j0 + BATCH)).map(&pre).collect();
        for (j, b) in (j0..).zip(mid(j0, a)) {
            sink(post(j, b))?;
        }
    }
    Ok(())
}

#[cfg(feature = "parallel")]
mod threads {
    use std::any::Any;
    use std::panic::{self, AssertUnwindSafe};
    use std::sync::mpsc::{self, Sender};
    use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
    use std::thread::Scope;

    use super::BATCH;

    /// Most worker threads one call starts. Beyond about this many,
    /// signing GA-256 is bound by the calling thread's absorption into the
    /// challenge hash, and more threads only add start-up and cache
    /// traffic (measured on a 96-core machine).
    const MAX_WORKERS: usize = 15;

    /// Worker threads for `count` repetitions: none for a single batch,
    /// else one per available CPU besides the caller's, up to
    /// [`MAX_WORKERS`].
    pub(super) fn workers(count: usize) -> usize {
        if count <= BATCH {
            return 0;
        }
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        (cpus - 1).min(MAX_WORKERS)
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[derive(Clone, Copy)]
    enum Job {
        Pre(usize),
        Mid(usize),
        Post(usize),
    }

    /// Which jobs have been handed out and which are done. Each kind is
    /// handed out in order of repetition (or batch).
    struct Schedule {
        count: usize,
        next_pre: usize,
        next_mid: usize,
        next_post: usize,
        /// Per batch: `pre` jobs not yet done.
        pre_left: Vec<usize>,
        /// Per batch: whether `mid` is done.
        mid_done: Vec<bool>,
        /// Set after a panic or a `sink` error: no more jobs are handed out.
        stop: bool,
    }

    impl Schedule {
        /// The most urgent job that is ready: a `mid` (it unblocks a whole
        /// batch), then a `post` (it feeds `sink`, the one sequential
        /// part), then a `pre`. `Ok(None)` means nothing is left;
        /// `Err(())` that jobs remain but none is ready yet.
        fn claim(&mut self) -> Result<Option<Job>, ()> {
            let batches = self.pre_left.len();
            if self.stop {
                return Ok(None);
            }
            if self.next_mid < batches && self.pre_left[self.next_mid] == 0 {
                self.next_mid += 1;
                return Ok(Some(Job::Mid(self.next_mid - 1)));
            }
            if self.next_post < self.count && self.mid_done[self.next_post / BATCH] {
                self.next_post += 1;
                return Ok(Some(Job::Post(self.next_post - 1)));
            }
            if self.next_pre < self.count {
                self.next_pre += 1;
                return Ok(Some(Job::Pre(self.next_pre - 1)));
            }
            if self.next_post < self.count {
                Err(())
            } else {
                Ok(None)
            }
        }

        /// Records that `job` is done (or was skipped). True if that may
        /// have made another job ready.
        fn finish(&mut self, job: Job) -> bool {
            match job {
                Job::Pre(j) => {
                    self.pre_left[j / BATCH] -= 1;
                    self.pre_left[j / BATCH] == 0
                }
                Job::Mid(b) => {
                    self.mid_done[b] = true;
                    true
                }
                Job::Post(_) => false,
            }
        }
    }

    /// State shared by the workers.
    struct Shared<A, B> {
        schedule: Mutex<Schedule>,
        /// Signalled when a job becomes ready or work stops.
        ready: Condvar,
        panic: Mutex<Option<Box<dyn Any + Send>>>,
        pre_out: Vec<Mutex<Option<A>>>,
        mid_out: Vec<Mutex<Option<B>>>,
    }

    impl<A, B> Shared<A, B> {
        fn stop(&self) {
            lock(&self.schedule).stop = true;
            self.ready.notify_all();
        }

        /// Waits for a ready job; `None` when there are no more.
        fn next_job(&self) -> Option<Job> {
            let mut schedule = lock(&self.schedule);
            loop {
                match schedule.claim() {
                    Ok(job) => return job,
                    Err(()) => {
                        schedule = self
                            .ready
                            .wait(schedule)
                            .unwrap_or_else(PoisonError::into_inner)
                    }
                }
            }
        }

        fn work<C>(
            &self,
            pre: &impl Fn(usize) -> A,
            mid: &impl Fn(usize, Vec<A>) -> Vec<B>,
            post: &impl Fn(usize, B) -> C,
            tx: Sender<(usize, C)>,
        ) {
            let count = self.pre_out.len();
            while let Some(job) = self.next_job() {
                let ran = panic::catch_unwind(AssertUnwindSafe(|| match job {
                    Job::Pre(j) => *lock(&self.pre_out[j]) = Some(pre(j)),
                    Job::Mid(b) => {
                        let j0 = b * BATCH;
                        let a: Option<Vec<A>> = (j0..count.min(j0 + BATCH))
                            .map(|j| lock(&self.pre_out[j]).take())
                            .collect();
                        // A `pre` result is missing only after a stop.
                        if let Some(a) = a {
                            for (j, x) in (j0..).zip(mid(j0, a)) {
                                *lock(&self.mid_out[j]) = Some(x);
                            }
                        }
                    }
                    Job::Post(j) => {
                        if let Some(x) = lock(&self.mid_out[j]).take() {
                            // The receiver is gone only after a stop.
                            let _ = tx.send((j, post(j, x)));
                        }
                    }
                }));
                if let Err(p) = ran {
                    lock(&self.panic).get_or_insert(p);
                    self.stop();
                }
                if lock(&self.schedule).finish(job) {
                    self.ready.notify_all();
                }
            }
        }
    }

    /// Starts `n` threads running `work`, each with its own sender. Each
    /// new thread starts half of the rest, so the last one starts after
    /// about `2 log2(n)` spawns rather than `n`.
    fn spawn_tree<'scope, T, F>(
        s: &'scope Scope<'scope, '_>,
        n: usize,
        work: &'scope F,
        tx: &Sender<T>,
    ) where
        T: Send + 'scope,
        F: Fn(Sender<T>) + Sync,
    {
        if n == 0 {
            return;
        }
        let tx = tx.clone();
        s.spawn(move || {
            let rest = n - 1;
            spawn_tree(s, rest / 2, work, &tx);
            spawn_tree(s, rest - rest / 2, work, &tx);
            work(tx);
        });
    }

    pub(super) fn run<A, B, C, E>(
        workers: usize,
        count: usize,
        pre: impl Fn(usize) -> A + Sync,
        mid: impl Fn(usize, Vec<A>) -> Vec<B> + Sync,
        post: impl Fn(usize, B) -> C + Sync,
        mut sink: impl FnMut(C) -> Result<(), E>,
    ) -> Result<(), E>
    where
        A: Send,
        B: Send,
        C: Send,
    {
        let batches = count.div_ceil(BATCH);
        let shared = Shared {
            schedule: Mutex::new(Schedule {
                count,
                next_pre: 0,
                next_mid: 0,
                next_post: 0,
                pre_left: (0..batches)
                    .map(|b| count.min((b + 1) * BATCH) - b * BATCH)
                    .collect(),
                mid_done: vec![false; batches],
                stop: false,
            }),
            ready: Condvar::new(),
            panic: Mutex::new(None),
            pre_out: (0..count).map(|_| Mutex::new(None)).collect(),
            mid_out: (0..count).map(|_| Mutex::new(None)).collect(),
        };
        let work = |tx: Sender<(usize, C)>| shared.work(&pre, &mid, &post, tx);

        let mut sunk = 0;
        let mut result = Ok(());
        std::thread::scope(|s| {
            let (tx, rx) = mpsc::channel();
            spawn_tree(s, workers, &work, &tx);
            drop(tx);
            // Results arrive roughly in order; hold early ones until their
            // turn. The loop ends when every worker has exited.
            let mut pending: Vec<Option<C>> = (0..count).map(|_| None).collect();
            for (j, c) in rx.iter() {
                pending[j] = Some(c);
                while let Some(c) = pending.get_mut(sunk).and_then(Option::take) {
                    sunk += 1;
                    if let Err(e) = sink(c) {
                        result = Err(e);
                        shared.stop();
                        return;
                    }
                }
            }
        });
        if let Some(p) = lock(&shared.panic).take() {
            panic::resume_unwind(p);
        }
        result?;
        assert_eq!(sunk, count, "pipeline lost a result");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both paths call `sink` with every result in order, and stop at its
    /// first error.
    #[test]
    fn results_arrive_in_order_and_errors_stop() {
        for count in [1, BATCH, BATCH + 1, 5 * BATCH + 17] {
            let run_with = |fail_at: Option<usize>, parallel: bool| {
                let mut seen = Vec::new();
                let pre = |j: usize| j * 3;
                let mid = |j0: usize, a: Vec<usize>| {
                    assert_eq!(j0 % BATCH, 0);
                    assert_eq!(a, (j0..j0 + a.len()).map(|j| j * 3).collect::<Vec<_>>());
                    a.into_iter().map(|x| x + 1).collect()
                };
                let post = |j: usize, x: usize| (j, x * 2);
                let sink = |c: (usize, usize)| {
                    if Some(c.0) == fail_at {
                        return Err(c.0);
                    }
                    seen.push(c);
                    Ok(())
                };
                let r = if parallel {
                    run(count, pre, mid, post, sink)
                } else {
                    run_sequential(count, pre, mid, post, sink)
                };
                (r, seen)
            };
            let want: Vec<(usize, usize)> = (0..count).map(|j| (j, (3 * j + 1) * 2)).collect();
            for parallel in [false, true] {
                assert_eq!(run_with(None, parallel), (Ok(()), want.clone()));
                let fail = count / 2;
                assert_eq!(
                    run_with(Some(fail), parallel),
                    (Err(fail), want[..fail].to_vec())
                );
            }
        }
    }

    #[test]
    #[should_panic(expected = "stage failed")]
    fn a_panicking_stage_panics_the_caller() {
        let _ = run(
            3 * BATCH,
            |j| {
                if j == 100 {
                    panic!("stage failed");
                }
                j
            },
            |_, a| a,
            |_, b| b,
            |_| Ok::<(), ()>(()),
        );
    }
}
