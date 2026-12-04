//! Running independent pieces of work side by side.

/// Runs every job and returns their results in order.
///
/// If `threads` is set, with the `parallel` feature and more than one
/// CPU, the first job runs on the calling thread and each of the others
/// on a thread of its own. The results do not depend on
/// that: the jobs share nothing that any of them writes. Starting a
/// thread costs tens of microseconds, so `threads` should be set only
/// for jobs that take longer.
pub(crate) fn join_all<T, F, const N: usize>(threads: bool, jobs: [F; N]) -> [T; N]
where
    T: Send,
    F: FnOnce() -> T + Send,
{
    #[cfg(feature = "parallel")]
    if threads && N > 1 && std::thread::available_parallelism().is_ok_and(|cpus| cpus.get() > 1) {
        return std::thread::scope(|scope| {
            let mut jobs = jobs.into_iter();
            let first = jobs.next().expect("more than one job");
            let others: Vec<_> = jobs.map(|job| scope.spawn(job)).collect();
            let mut results = vec![first()];
            for other in others {
                // A job's panic becomes the caller's.
                results.push(
                    other
                        .join()
                        .unwrap_or_else(|p| std::panic::resume_unwind(p)),
                );
            }
            match results.try_into() {
                Ok(results) => results,
                Err(_) => unreachable!("one result per job"),
            }
        });
    }
    let _ = threads;
    jobs.map(|job| job())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_come_back_in_order() {
        for threads in [false, true] {
            let jobs: [_; 5] = std::array::from_fn(|i| move || 10 * i);
            assert_eq!(join_all(threads, jobs), [0, 10, 20, 30, 40]);
            assert_eq!(join_all(threads, [|| "only"]), ["only"]);
            let none: [fn() -> u8; 0] = [];
            assert_eq!(join_all(threads, none), [0u8; 0]);
        }
    }

    #[test]
    fn jobs_may_borrow_and_write_their_own_data() {
        let mut data = [1u32, 2, 3];
        let [a, b, c] = &mut data;
        join_all(true, [a, b, c].map(|x| move || *x *= 2));
        assert_eq!(data, [2, 4, 6]);
    }

    #[test]
    #[should_panic(expected = "job failed")]
    fn a_panicking_job_panics_the_caller() {
        join_all(
            true,
            [0, 1, 2].map(|i| {
                move || {
                    if i == 1 {
                        panic!("job failed");
                    }
                }
            }),
        );
    }
}
