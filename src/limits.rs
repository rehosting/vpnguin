//! Keeping the process alive when descriptors run short, and giving back the
//! ones nobody uses.

use std::fmt::Display;
use std::sync::Mutex;

use tokio::time::{sleep, sleep_until, Duration, Instant};

/// Raise the soft limit on open descriptors to the hard limit. The usual soft
/// limit of 1024 is for programs that use select(2); each forwarded connection
/// needs two descriptors in the guest half.
pub fn raise_descriptor_limit() {
    // SAFETY: both calls get a valid pointer to a local rlimit.
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return;
        }
        let soft = limit.rlim_cur;
        if soft >= limit.rlim_max {
            return;
        }
        limit.rlim_cur = limit.rlim_max;
        if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) == 0 {
            debug!("raised the descriptor limit from {} to {}", soft, limit.rlim_cur);
        } else {
            warn!(
                "unable to raise the descriptor limit: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

/// What an accept loop does about errors: report them, wait, and go on.
///
/// Nearly all accept errors pass, above all a lack of descriptors, which ends
/// when other connections close. Returning instead would end every forwarded
/// service for the rest of the run.
#[derive(Default)]
pub struct AcceptErrors {
    in_a_row: u32,
}

impl AcceptErrors {
    /// An accept worked.
    pub fn reset(&mut self) {
        self.in_a_row = 0;
    }

    /// An accept failed. Waits 50 ms after the first error, and up to 1 s when
    /// they go on, so that neither the CPU nor the log is flooded.
    pub async fn wait(&mut self, what: &str, error: impl Display) {
        error!("unable to accept {what}, will try again: {error}");
        let delay = Duration::from_millis(50 << self.in_a_row.min(5)).min(Duration::from_secs(1));
        self.in_a_row += 1;
        sleep(delay).await;
    }
}

/// Tells when something has not been used for a while.
pub struct Idle {
    last: Mutex<Instant>,
}

impl Idle {
    pub fn new() -> Self {
        Self { last: Mutex::new(Instant::now()) }
    }

    /// Something happened now.
    pub fn touch(&self) {
        *self.last.lock().unwrap() = Instant::now();
    }

    /// Returns once nothing has happened for `limit`. A `limit` of 0 is no limit.
    pub async fn expired(&self, limit: Duration) {
        if limit.is_zero() {
            std::future::pending::<()>().await;
        }
        loop {
            let deadline = *self.last.lock().unwrap() + limit;
            if deadline <= Instant::now() {
                return;
            }
            sleep_until(deadline).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_limit_is_raised_to_the_hard_limit() {
        raise_descriptor_limit();
        let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, 0);
        assert_eq!(limit.rlim_cur, limit.rlim_max);
    }

    #[tokio::test]
    async fn accept_errors_wait_longer_but_never_long() {
        let mut errors = AcceptErrors::default();
        errors.in_a_row = 1000;
        let start = Instant::now();
        errors.wait("test", "some error").await;
        assert!(start.elapsed() >= Duration::from_secs(1));
        assert!(start.elapsed() < Duration::from_secs(2));
        errors.reset();
        let start = Instant::now();
        errors.wait("test", "some error").await;
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[tokio::test]
    async fn idle_counts_from_the_last_use() {
        let idle = Idle::new();
        let start = Instant::now();
        let (limit, use_for) = (Duration::from_millis(200), Duration::from_millis(400));
        let in_use = async {
            while start.elapsed() < use_for {
                idle.touch();
                sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::join!(idle.expired(limit), in_use);
        assert!(start.elapsed() >= use_for + limit - Duration::from_millis(40));
        let never = tokio::time::timeout(limit, idle.expired(Duration::ZERO)).await;
        assert!(never.is_err());
    }
}
