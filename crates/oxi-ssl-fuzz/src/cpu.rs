//! The CPU clock a run's budget counts: this process's user and system
//! time, every thread included, plus that of every child it has reaped,
//! read from `/proc/self/stat`.
//!
//! A child's time joins the count only once the parent has waited for it.
//! The engine checks its budget between batches, after the batch's child
//! has exited or been killed and then reaped, so no child is running when
//! the clock is read.

use std::time::Duration;

/// Ticks per second in `/proc`. The kernel reports these times in
/// `USER_HZ`, which is 100 on every architecture Rust targets on Linux,
/// whatever the kernel's own tick rate; `getconf CLK_TCK` prints it.
pub const USER_HZ: u64 = 100;

/// The CPU time this process and its reaped children have used so far.
///
/// # Errors
///
/// When `/proc/self/stat` cannot be read or parsed, as on any system
/// other than Linux.
pub fn used() -> Result<Duration, String> {
    let stat = std::fs::read_to_string("/proc/self/stat")
        .map_err(|error| format!("cannot read /proc/self/stat for the CPU budget: {error}"))?;
    parse(&stat)
}

/// Sums `utime`, `stime`, `cutime`, and `cstime`, fields 14 to 17 of
/// proc(5), from the text of a `stat` file.
fn parse(stat: &str) -> Result<Duration, String> {
    let malformed = || format!("malformed /proc/self/stat: {stat}");
    // The command name, field 2, may hold spaces and parentheses, so the
    // fields are counted from its closing parenthesis, which is field 3's
    // start.
    let (_, rest) = stat.rsplit_once(')').ok_or_else(malformed)?;
    let fields: Vec<u64> = rest
        .split_whitespace()
        .skip(11)
        .take(4)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|_| malformed())?;
    if fields.len() != 4 {
        return Err(malformed());
    }
    let ticks: u64 = fields.iter().sum();
    Ok(Duration::from_millis(ticks.saturating_mul(1000 / USER_HZ)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `command` to its end and gives its status and stdout; a child
    /// still running after a minute is killed and the test fails.
    #[cfg(target_os = "linux")]
    fn finish(
        command: &mut std::process::Command,
    ) -> std::io::Result<(std::process::ExitStatus, Vec<u8>)> {
        use std::io::Read;
        let mut child = command.stdout(std::process::Stdio::piped()).spawn()?;
        let started = std::time::Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if started.elapsed() > Duration::from_secs(60) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{command:?} ran past a minute");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let mut stdout = Vec::new();
        if let Some(mut pipe) = child.stdout.take() {
            pipe.read_to_end(&mut stdout)?;
        }
        Ok((status, stdout))
    }

    #[test]
    fn sums_the_four_time_fields() {
        let stat = "4242 (a (b) c) S 1 4242 4242 0 -1 4194560 100 0 0 0 \
                    250 50 1000 25 20 0 1 0 12345 1000000 200 \
                    18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0";
        assert_eq!(parse(stat), Ok(Duration::from_millis(13_250)));
    }

    #[test]
    fn refuses_a_short_or_garbled_line() {
        assert!(parse("4242 (a) S 1 2 3").is_err());
        assert!(parse("no parenthesis").is_err());
        assert!(parse("1 (a) S 1 1 1 0 -1 0 0 0 0 0 x 1 1 1").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn counts_a_reaped_child_and_this_process() {
        let before = used().expect("clock");
        let (status, _) = finish(
            std::process::Command::new("sh")
                .args(["-c", "i=0; while [ $i -lt 300000 ]; do i=$((i+1)); done"]),
        )
        .expect("sh");
        assert!(status.success());
        let after_child = used().expect("clock");
        assert!(
            after_child - before >= Duration::from_millis(100),
            "the child's time is missing: {:?}",
            after_child - before
        );
        let mut spin = 0_u64;
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_millis(500) {
            spin = std::hint::black_box(spin.wrapping_add(1));
        }
        assert!(
            used().expect("clock") > after_child,
            "this process's time is missing"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn user_hz_is_what_getconf_reports() {
        let Ok((_, stdout)) = finish(std::process::Command::new("getconf").arg("CLK_TCK")) else {
            return;
        };
        let reported = String::from_utf8_lossy(&stdout);
        assert_eq!(reported.trim(), USER_HZ.to_string());
    }
}
