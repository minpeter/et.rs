//! Continuation-prompt guard decision table for `etctl run`.
//!
//! Port of upstream EternalTerminal `src/terminal/RunGuard.hpp` (#931):
//! once a command has provably started running (`accepted`), never interrupt
//! it as parked on a continuation prompt.

/// Evidence observed on the control session since a bracketed body was injected.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Evidence {
    /// The shell provably began running the body: an OSC-133 `C` or `D` mark,
    /// or the executed start marker in mark framings.
    pub accepted: bool,
    /// Bracketed paste went off (`\x1b[?2004l`) and then on again (`\x1b[?2004h`).
    pub rearmed: bool,
    /// The fallback grace elapsed, for a shell that parks without toggling paste.
    pub past_fallback_grace: bool,
    /// No output arrived recently, so in-flight marks have landed.
    pub stream_settled: bool,
    /// This session reads exit codes from OSC 133 rather than echo markers.
    pub osc_read: bool,
}

/// Decide whether `etctl run` should abort the shell as parked on a continuation prompt.
pub fn should_declare_parked(e: &Evidence) -> bool {
    if e.accepted {
        return false;
    }
    if e.rearmed {
        return true;
    }
    !e.osc_read && e.past_fallback_grace && e.stream_settled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_interrupts_a_body_that_started() {
        assert!(!should_declare_parked(&Evidence {
            accepted: true,
            rearmed: true,
            ..Default::default()
        }));
        assert!(!should_declare_parked(&Evidence {
            accepted: true,
            past_fallback_grace: true,
            stream_settled: true,
            ..Default::default()
        }));
        assert!(!should_declare_parked(&Evidence {
            accepted: true,
            rearmed: true,
            past_fallback_grace: true,
            stream_settled: true,
            osc_read: false,
        }));
    }

    #[test]
    fn catches_a_shell_that_ran_nothing() {
        assert!(should_declare_parked(&Evidence {
            rearmed: true,
            ..Default::default()
        }));
        assert!(should_declare_parked(&Evidence {
            past_fallback_grace: true,
            stream_settled: true,
            ..Default::default()
        }));
    }

    #[test]
    fn waits_for_positive_evidence() {
        assert!(!should_declare_parked(&Evidence {
            past_fallback_grace: true,
            stream_settled: false,
            ..Default::default()
        }));
        assert!(!should_declare_parked(&Evidence {
            past_fallback_grace: false,
            stream_settled: true,
            ..Default::default()
        }));
        assert!(!should_declare_parked(&Evidence {
            osc_read: true,
            past_fallback_grace: true,
            stream_settled: true,
            ..Default::default()
        }));
        assert!(should_declare_parked(&Evidence {
            osc_read: true,
            rearmed: true,
            ..Default::default()
        }));
        assert!(!should_declare_parked(&Evidence::default()));
    }
}
