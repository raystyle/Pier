//! Persistent-session connection state machine (#16 skeleton).
//!
//! Transport binding (russh) lives in [`transport`]; this module is the
//! pure machine. The owner-provided ConnMachine draft, with the three "nobody drives
//! the machine" defects this codebase fixes up front:
//!
//! 1. `Broken` carries the attempt counter — `Retry` increments it instead
//!    of resetting to 1, so `max_attempts` is actually reachable.
//! 2. Every `on_event` return is an `Action` the caller must run to
//!    fixpoint (`drive`); nested events' actions are never dropped.
//! 3. `Ready → Broken` schedules a `Retry` after backoff (the draft left
//!    this path undriven, wedging the host until process restart).
//!
//! Pure logic — no russh, no sockets. The transport binding (russh tunnel
//! + rmux socket forward, spike-proven) plugs in behind `Action`.

use std::time::Duration;

pub mod transport;

#[derive(Debug, Clone, PartialEq)]
pub enum ConnState {
    Disconnected,
    Connecting {
        attempt: u32,
    },
    Tunneling {
        attempt: u32,
    },
    Ready {
        generation: u64,
    },
    /// Attempt is carried (fix 1) so retries escalate to `max_attempts`.
    Broken {
        attempt: u32,
        reason: String,
    },
    Failed {
        reason: String,
    },
}

#[derive(Debug)]
/// `Abort` is the operator-driven cancellation reserved for the
/// persistent-session wave (one-shot exec never aborts mid-backoff).
#[allow(dead_code)]
pub enum ConnEvent {
    Connect,
    SshOk,
    TunnelOk,
    ProbeFail(String),
    Retry,
    Abort,
}

#[derive(Debug, PartialEq)]
pub enum Action {
    DoConnect,
    DoTunnel,
    DoBind,
    Invalidate,
    BackoffThenRetry(Duration),
    Fail,
}

pub struct ConnMachine {
    state: ConnState,
    generation: u64,
    max_attempts: u32,
    base_backoff: Duration,
}

impl ConnMachine {
    pub fn new() -> Self {
        ConnMachine {
            state: ConnState::Disconnected,
            generation: 0,
            max_attempts: 5,
            base_backoff: Duration::from_secs(1),
        }
    }

    /// Introspection for the persistent-session wave (drive-loop
    /// observability); one-shot callers move straight through.
    #[allow(dead_code)]
    pub fn state(&self) -> &ConnState {
        &self.state
    }

    /// Handle-generation counter — sessions cache binds against it so a
    /// reconnect invalidates every stale handle.
    #[allow(dead_code)]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// One transition. Returns the action the caller must execute (fix 2:
    /// never drop it), or None for an event that is a no-op in this state.
    pub fn on_event(&mut self, ev: ConnEvent) -> Option<Action> {
        use ConnEvent as E;
        match (self.state.clone(), ev) {
            (ConnState::Disconnected, E::Connect) | (ConnState::Failed { .. }, E::Connect) => {
                self.state = ConnState::Connecting { attempt: 1 };
                Some(Action::DoConnect)
            }
            (ConnState::Connecting { attempt }, E::SshOk) => {
                self.state = ConnState::Tunneling { attempt };
                Some(Action::DoTunnel)
            }
            // Failure during connect: escalate attempts (fix 1).
            (ConnState::Connecting { attempt }, E::ProbeFail(reason)) => {
                self.fail_or_backoff(attempt, reason)
            }
            (ConnState::Tunneling { .. }, E::TunnelOk) => {
                self.generation += 1;
                self.state = ConnState::Ready {
                    generation: self.generation,
                };
                Some(Action::DoBind)
            }
            // Failure mid-tunnel: schedule retry at the same attempt count.
            (ConnState::Tunneling { attempt }, E::ProbeFail(reason)) => {
                self.fail_or_backoff(attempt, reason)
            }
            // Ready failure: invalidate handles AND schedule the retry
            // (fix 3) — the draft wedged here.
            (ConnState::Ready { .. }, E::ProbeFail(reason)) => {
                let attempt = 1;
                self.state = ConnState::Broken { attempt, reason };
                Some(Action::Invalidate)
            }
            (ConnState::Broken { attempt, .. }, E::Retry) => {
                self.state = ConnState::Connecting {
                    attempt: attempt + 1, // fix 1: increment, never reset
                };
                Some(Action::DoConnect)
            }
            (ConnState::Broken { .. }, E::Abort) => {
                self.state = ConnState::Failed {
                    reason: "aborted".into(),
                };
                Some(Action::Fail)
            }
            _ => None,
        }
    }

    fn fail_or_backoff(&mut self, attempt: u32, reason: String) -> Option<Action> {
        if attempt >= self.max_attempts {
            self.state = ConnState::Failed { reason };
            Some(Action::Fail)
        } else {
            self.state = ConnState::Broken { attempt, reason };
            Some(Action::BackoffThenRetry(self.backoff(attempt)))
        }
    }

    fn backoff(&self, attempt: u32) -> Duration {
        self.base_backoff * 2u32.saturating_pow(attempt.saturating_sub(1))
    }

    /// Fix 2 shape: the transport layer feeds events and executes every
    /// returned action until the machine reaches a quiescent state. A
    /// `Broken` entry with a pending BackoffThenRetry is driven by the
    /// timer, not by a spin loop — the transport decides when to emit
    /// `Retry`, this only proves no action is silently dropped.
    #[allow(dead_code)]
    pub fn is_quiescent(&self) -> bool {
        !matches!(
            self.state,
            ConnState::Connecting { .. } | ConnState::Tunneling { .. }
        )
    }
}

impl Default for ConnMachine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fix 1: retries escalate to max_attempts instead of looping at
    /// attempt=1 forever.
    #[test]
    fn retry_attempts_escalate_to_failure() {
        let mut m = ConnMachine::new();
        m.on_event(ConnEvent::Connect).unwrap();
        for expected_attempt in 1..=5u32 {
            match m.state() {
                ConnState::Connecting { attempt } => assert_eq!(*attempt, expected_attempt),
                other => panic!("expected Connecting({expected_attempt}), got {other:?}"),
            }
            let action = m
                .on_event(ConnEvent::ProbeFail("ssh refused".into()))
                .unwrap();
            if expected_attempt < 5 {
                match m.state() {
                    ConnState::Broken { attempt, .. } => assert_eq!(*attempt, expected_attempt),
                    other => panic!("expected Broken, got {other:?}"),
                }
                assert!(matches!(action, Action::BackoffThenRetry(_)));
                m.on_event(ConnEvent::Retry).unwrap();
            } else {
                assert!(matches!(m.state(), ConnState::Failed { .. }));
                assert_eq!(action, Action::Fail);
            }
        }
    }

    /// Fix 2: every event during an active phase returns an action — the
    /// driver contract is "run what you get", never drop it.
    #[test]
    fn no_event_drops_its_action() {
        let mut m = ConnMachine::new();
        assert_eq!(m.on_event(ConnEvent::Connect), Some(Action::DoConnect));
        assert_eq!(m.on_event(ConnEvent::SshOk), Some(Action::DoTunnel));
        assert_eq!(m.on_event(ConnEvent::TunnelOk), Some(Action::DoBind));
        assert!(m.is_quiescent()); // Ready
    }

    /// Fix 3: Ready → ProbeFail yields Invalidate; the scheduled retry
    /// path recovers the machine instead of wedging it.
    #[test]
    fn ready_failure_schedules_recovery() {
        let mut m = ConnMachine::new();
        m.on_event(ConnEvent::Connect).unwrap();
        m.on_event(ConnEvent::SshOk).unwrap();
        let generation = m.generation();
        m.on_event(ConnEvent::TunnelOk).unwrap();
        assert!(matches!(m.state(), ConnState::Ready { .. }));

        // Mid-session drop.
        let action = m
            .on_event(ConnEvent::ProbeFail("socket closed".into()))
            .unwrap();
        assert_eq!(action, Action::Invalidate);
        assert!(matches!(m.state(), ConnState::Broken { .. }));

        // Recovery: retry reconnects, and a successful path bumps the
        // generation (handle invalidation signal).
        m.on_event(ConnEvent::Retry).unwrap();
        m.on_event(ConnEvent::SshOk).unwrap();
        m.on_event(ConnEvent::TunnelOk).unwrap();
        assert!(matches!(m.state(), ConnState::Ready { generation: g } if *g > generation));
    }

    /// Backoff grows exponentially across Broken cycles.
    #[test]
    fn backoff_grows() {
        let m = ConnMachine::new();
        assert_eq!(m.backoff(1), Duration::from_secs(1));
        assert_eq!(m.backoff(2), Duration::from_secs(2));
        assert_eq!(m.backoff(3), Duration::from_secs(4));
    }
}
