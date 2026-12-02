//! Upstream error circuit breaker with generation-scoped half-open probing.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub(super) const CIRCUIT_BREAKER_THRESHOLD: u32 = 5;
const CIRCUIT_BREAKER_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
struct CircuitState {
    consecutive_errors: u32,
    open_until: Option<Instant>,
    next_probe_token: u64,
    active_probe_token: Option<u64>,
}

/// Self-contained upstream error circuit breaker.
///
/// Generation checks compare against the broker's `config_generation` atomic so stale
/// completions or probe drops from a superseded config generation are safely ignored.
#[derive(Debug, Default)]
pub(super) struct CircuitBreaker {
    state: Mutex<CircuitState>,
}

pub(super) struct ProbeGuard<'a> {
    breaker: &'a CircuitBreaker,
    config_generation: &'a AtomicU64,
    generation: u64,
    probe_token: Option<u64>,
    active: bool,
}

impl ProbeGuard<'_> {
    pub(super) fn probe_token(&self) -> Option<u64> {
        self.probe_token
    }

    pub(super) fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        if self.active
            && let Some(tok) = self.probe_token
            && self.config_generation.load(Ordering::Acquire) == self.generation
        {
            let mut cb = self.breaker.state.lock().expect("decision circuit lock");
            if cb.active_probe_token == Some(tok) {
                cb.active_probe_token = None;
            }
        }
    }
}

pub(super) enum CircuitAdmission<'a> {
    Admitted(ProbeGuard<'a>),
    CircuitOpen,
    ConfigChanged,
}

impl CircuitBreaker {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn reset(&self) {
        let mut cb = self.state.lock().expect("decision circuit lock");
        cb.consecutive_errors = 0;
        cb.open_until = None;
        cb.active_probe_token = None;
    }

    pub(super) fn try_acquire<'a>(
        &'a self,
        config_generation: &'a AtomicU64,
        generation: u64,
        is_observe: bool,
    ) -> CircuitAdmission<'a> {
        let mut cb = self.state.lock().expect("decision circuit lock");
        if config_generation.load(Ordering::Acquire) != generation {
            return CircuitAdmission::ConfigChanged;
        }
        if let Some(until) = cb.open_until {
            if Instant::now() < until {
                return CircuitAdmission::CircuitOpen;
            }
            // Observations respect an open/half-open circuit without stealing the sync probe slot.
            if is_observe || cb.active_probe_token.is_some() {
                return CircuitAdmission::CircuitOpen;
            }
            cb.next_probe_token = cb.next_probe_token.wrapping_add(1).max(1);
            let tok = cb.next_probe_token;
            cb.active_probe_token = Some(tok);
            return CircuitAdmission::Admitted(ProbeGuard {
                breaker: self,
                config_generation,
                generation,
                probe_token: Some(tok),
                active: true,
            });
        }
        CircuitAdmission::Admitted(ProbeGuard {
            breaker: self,
            config_generation,
            generation,
            probe_token: None,
            active: true,
        })
    }

    pub(super) fn record_success(
        &self,
        config_generation: &AtomicU64,
        generation: u64,
        probe_token: Option<u64>,
    ) {
        let mut cb = self.state.lock().expect("decision circuit lock");
        if config_generation.load(Ordering::Acquire) != generation {
            return;
        }
        if (cb.active_probe_token.is_some() || cb.open_until.is_some())
            && (probe_token.is_none() || cb.active_probe_token != probe_token)
        {
            return;
        }
        cb.consecutive_errors = 0;
        cb.open_until = None;
        cb.active_probe_token = None;
    }

    pub(super) fn record_failure(
        &self,
        config_generation: &AtomicU64,
        generation: u64,
        probe_token: Option<u64>,
    ) {
        let mut cb = self.state.lock().expect("decision circuit lock");
        if config_generation.load(Ordering::Acquire) != generation {
            return;
        }
        if let Some(tok) = probe_token {
            if cb.active_probe_token != Some(tok) {
                return;
            }
            cb.active_probe_token = None;
            cb.consecutive_errors = cb.consecutive_errors.saturating_add(1);
            cb.open_until = Some(Instant::now() + CIRCUIT_BREAKER_COOLDOWN);
            tracing::warn!(
                cooldown_secs = CIRCUIT_BREAKER_COOLDOWN.as_secs(),
                half_open_probe = true,
                "re-opening semantic decision model circuit breaker after failed half-open probe"
            );
            return;
        }
        // Closed-state failure: do not interfere with an already open or half-open breaker.
        if cb.open_until.is_some() || cb.active_probe_token.is_some() {
            return;
        }
        cb.consecutive_errors = cb.consecutive_errors.saturating_add(1);
        if cb.consecutive_errors >= CIRCUIT_BREAKER_THRESHOLD {
            cb.open_until = Some(Instant::now() + CIRCUIT_BREAKER_COOLDOWN);
            tracing::warn!(
                cooldown_secs = CIRCUIT_BREAKER_COOLDOWN.as_secs(),
                half_open_probe = false,
                "opening semantic decision model circuit breaker after consecutive upstream failures"
            );
        }
    }
}
