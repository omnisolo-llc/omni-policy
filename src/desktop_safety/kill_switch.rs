// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Double-`Esc` emergency stop state machine (1s window), physical mouse/keyboard
//! takeover detector for `Drive`/`DryRun` modes with configurable [`PointerTolerance`]
//! (`Standard` vs `Assistive`), immediate release of all held keys and mouse buttons
//! on trigger, and runtime-agnostic [`KillSwitchWatch`] subscriptions.

use super::modes::ExecutionMode;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// Default maximum interval between two physical `Esc` presses that triggers Emergency Stop.
pub const DEFAULT_DOUBLE_ESC_WINDOW: Duration = Duration::from_secs(1);

/// Mouse button identifier tracked for held-button release.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButtonKind {
    Left,
    Right,
    Middle,
}

/// Configurable physical pointer takeover sensitivity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "profile", rename_all = "snake_case")]
pub enum PointerTolerance {
    /// Immediate takeover pause on intentional physical pointer displacement (>= 8px).
    #[default]
    Standard,
    /// Assistive-friendly tolerance for head-trackers, eye-gaze, and switch/tremor users:
    /// requires >= 36px cumulative displacement across >= 3 consecutive samples over >= 120ms.
    Assistive,
    /// Explicit custom displacement/sample/window thresholds.
    Custom {
        min_displacement_px: f64,
        min_sustained_samples: u32,
        sustained_window_ms: u64,
    },
}

impl PointerTolerance {
    #[must_use]
    pub const fn params(self) -> (f64, u32, Duration) {
        match self {
            Self::Standard => (8.0, 1, Duration::from_millis(0)),
            Self::Assistive => (36.0, 3, Duration::from_millis(120)),
            Self::Custom {
                min_displacement_px,
                min_sustained_samples,
                sustained_window_ms,
            } => (
                min_displacement_px,
                min_sustained_samples,
                Duration::from_millis(sustained_window_ms),
            ),
        }
    }
}

/// Configuration for [`KillSwitch`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct KillSwitchConfig {
    pub double_esc_window: Duration,
    pub pointer_tolerance: PointerTolerance,
    /// Maximum gap between consecutive pointer drift samples before resetting the drift anchor.
    pub pointer_drift_reset_gap: Duration,
}

impl Default for KillSwitchConfig {
    fn default() -> Self {
        Self {
            double_esc_window: DEFAULT_DOUBLE_ESC_WINDOW,
            pointer_tolerance: PointerTolerance::Standard,
            pointer_drift_reset_gap: Duration::from_millis(600),
        }
    }
}

/// Event emitted to release held OS inputs safely upon emergency stop or takeover pause.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReleaseEvent {
    /// Drag a held mouse button back to its press origin before releasing so it cannot
    /// accidentally fire a button under the current cursor location.
    MouseDrag {
        x: f64,
        y: f64,
        button: MouseButtonKind,
    },
    MouseUp {
        x: Option<f64>,
        y: Option<f64>,
        button: MouseButtonKind,
    },
    KeyUp {
        key: String,
    },
}

/// Tracks every key and mouse button currently held by the agent so a kill-switch
/// or takeover event guarantees immediate, complete release.
#[derive(Clone, Debug, Default)]
pub struct HeldInputTracker {
    held_keys: BTreeSet<String>,
    held_buttons: BTreeSet<MouseButtonKind>,
    button_origins: BTreeMap<MouseButtonKind, (f64, f64)>,
}

impl HeldInputTracker {
    pub fn record_key_down(&mut self, key: impl Into<String>) {
        let normalized = key.into().trim().to_ascii_lowercase();
        if !normalized.is_empty() {
            self.held_keys.insert(normalized);
        }
    }

    pub fn record_key_up(&mut self, key: &str) {
        let normalized = key.trim().to_ascii_lowercase();
        self.held_keys.remove(&normalized);
    }

    pub fn record_mouse_down(&mut self, button: MouseButtonKind, x: f64, y: f64) {
        self.held_buttons.insert(button);
        if x.is_finite() && y.is_finite() {
            self.button_origins.entry(button).or_insert((x, y));
        }
    }

    pub fn record_mouse_up(&mut self, button: MouseButtonKind) {
        self.held_buttons.remove(&button);
        self.button_origins.remove(&button);
    }

    #[must_use]
    pub fn has_held_inputs(&self) -> bool {
        !self.held_keys.is_empty() || !self.held_buttons.is_empty()
    }

    #[must_use]
    pub fn held_keys(&self) -> &BTreeSet<String> {
        &self.held_keys
    }

    #[must_use]
    pub fn held_buttons(&self) -> &BTreeSet<MouseButtonKind> {
        &self.held_buttons
    }

    /// Drains all held mouse buttons (dragging each back to its press origin first) and held keys.
    pub fn drain_release_events(&mut self) -> Vec<ReleaseEvent> {
        let mut out = Vec::new();
        let buttons: Vec<MouseButtonKind> = self.held_buttons.iter().copied().collect();
        self.held_buttons.clear();
        let mut origins = std::mem::take(&mut self.button_origins);
        for button in buttons {
            if let Some((ox, oy)) = origins.remove(&button) {
                out.push(ReleaseEvent::MouseDrag {
                    x: ox,
                    y: oy,
                    button,
                });
                out.push(ReleaseEvent::MouseUp {
                    x: Some(ox),
                    y: Some(oy),
                    button,
                });
            } else {
                out.push(ReleaseEvent::MouseUp {
                    x: None,
                    y: None,
                    button,
                });
            }
        }
        let keys: Vec<String> = self.held_keys.iter().cloned().collect();
        self.held_keys.clear();
        for key in keys {
            out.push(ReleaseEvent::KeyUp { key });
        }
        out
    }
}

/// Normalized host input event fed into [`KillSwitch::on_input_event`].
#[derive(Clone, Debug, PartialEq)]
pub enum InputMonitorEvent {
    KeyDown {
        key: String,
        is_escape: bool,
        injected_tag: bool,
        timestamp: Duration,
    },
    KeyUp {
        key: String,
        injected_tag: bool,
        timestamp: Duration,
    },
    MouseDown {
        button: MouseButtonKind,
        x: f64,
        y: f64,
        injected_tag: bool,
        timestamp: Duration,
    },
    MouseMove {
        x: f64,
        y: f64,
        injected_tag: bool,
        timestamp: Duration,
    },
    Scroll {
        dx: f64,
        dy: f64,
        injected_tag: bool,
        timestamp: Duration,
    },
}

/// Observable status broadcast over [`KillSwitch::subscribe`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum KillSwitchStatus {
    Armed,
    TakeoverPaused { reason: String },
    EmergencyStopped { reason: String },
}

/// Result of processing a single host input event.
#[derive(Clone, Debug, PartialEq)]
pub enum KillSwitchAction {
    Ignore,
    SingleEscapeRecorded,
    TakeoverPaused {
        reason: String,
        release_events: Vec<ReleaseEvent>,
    },
    EmergencyStopped {
        reason: String,
        release_events: Vec<ReleaseEvent>,
    },
}

#[derive(Debug)]
struct WatchState {
    version: u64,
    status: KillSwitchStatus,
    wakers: BTreeMap<u64, Waker>,
}

impl WatchState {
    fn new(initial: KillSwitchStatus) -> Self {
        Self {
            version: 0,
            status: initial,
            wakers: BTreeMap::new(),
        }
    }

    fn publish(&mut self, status: KillSwitchStatus) {
        self.version = self.version.saturating_add(1);
        self.status = status;
        let wakers = std::mem::take(&mut self.wakers);
        for (_, waker) in wakers {
            waker.wake();
        }
    }
}

/// Runtime-agnostic subscriber handle returned by [`KillSwitch::subscribe`].
#[derive(Debug)]
pub struct KillSwitchWatch {
    id: u64,
    seen_version: u64,
    shared: Arc<Mutex<WatchState>>,
}

static WATCH_ID_SEQ: AtomicU64 = AtomicU64::new(1);

impl Clone for KillSwitchWatch {
    fn clone(&self) -> Self {
        Self {
            id: WATCH_ID_SEQ.fetch_add(1, Ordering::Relaxed),
            seen_version: self.seen_version,
            shared: Arc::clone(&self.shared),
        }
    }
}

impl Drop for KillSwitchWatch {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.shared.lock() {
            guard.wakers.remove(&self.id);
        }
    }
}

impl KillSwitchWatch {
    /// Returns the latest status without marking it seen.
    #[must_use]
    pub fn status(&self) -> KillSwitchStatus {
        self.shared
            .lock()
            .map(|g| g.status.clone())
            .unwrap_or_else(|_| KillSwitchStatus::EmergencyStopped {
                reason: "kill switch watch poisoned".to_string(),
            })
    }

    /// Returns `true` if the kill switch status changed since the last observation.
    #[must_use]
    pub fn has_changed(&self) -> bool {
        self.shared
            .lock()
            .map(|g| g.version != self.seen_version)
            .unwrap_or(true)
    }

    /// Marks the latest status as seen and returns a clone of it.
    #[must_use]
    pub fn borrow_and_update(&mut self) -> KillSwitchStatus {
        match self.shared.lock() {
            Ok(guard) => {
                self.seen_version = guard.version;
                guard.status.clone()
            }
            Err(_) => KillSwitchStatus::EmergencyStopped {
                reason: "kill switch watch poisoned".to_string(),
            },
        }
    }

    /// Asynchronously waits until the status changes from the last seen version
    /// and returns the new status (works with any async executor).
    pub fn changed(&mut self) -> impl Future<Output = KillSwitchStatus> + '_ {
        ChangedFuture { watch: self }
    }
}

struct ChangedFuture<'a> {
    watch: &'a mut KillSwitchWatch,
}

impl Drop for ChangedFuture<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.watch.shared.lock() {
            guard.wakers.remove(&self.watch.id);
        }
    }
}

impl Future for ChangedFuture<'_> {
    type Output = KillSwitchStatus;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Ok(mut guard) = self.watch.shared.lock() else {
            return Poll::Ready(KillSwitchStatus::EmergencyStopped {
                reason: "kill switch watch poisoned".to_string(),
            });
        };
        if guard.version != self.watch.seen_version {
            let status = guard.status.clone();
            let version = guard.version;
            drop(guard);
            self.watch.seen_version = version;
            Poll::Ready(status)
        } else {
            guard.wakers.insert(self.watch.id, cx.waker().clone());
            Poll::Pending
        }
    }
}

#[derive(Clone, Debug)]
struct PointerDriftState {
    anchor: (f64, f64),
    last_pos: (f64, f64),
    started_at: Duration,
    last_sample_at: Duration,
    samples: u32,
}

#[derive(Debug)]
struct InnerState {
    config: KillSwitchConfig,
    last_escape_at: Option<Duration>,
    drift: Option<PointerDriftState>,
    held: HeldInputTracker,
    status: KillSwitchStatus,
    user_event_count: u64,
}

/// Thread-safe Double-`Esc` emergency stop & physical takeover detector.
#[derive(Clone, Debug)]
pub struct KillSwitch {
    stopped: Arc<AtomicBool>,
    inner: Arc<Mutex<InnerState>>,
    watch: Arc<Mutex<WatchState>>,
}

impl Default for KillSwitch {
    fn default() -> Self {
        Self::new(KillSwitchConfig::default())
    }
}

impl KillSwitch {
    #[must_use]
    pub fn new(config: KillSwitchConfig) -> Self {
        Self {
            stopped: Arc::new(AtomicBool::new(false)),
            inner: Arc::new(Mutex::new(InnerState {
                config,
                last_escape_at: None,
                drift: None,
                held: HeldInputTracker::default(),
                status: KillSwitchStatus::Armed,
                user_event_count: 0,
            })),
            watch: Arc::new(Mutex::new(WatchState::new(KillSwitchStatus::Armed))),
        }
    }

    fn publish_status(&self, status: KillSwitchStatus) {
        if let Ok(mut guard) = self.watch.lock() {
            guard.publish(status);
        }
    }

    /// Subscribes to status transitions (`Armed`, `TakeoverPaused`, `EmergencyStopped`).
    #[must_use]
    pub fn subscribe(&self) -> KillSwitchWatch {
        let seen_version = self.watch.lock().map(|g| g.version).unwrap_or(0);
        KillSwitchWatch {
            id: WATCH_ID_SEQ.fetch_add(1, Ordering::Relaxed),
            seen_version,
            shared: Arc::clone(&self.watch),
        }
    }

    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn status(&self) -> KillSwitchStatus {
        self.inner
            .lock()
            .map(|g| g.status.clone())
            .unwrap_or_else(|_| KillSwitchStatus::EmergencyStopped {
                reason: "kill switch state poisoned".to_string(),
            })
    }

    #[must_use]
    pub fn user_event_count(&self) -> u64 {
        self.inner.lock().map(|g| g.user_event_count).unwrap_or(0)
    }

    pub fn set_pointer_tolerance(&self, tolerance: PointerTolerance) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.config.pointer_tolerance = tolerance;
            guard.drift = None;
        }
    }

    /// Records an agent-injected held key so it is guaranteed to be released on stop/takeover.
    pub fn record_agent_key_down(&self, key: impl Into<String>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.held.record_key_down(key);
        }
    }

    pub fn record_agent_key_up(&self, key: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.held.record_key_up(key);
        }
    }

    /// Records an agent-injected held mouse button and press origin.
    pub fn record_agent_mouse_down(&self, button: MouseButtonKind, x: f64, y: f64) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.held.record_mouse_down(button, x, y);
        }
    }

    pub fn record_agent_mouse_up(&self, button: MouseButtonKind) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.held.record_mouse_up(button);
        }
    }

    /// Explicitly triggers emergency stop and immediately returns release events for all held inputs.
    pub fn trigger_emergency_stop(&self, reason: impl Into<String>) -> Vec<ReleaseEvent> {
        let reason = reason.into();
        self.stopped.store(true, Ordering::Release);
        let release_events = if let Ok(mut guard) = self.inner.lock() {
            guard.last_escape_at = None;
            guard.drift = None;
            guard.status = KillSwitchStatus::EmergencyStopped {
                reason: reason.clone(),
            };
            guard.held.drain_release_events()
        } else {
            Vec::new()
        };
        self.publish_status(KillSwitchStatus::EmergencyStopped { reason });
        release_events
    }

    /// Clears a takeover pause or emergency stop after explicit user resume.
    pub fn reset(&self) {
        self.stopped.store(false, Ordering::Release);
        if let Ok(mut guard) = self.inner.lock() {
            guard.last_escape_at = None;
            guard.drift = None;
            guard.status = KillSwitchStatus::Armed;
        }
        self.publish_status(KillSwitchStatus::Armed);
    }

    /// Processes a host input event under `mode`.
    /// - Agent-tagged events (`injected_tag == true`) are ignored.
    /// - Double-`Esc` within `double_esc_window` triggers Emergency Stop in ALL modes.
    /// - Physical mouse/keyboard takeover pauses automation in `Drive` and `DryRun` modes,
    ///   respecting [`PointerTolerance`] (`Standard` vs `Assistive`) for pointer moves.
    /// - Immediately returns [`ReleaseEvent`]s for every held key/mouse button on trigger.
    pub fn on_input_event(
        &self,
        mode: ExecutionMode,
        event: &InputMonitorEvent,
    ) -> KillSwitchAction {
        let Ok(mut guard) = self.inner.lock() else {
            self.stopped.store(true, Ordering::Release);
            return KillSwitchAction::EmergencyStopped {
                reason: "kill switch lock poisoned".to_string(),
                release_events: Vec::new(),
            };
        };

        if self.stopped.load(Ordering::Acquire) {
            let release_events = guard.held.drain_release_events();
            let reason = match &guard.status {
                KillSwitchStatus::EmergencyStopped { reason } => reason.clone(),
                _ => "already stopped".to_string(),
            };
            return KillSwitchAction::EmergencyStopped {
                reason,
                release_events,
            };
        }

        match event {
            InputMonitorEvent::KeyDown {
                is_escape,
                injected_tag,
                timestamp,
                key,
            } => {
                if *injected_tag {
                    return KillSwitchAction::Ignore;
                }
                guard.user_event_count = guard.user_event_count.saturating_add(1);
                let effective_escape = *is_escape
                    || matches!(key.trim().to_ascii_lowercase().as_str(), "escape" | "esc");
                if effective_escape {
                    if let Some(prev) = guard.last_escape_at {
                        if *timestamp >= prev
                            && timestamp.saturating_sub(prev) <= guard.config.double_esc_window
                        {
                            guard.last_escape_at = None;
                            guard.drift = None;
                            let reason =
                                "Esc pressed twice within emergency stop window".to_string();
                            guard.status = KillSwitchStatus::EmergencyStopped {
                                reason: reason.clone(),
                            };
                            let release_events = guard.held.drain_release_events();
                            self.stopped.store(true, Ordering::Release);
                            drop(guard);
                            self.publish_status(KillSwitchStatus::EmergencyStopped {
                                reason: reason.clone(),
                            });
                            return KillSwitchAction::EmergencyStopped {
                                reason,
                                release_events,
                            };
                        }
                    }
                    guard.last_escape_at = Some(*timestamp);
                    if mode.monitors_physical_takeover() {
                        let reason = "physical Escape key pressed during Drive/DryRun".to_string();
                        guard.status = KillSwitchStatus::TakeoverPaused {
                            reason: reason.clone(),
                        };
                        let release_events = guard.held.drain_release_events();
                        drop(guard);
                        self.publish_status(KillSwitchStatus::TakeoverPaused {
                            reason: reason.clone(),
                        });
                        return KillSwitchAction::TakeoverPaused {
                            reason,
                            release_events,
                        };
                    }
                    return KillSwitchAction::SingleEscapeRecorded;
                }

                if mode.monitors_physical_takeover() {
                    let reason = format!("physical keyboard takeover ({key})");
                    guard.status = KillSwitchStatus::TakeoverPaused {
                        reason: reason.clone(),
                    };
                    let release_events = guard.held.drain_release_events();
                    drop(guard);
                    self.publish_status(KillSwitchStatus::TakeoverPaused {
                        reason: reason.clone(),
                    });
                    return KillSwitchAction::TakeoverPaused {
                        reason,
                        release_events,
                    };
                }
                KillSwitchAction::Ignore
            }
            InputMonitorEvent::KeyUp { .. } => KillSwitchAction::Ignore,
            InputMonitorEvent::MouseDown {
                injected_tag,
                button,
                ..
            } => {
                if *injected_tag {
                    return KillSwitchAction::Ignore;
                }
                guard.user_event_count = guard.user_event_count.saturating_add(1);
                if mode.monitors_physical_takeover() {
                    let reason = format!("physical mouse click takeover ({button:?})");
                    guard.status = KillSwitchStatus::TakeoverPaused {
                        reason: reason.clone(),
                    };
                    let release_events = guard.held.drain_release_events();
                    drop(guard);
                    self.publish_status(KillSwitchStatus::TakeoverPaused {
                        reason: reason.clone(),
                    });
                    return KillSwitchAction::TakeoverPaused {
                        reason,
                        release_events,
                    };
                }
                KillSwitchAction::Ignore
            }
            InputMonitorEvent::Scroll { injected_tag, .. } => {
                if *injected_tag {
                    return KillSwitchAction::Ignore;
                }
                guard.user_event_count = guard.user_event_count.saturating_add(1);
                if mode.monitors_physical_takeover() {
                    let reason = "physical scroll takeover".to_string();
                    guard.status = KillSwitchStatus::TakeoverPaused {
                        reason: reason.clone(),
                    };
                    let release_events = guard.held.drain_release_events();
                    drop(guard);
                    self.publish_status(KillSwitchStatus::TakeoverPaused {
                        reason: reason.clone(),
                    });
                    return KillSwitchAction::TakeoverPaused {
                        reason,
                        release_events,
                    };
                }
                KillSwitchAction::Ignore
            }
            InputMonitorEvent::MouseMove {
                x,
                y,
                injected_tag,
                timestamp,
            } => {
                if *injected_tag || !x.is_finite() || !y.is_finite() {
                    return KillSwitchAction::Ignore;
                }
                guard.user_event_count = guard.user_event_count.saturating_add(1);
                if !mode.monitors_physical_takeover() {
                    return KillSwitchAction::Ignore;
                }
                let (raw_min_disp, min_samples, min_window) =
                    guard.config.pointer_tolerance.params();
                let min_disp = if raw_min_disp.is_finite() && raw_min_disp >= 0.0 {
                    raw_min_disp
                } else {
                    8.0
                };
                let reset_gap = guard.config.pointer_drift_reset_gap;

                let drift = match guard.drift.as_mut() {
                    Some(d)
                        if *timestamp >= d.last_sample_at
                            && timestamp.saturating_sub(d.last_sample_at) <= reset_gap =>
                    {
                        let step_dist = (*x - d.last_pos.0).hypot(*y - d.last_pos.1);
                        let dist_from_anchor = (*x - d.anchor.0).hypot(*y - d.anchor.1);
                        d.last_pos = (*x, *y);
                        d.last_sample_at = *timestamp;
                        if min_samples > 1 {
                            if step_dist < 2.0 {
                                if d.samples == 0 {
                                    d.anchor = (*x, *y);
                                    d.started_at = *timestamp;
                                }
                                return KillSwitchAction::Ignore;
                            }
                            if d.samples > 0 && dist_from_anchor < (min_disp * 0.25).max(4.0) {
                                // Pointer oscillated back near anchor (tremor): re-anchor.
                                d.anchor = (*x, *y);
                                d.started_at = *timestamp;
                                d.samples = 0;
                                return KillSwitchAction::Ignore;
                            }
                        }
                        d.samples = d.samples.saturating_add(1);
                        d
                    }
                    _ => {
                        guard.drift = Some(PointerDriftState {
                            anchor: (*x, *y),
                            last_pos: (*x, *y),
                            started_at: *timestamp,
                            last_sample_at: *timestamp,
                            samples: 0,
                        });
                        return KillSwitchAction::Ignore;
                    }
                };

                let dx = *x - drift.anchor.0;
                let dy = *y - drift.anchor.1;
                let distance = dx.hypot(dy);
                let elapsed = timestamp.saturating_sub(drift.started_at);

                if distance >= min_disp && drift.samples >= min_samples && elapsed >= min_window {
                    let reason = format!(
                        "physical mouse movement takeover ({distance:.1}px over {}ms)",
                        elapsed.as_millis()
                    );
                    guard.drift = None;
                    guard.status = KillSwitchStatus::TakeoverPaused {
                        reason: reason.clone(),
                    };
                    let release_events = guard.held.drain_release_events();
                    drop(guard);
                    self.publish_status(KillSwitchStatus::TakeoverPaused {
                        reason: reason.clone(),
                    });
                    return KillSwitchAction::TakeoverPaused {
                        reason,
                        release_events,
                    };
                }
                KillSwitchAction::Ignore
            }
        }
    }
}
