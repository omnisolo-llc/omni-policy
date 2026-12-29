// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! App-agnostic Desktop & Agent Safety Gate (`#![forbid(unsafe_code)]`).
//!
//! Provides modular, deterministic safety pillars reusable by any desktop automation
//! agent or host runtime:
//! 1. [`shell_deny`] — POSIX + Windows shell de-obfuscation normalizer and hard-deny rules.
//! 2. [`safety_text`] — Unicode NFD/NFC, fullwidth/math-bold/letterlike, homoglyph, and
//!    invisible/Tag-char normalization plus multilingual irreversible-action risk floor.
//! 3. [`safety_types`] — App-agnostic [`DesktopAction`], [`RiskVerdict`],
//!    [`ElementDescriptor`], [`ScreenRect`], [`ConfirmationRequest`], [`ConfirmationDecision`],
//!    and [`ConfirmationBroker`] trait (zero host-tray or UI-framework coupling).
//! 4. [`modes`] — 5-mode execution state machine (`DryRun`, `Background`, `VirtualDisplay`,
//!    `Drive`, `Guide`) with runtime capability re-checks and Guide-mode mutating &
//!    password-overlay refusals.
//! 5. [`kill_switch`] — Double-`Esc` emergency stop (1s window), `Drive`/`DryRun` physical
//!    takeover detector with `Standard`/`Assistive`/`Custom` pointer drift tolerance,
//!    per-button [`HeldInputTracker`], and runtime-agnostic [`KillSwitchWatch`] subscriptions.
//! 6. [`safety_gate`] — Complete ordered [`SafetyGate`] with `assess`, `ordered_verdict`,
//!    `finalize`, safe fast-path, element-name/dialog risk floor, and unconditional `Guide`
//!    mutation refusal.
//! 7. [`app_notes`] — Bounded per-app user instructions store (`0600` private JSON inside
//!    `0700` dir) with atomic persistence, sanitization, and structural safety isolation.

pub mod app_notes;
pub mod kill_switch;
pub mod modes;
pub mod safety_gate;
pub mod safety_text;
pub mod safety_types;
pub mod shell_deny;

pub(crate) fn cached_regex(
    cell: &'static std::sync::OnceLock<Option<regex::Regex>>,
    pattern: &'static str,
) -> Option<&'static regex::Regex> {
    cell.get_or_init(|| regex::Regex::new(pattern).ok())
        .as_ref()
}

pub use app_notes::{
    app_key, AppNotesConfig, AppNotesError, AppNotesStore, ScopedAppNotes, APP_NOTES_FILE_NAME,
    DEFAULT_MAX_APPS, DEFAULT_MAX_APP_NAME_CHARS, DEFAULT_MAX_NOTES_PER_APP,
    DEFAULT_MAX_NOTE_CHARS,
};
pub use kill_switch::{
    HeldInputTracker, InputMonitorEvent, KillSwitch, KillSwitchAction, KillSwitchConfig,
    KillSwitchStatus, KillSwitchWatch, MouseButtonKind, PointerTolerance, ReleaseEvent,
    DEFAULT_DOUBLE_ESC_WINDOW,
};
pub use modes::{
    overlay_asks_for_secret, ActionVerb, ExecutionMode, GuideOverlayRequest, HostCapabilities,
    ModeRefusal, ModeStateMachine, ModeTransitionError, TaskScope, TransitionApproval,
    VerbDisposition, VirtualDisplayKind,
};
pub use safety_gate::SafetyGate;
pub use safety_text::{
    fast_name_ok, has_line_break, is_backs_out_label, is_invisible_char, is_line_break_char,
    is_plain_line, is_risky_text, leaves_field_at, map_lookalikes, normalize_ui_text, readings,
    strip_marks, LINE_BREAK_CHARS,
};
pub use safety_types::{
    AssessmentContext, ConfirmationBroker, ConfirmationDecision, ConfirmationFuture,
    ConfirmationRequest, DesktopAction, ElementDescriptor, RiskVerdict, SafetyCommand,
    SafetyGateConfig, SafetyVerdict, ScreenRect, TargetPlatform, VerdictAction,
    DEFAULT_CONFIRMATION_TIMEOUT, DEFAULT_RISK_THRESHOLD,
};
pub use shell_deny::{
    matches_posix_shell_deny, matches_unambiguous_windows_deny, matches_windows_shell_deny,
    normalize_shell_for_deny, normalize_windows_shell_for_deny,
};
