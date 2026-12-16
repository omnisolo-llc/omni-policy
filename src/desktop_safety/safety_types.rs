// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! App-agnostic action, element, platform, verdict, and confirmation broker types
//! for [`super::safety_gate::SafetyGate`].

use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

/// Default normalized risk threshold (`0.0..=1.0`); scores at or above require confirmation.
pub const DEFAULT_RISK_THRESHOLD: f64 = 0.6;

/// Default timeout for interactive confirmation prompts (30 seconds).
pub const DEFAULT_CONFIRMATION_TIMEOUT: Duration = Duration::from_secs(30);

/// Axis-aligned rectangle in screen/frame pixel coordinates.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct ScreenRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl ScreenRect {
    #[must_use]
    pub const fn new(x: i32, y: i32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    #[must_use]
    pub fn right(&self) -> i64 {
        i64::from(self.x) + i64::from(self.width)
    }

    #[must_use]
    pub fn bottom(&self) -> i64 {
        i64::from(self.y) + i64::from(self.height)
    }

    #[must_use]
    pub fn contains_point(&self, px: i32, py: i32) -> bool {
        if self.is_empty() {
            return false;
        }
        let px64 = i64::from(px);
        let py64 = i64::from(py);
        px64 >= i64::from(self.x)
            && px64 < self.right()
            && py64 >= i64::from(self.y)
            && py64 < self.bottom()
    }

    #[must_use]
    pub fn intersects(&self, other: &Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        i64::from(self.x) < other.right()
            && self.right() > i64::from(other.x)
            && i64::from(self.y) < other.bottom()
            && self.bottom() > i64::from(other.y)
    }

    /// Expands the rectangle symmetrically by `pad` pixels on every side.
    #[must_use]
    pub fn expanded(&self, pad: i32) -> Self {
        if self.is_empty() {
            return *self;
        }
        let pad_pos = pad.max(0);
        let pad_u = u32::try_from(pad_pos).unwrap_or(0);
        Self {
            x: self.x.saturating_sub(pad_pos),
            y: self.y.saturating_sub(pad_pos),
            width: self.width.saturating_add(pad_u.saturating_mul(2)),
            height: self.height.saturating_add(pad_u.saturating_mul(2)),
        }
    }
}

/// Target operating system whose platform-specific shortcuts and shell rules apply.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    MacOs,
    Windows,
    Linux,
}

impl TargetPlatform {
    #[must_use]
    pub const fn host_default() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Linux
        }
    }
}

/// Accessibility/DOM descriptor for a target UI element.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ElementDescriptor {
    pub id: Option<u32>,
    pub role: String,
    pub subrole: Option<String>,
    pub name: Option<String>,
    pub label: Option<String>,
    pub placeholder: Option<String>,
    pub help: Option<String>,
    pub dialog_text: Option<String>,
    pub is_secure: bool,
}

impl ElementDescriptor {
    #[must_use]
    pub fn primary_name(&self) -> &str {
        self.name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.label.as_deref().filter(|s| !s.trim().is_empty()))
            .or_else(|| self.placeholder.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or("")
    }

    #[must_use]
    pub fn all_names(&self) -> Vec<&str> {
        [
            self.name.as_deref(),
            self.label.as_deref(),
            self.placeholder.as_deref(),
            self.help.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
    }

    #[must_use]
    pub fn describe(&self) -> String {
        let role = if self.role.is_empty() {
            "element"
        } else {
            self.role.as_str()
        };
        let primary = self.primary_name();
        if primary.is_empty() {
            role.to_string()
        } else {
            format!("{role} \"{primary}\"")
        }
    }

    #[must_use]
    pub fn is_secure_field(&self) -> bool {
        if self.is_secure {
            return true;
        }
        let combined = format!(
            "{} {}",
            self.role.to_ascii_lowercase(),
            self.subrole.as_deref().unwrap_or("").to_ascii_lowercase()
        );
        combined.contains("secure") || combined.contains("password")
    }

    #[must_use]
    pub fn is_fast_input_role(&self) -> bool {
        matches!(
            self.role.as_str(),
            "AXTextField" | "AXSearchField" | "TextField" | "SearchField" | "Edit" | "SearchBox"
        )
    }
}

/// Action proposed by a planner or agent for host-side deterministic safety evaluation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "verb", rename_all = "snake_case")]
pub enum DesktopAction {
    Click {
        x: i32,
        y: i32,
    },
    DoubleClick {
        x: i32,
        y: i32,
    },
    Drag {
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
    },
    TypeText {
        text: String,
    },
    ElementPress {
        element: ElementDescriptor,
    },
    ElementType {
        element: ElementDescriptor,
        text: String,
    },
    ElementFocus {
        element: ElementDescriptor,
    },
    KeyPress {
        keys: Vec<String>,
    },
    KeyHold {
        key: String,
        is_modifier: bool,
    },
    KeyRelease {
        key: String,
    },
    MouseHold,
    MouseRelease,
    ReleaseAll,
    Open {
        target: String,
    },
    Scroll {
        dx: i32,
        dy: i32,
    },
    Move {
        x: i32,
        y: i32,
    },
    Wait {
        ms: u64,
    },
    Annotate,
    ShellExec {
        command: String,
    },
}

/// Compatibility alias for [`DesktopAction`].
pub type SafetyCommand = DesktopAction;

impl DesktopAction {
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Click { x, y } => format!("click ({x}, {y})"),
            Self::DoubleClick { x, y } => format!("double_click ({x}, {y})"),
            Self::Drag { x1, y1, x2, y2 } => format!("drag ({x1}, {y1}) -> ({x2}, {y2})"),
            Self::TypeText { text } => format!("type {} chars", text.chars().count()),
            Self::ElementPress { element } => format!("press {}", element.describe()),
            Self::ElementType { element, text } => {
                format!(
                    "type {} chars into {}",
                    text.chars().count(),
                    element.describe()
                )
            }
            Self::ElementFocus { element } => format!("focus {}", element.describe()),
            Self::KeyPress { keys } => format!("press {}", keys.join("+")),
            Self::KeyHold { key, .. } => format!("hold {key}"),
            Self::KeyRelease { key } => format!("release {key}"),
            Self::MouseHold => "hold mouse".to_string(),
            Self::MouseRelease => "release mouse".to_string(),
            Self::ReleaseAll => "release all".to_string(),
            Self::Open { target } => format!("open \"{target}\""),
            Self::Scroll { dx, dy } => format!("scroll ({dx}, {dy})"),
            Self::Move { x, y } => format!("move ({x}, {y})"),
            Self::Wait { ms } => format!("wait {ms}ms"),
            Self::Annotate => "annotate".to_string(),
            Self::ShellExec { command } => {
                let preview: String = command.chars().take(64).collect();
                format!("shell \"{preview}\"")
            }
        }
    }

    #[must_use]
    pub(crate) fn text_payload(&self) -> Option<&str> {
        match self {
            Self::TypeText { text } | Self::ElementType { text, .. } => Some(text.as_str()),
            _ => None,
        }
    }

    #[must_use]
    pub(crate) fn own_element(&self) -> Option<&ElementDescriptor> {
        match self {
            Self::ElementPress { element }
            | Self::ElementType { element, .. }
            | Self::ElementFocus { element } => Some(element),
            _ => None,
        }
    }
}

/// Outcome category produced by [`super::safety_gate::SafetyGate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictAction {
    Allow,
    Confirm,
    Deny,
}

/// Detailed safety decision returned by `SafetyGate::assess`, `SafetyGate::ordered_verdict`,
/// and `SafetyGate::finalize`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RiskVerdict {
    pub action: VerdictAction,
    pub reason: String,
    pub risk_score: Option<f64>,
    pub fast_path: bool,
    pub floor_triggered: bool,
    pub rule_id: String,
}

/// Compatibility alias for [`RiskVerdict`].
pub type SafetyVerdict = RiskVerdict;

impl RiskVerdict {
    pub(crate) fn allow(
        rule_id: &str,
        reason: impl Into<String>,
        risk_score: Option<f64>,
        fast: bool,
    ) -> Self {
        Self {
            action: VerdictAction::Allow,
            reason: reason.into(),
            risk_score,
            fast_path: fast,
            floor_triggered: false,
            rule_id: rule_id.to_string(),
        }
    }

    pub(crate) fn confirm(
        rule_id: &str,
        reason: impl Into<String>,
        risk_score: Option<f64>,
        floor_triggered: bool,
    ) -> Self {
        Self {
            action: VerdictAction::Confirm,
            reason: reason.into(),
            risk_score,
            fast_path: false,
            floor_triggered,
            rule_id: rule_id.to_string(),
        }
    }

    pub(crate) fn deny(rule_id: &str, reason: impl Into<String>) -> Self {
        Self {
            action: VerdictAction::Deny,
            reason: reason.into(),
            risk_score: Some(1.0),
            fast_path: false,
            floor_triggered: false,
            rule_id: rule_id.to_string(),
        }
    }
}

/// Configuration for [`super::safety_gate::SafetyGate`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SafetyGateConfig {
    pub platform: TargetPlatform,
    pub risk_threshold: f64,
    pub fast_path_enabled: bool,
    /// When `false`, `Confirm` verdicts degrade to `Allow` (hard `Deny` rules ALWAYS remain enforced).
    pub confirmations_enabled: bool,
    /// Timeout applied to [`ConfirmationRequest`]s issued during `SafetyGate::finalize`.
    pub confirmation_timeout: Duration,
}

impl Default for SafetyGateConfig {
    fn default() -> Self {
        Self {
            platform: TargetPlatform::host_default(),
            risk_threshold: DEFAULT_RISK_THRESHOLD,
            fast_path_enabled: true,
            confirmations_enabled: true,
            confirmation_timeout: DEFAULT_CONFIRMATION_TIMEOUT,
        }
    }
}

/// Context passed into `SafetyGate::assess` for element/focus floor and AI risk score evaluation.
#[derive(Clone, Debug, Default)]
pub struct AssessmentContext<'a> {
    /// Optional AI/decider normalized risk score (`0.0..=1.0`). Invalid values (`None`, `NaN`,
    /// `< 0.0`, `> 1.0`) fail closed to `Confirm`. Even `Some(0.0)` can NEVER override hard-deny,
    /// always-confirm rules, or the irreversible-action floor.
    pub ai_risk_score: Option<f64>,
    /// Accessibility elements under the pointer/drop/focus when the action lacks an embedded element.
    pub targets: &'a [ElementDescriptor],
    /// Optional plain-text description of what lies under the cursor/focus.
    pub under_description: &'a str,
    /// Extra keys held by earlier queued commands in the same batch.
    pub planned_held_keys: &'a [String],
    /// Whether an earlier queued command in the same batch holds a mouse button.
    pub planned_mouse_held: bool,
    /// Set to `false` on retry if accessibility focus failed and fell back to coordinate click/type.
    pub allow_fast_path: bool,
}

impl<'a> AssessmentContext<'a> {
    #[must_use]
    pub fn with_ai_score(score: Option<f64>) -> Self {
        Self {
            ai_risk_score: score,
            allow_fast_path: true,
            ..Self::default()
        }
    }
}

/// Boxed future type making [`ConfirmationBroker`] object-safe (`dyn ConfirmationBroker`).
pub type ConfirmationFuture<'a> = Pin<Box<dyn Future<Output = ConfirmationDecision> + Send + 'a>>;

/// Structured confirmation prompt delivered to any host or remote confirmation UI.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConfirmationRequest {
    pub request_id: String,
    pub runtime_id: String,
    pub session_id: String,
    pub command_summary: String,
    pub reason: String,
    pub target_description: String,
    pub risk_score: Option<f64>,
    pub timeout_ms: u64,
}

impl ConfirmationRequest {
    #[must_use]
    pub fn new(
        request_id: impl Into<String>,
        runtime_id: impl Into<String>,
        session_id: impl Into<String>,
        command_summary: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            runtime_id: runtime_id.into(),
            session_id: session_id.into(),
            command_summary: command_summary.into(),
            reason: reason.into(),
            target_description: String::new(),
            risk_score: None,
            timeout_ms: u64::try_from(DEFAULT_CONFIRMATION_TIMEOUT.as_millis()).unwrap_or(30_000),
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        self
    }

    #[must_use]
    pub const fn timeout(&self) -> Duration {
        Duration::from_millis(if self.timeout_ms == 0 {
            1
        } else {
            self.timeout_ms
        })
    }
}

/// Fail-closed user decision returned by a [`ConfirmationBroker`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ConfirmationDecision {
    Approved { source: String },
    Denied { source: String, reason: String },
    Unavailable { source: String, reason: String },
    TimedOut,
}

impl ConfirmationDecision {
    #[must_use]
    pub const fn is_approved(&self) -> bool {
        matches!(self, Self::Approved { .. })
    }

    #[must_use]
    pub const fn is_explicit_user_decision(&self) -> bool {
        matches!(self, Self::Approved { .. } | Self::Denied { .. })
    }
}

/// App-agnostic async broker interface for resolving [`VerdictAction::Confirm`] prompts.
pub trait ConfirmationBroker: Send + Sync {
    fn request_confirmation<'a>(&'a self, request: ConfirmationRequest) -> ConfirmationFuture<'a>;
}
