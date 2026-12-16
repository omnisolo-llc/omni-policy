// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Five explicit host-side computer-use execution modes, deterministic transition
//! rules, capability checks, and Guide-mode unconditional mutation & password-overlay
//! refusal.

use super::safety_text::readings;
use super::safety_types::ScreenRect;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use thiserror::Error;

fn cached_regex(
    cell: &'static OnceLock<Option<Regex>>,
    pattern: &'static str,
) -> Option<&'static Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

/// Host-side execution mode controlling how (and whether) an agent may interact
/// with the desktop environment.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    /// Plan, evaluate safety, and log without injecting OS HID or mutating the host.
    DryRun,
    /// Default for single-app automation: target-bound background AX/UIA/CDP interaction
    /// without commandeering physical cursor or keyboard focus.
    Background,
    /// Default for full-desktop / multi-app automation: isolated virtual display
    /// (`IddCx` on Windows, `CGVirtualDisplay` on macOS, `Xvfb` on Linux).
    VirtualDisplay,
    /// Explicit opt-in physical HID control guarded by kill switch + takeover detector.
    Drive,
    /// Annotate-only coaching overlay: host unconditionally refuses EVERY mutating verb
    /// regardless of planner output and never draws over password/secure fields.
    Guide,
}

impl ExecutionMode {
    /// Canonical default mode for a given automation scope:
    /// - Single-app -> [`ExecutionMode::Background`]
    /// - Full-desktop or multi-app -> [`ExecutionMode::VirtualDisplay`]
    #[must_use]
    pub const fn default_for_scope(scope: TaskScope) -> Self {
        match scope {
            TaskScope::SingleApp => Self::Background,
            TaskScope::FullDesktop | TaskScope::MultiApp => Self::VirtualDisplay,
        }
    }

    /// Returns `true` if this mode is allowed to mutate live host state.
    #[must_use]
    pub const fn allows_live_mutation(self) -> bool {
        matches!(self, Self::Background | Self::VirtualDisplay | Self::Drive)
    }

    /// Returns `true` if physical mouse/keyboard takeover detection is active.
    #[must_use]
    pub const fn monitors_physical_takeover(self) -> bool {
        matches!(self, Self::Drive | Self::DryRun)
    }

    /// Returns `true` if transitioning into `target` is a safe downgrade that
    /// never increases host privilege.
    #[must_use]
    pub const fn is_safe_downgrade(target: Self) -> bool {
        matches!(target, Self::DryRun | Self::Guide)
    }
}

/// Scope of an automation session used to pick the safe default execution mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskScope {
    SingleApp,
    FullDesktop,
    MultiApp,
}

/// Platform-native virtual display backend leveraged by [`ExecutionMode::VirtualDisplay`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtualDisplayKind {
    /// Windows Indirect Display Driver (`IddCx`).
    IddCx,
    /// macOS CoreGraphics virtual display (`CGVirtualDisplay`).
    CgVirtualDisplay,
    /// Linux headless X virtual framebuffer (`Xvfb`).
    Xvfb,
}

/// Host capabilities probed at runtime before permitting mode transitions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub single_app_background: bool,
    pub virtual_display: Option<VirtualDisplayKind>,
    pub physical_hid: bool,
    pub overlay_draw: bool,
    pub input_monitoring: bool,
    pub has_bound_target_app: bool,
}

impl HostCapabilities {
    /// Verifies whether `mode` is supported by this host's probed capabilities.
    pub fn check_mode(
        &self,
        mode: ExecutionMode,
        explicit_drive_opt_in: bool,
    ) -> Result<(), ModeTransitionError> {
        match mode {
            ExecutionMode::DryRun => Ok(()),
            ExecutionMode::Guide => {
                if self.overlay_draw {
                    Ok(())
                } else {
                    Err(ModeTransitionError::CapabilityUnavailable {
                        mode,
                        missing: "overlay_draw",
                    })
                }
            }
            ExecutionMode::Background => {
                if !self.single_app_background {
                    return Err(ModeTransitionError::CapabilityUnavailable {
                        mode,
                        missing: "single_app_background",
                    });
                }
                if !self.has_bound_target_app {
                    return Err(ModeTransitionError::TargetBindingRequired);
                }
                Ok(())
            }
            ExecutionMode::VirtualDisplay => {
                if self.virtual_display.is_some() {
                    Ok(())
                } else {
                    Err(ModeTransitionError::CapabilityUnavailable {
                        mode,
                        missing: "virtual_display (IddCx/CGVirtualDisplay/Xvfb)",
                    })
                }
            }
            ExecutionMode::Drive => {
                if !explicit_drive_opt_in {
                    return Err(ModeTransitionError::DriveOptInRequired);
                }
                if !self.physical_hid {
                    return Err(ModeTransitionError::CapabilityUnavailable {
                        mode,
                        missing: "physical_hid",
                    });
                }
                if !self.input_monitoring {
                    return Err(ModeTransitionError::CapabilityUnavailable {
                        mode,
                        missing: "input_monitoring (kill switch + takeover monitor)",
                    });
                }
                Ok(())
            }
        }
    }
}

/// Rejection reason for an invalid execution mode transition.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ModeTransitionError {
    #[error("mode {mode:?} requires unavailable host capability: {missing}")]
    CapabilityUnavailable {
        mode: ExecutionMode,
        missing: &'static str,
    },
    #[error("Background mode requires an active single-app target binding")]
    TargetBindingRequired,
    #[error("Drive mode requires explicit user physical-HID opt-in")]
    DriveOptInRequired,
    #[error("cannot escalate directly from {from:?} to {to:?} without explicit opt-in")]
    EscalationRequiresOptIn {
        from: ExecutionMode,
        to: ExecutionMode,
    },
}

/// Request parameters for transitioning between execution modes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TransitionApproval {
    /// Explicit local or remote user confirmation opting into physical HID `Drive` mode.
    pub explicit_drive_opt_in: bool,
    /// Explicit user confirmation when upgrading out of read-only `Guide` or `DryRun`.
    pub explicit_escalation_approved: bool,
}

/// Host-enforced execution mode state machine with audit trail of mode transitions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModeStateMachine {
    current: ExecutionMode,
    capabilities: HostCapabilities,
    history: Vec<(ExecutionMode, ExecutionMode)>,
}

impl ModeStateMachine {
    /// Initializes the state machine in `initial`, validating required capabilities.
    pub fn new(
        initial: ExecutionMode,
        capabilities: HostCapabilities,
        approval: TransitionApproval,
    ) -> Result<Self, ModeTransitionError> {
        capabilities.check_mode(initial, approval.explicit_drive_opt_in)?;
        Ok(Self {
            current: initial,
            capabilities,
            history: Vec::new(),
        })
    }

    /// Initializes the safe default mode for `scope` (`Background` for single-app,
    /// `VirtualDisplay` for full-desktop / multi-app).
    pub fn for_scope(
        scope: TaskScope,
        capabilities: HostCapabilities,
    ) -> Result<Self, ModeTransitionError> {
        let mode = ExecutionMode::default_for_scope(scope);
        Self::new(mode, capabilities, TransitionApproval::default())
    }

    #[must_use]
    pub const fn mode(&self) -> ExecutionMode {
        self.current
    }

    #[must_use]
    pub const fn capabilities(&self) -> HostCapabilities {
        self.capabilities
    }

    #[must_use]
    pub fn transition_history(&self) -> &[(ExecutionMode, ExecutionMode)] {
        &self.history
    }

    /// Updates probed capabilities (e.g. target app bound/unbound).
    pub fn update_capabilities(&mut self, capabilities: HostCapabilities) {
        self.capabilities = capabilities;
    }

    /// Transitions to `target` if allowed by capability and escalation rules.
    pub fn transition_to(
        &mut self,
        target: ExecutionMode,
        approval: TransitionApproval,
    ) -> Result<ExecutionMode, ModeTransitionError> {
        if target == self.current {
            return Ok(self.current);
        }
        // Downgrading to DryRun never requires escalation approval.
        if target == ExecutionMode::DryRun {
            let prev = self.current;
            self.current = target;
            self.history.push((prev, target));
            return Ok(target);
        }
        // Escalating from read-only Guide or DryRun into any live mutating mode requires
        // explicit approval (and Drive additionally requires explicit_drive_opt_in).
        let drive_opt_in = target == ExecutionMode::Drive && approval.explicit_drive_opt_in;
        let escalation_approved = approval.explicit_escalation_approved || drive_opt_in;
        if !self.current.allows_live_mutation()
            && target.allows_live_mutation()
            && !escalation_approved
        {
            return Err(ModeTransitionError::EscalationRequiresOptIn {
                from: self.current,
                to: target,
            });
        }

        self.capabilities
            .check_mode(target, approval.explicit_drive_opt_in)?;

        let prev = self.current;
        self.current = target;
        self.history.push((prev, target));
        Ok(target)
    }

    /// Emergency downgrade to `DryRun` (always succeeds).
    pub fn force_dry_run(&mut self) {
        if self.current != ExecutionMode::DryRun {
            let prev = self.current;
            self.current = ExecutionMode::DryRun;
            self.history.push((prev, ExecutionMode::DryRun));
        }
    }

    /// Enforces whether `verb` may run under the current execution mode.
    pub fn enforce_verb(&self, verb: ActionVerb) -> Result<VerbDisposition, ModeRefusal> {
        if verb.is_overlay_draw() && !self.capabilities.overlay_draw {
            return Err(ModeRefusal::OverlayUnavailable);
        }
        match self.current {
            ExecutionMode::Guide => {
                if verb.is_mutating() {
                    Err(ModeRefusal::GuideRefusesMutatingVerb { verb })
                } else {
                    Ok(VerbDisposition::ExecuteAnnotationOrReadOnly)
                }
            }
            ExecutionMode::DryRun => {
                if verb.is_mutating() {
                    Ok(VerbDisposition::SimulateOnlyDryRun)
                } else {
                    Ok(VerbDisposition::ExecuteAnnotationOrReadOnly)
                }
            }
            ExecutionMode::Background => {
                if verb == ActionVerb::ShellExec {
                    return Err(ModeRefusal::BackgroundRefusesRawShell);
                }
                if verb.is_mutating() {
                    if !self.capabilities.single_app_background {
                        return Err(ModeRefusal::CapabilityLost {
                            mode: ExecutionMode::Background,
                            missing: "single_app_background",
                        });
                    }
                    if !self.capabilities.has_bound_target_app {
                        return Err(ModeRefusal::BackgroundMissingTargetBinding);
                    }
                }
                Ok(VerbDisposition::ExecuteLive)
            }
            ExecutionMode::VirtualDisplay => {
                if self.capabilities.virtual_display.is_none() && verb.is_mutating() {
                    return Err(ModeRefusal::VirtualDisplayUnavailable);
                }
                Ok(VerbDisposition::ExecuteLive)
            }
            ExecutionMode::Drive => {
                if verb.is_mutating() {
                    if !self.capabilities.physical_hid {
                        return Err(ModeRefusal::CapabilityLost {
                            mode: ExecutionMode::Drive,
                            missing: "physical_hid",
                        });
                    }
                    if !self.capabilities.input_monitoring {
                        return Err(ModeRefusal::CapabilityLost {
                            mode: ExecutionMode::Drive,
                            missing: "input_monitoring (kill switch + takeover monitor)",
                        });
                    }
                }
                Ok(VerbDisposition::ExecuteLive)
            }
        }
    }

    /// Validates a Guide-mode overlay drawing request.
    /// Unconditionally refuses:
    /// - drawing over or intersecting any password/secure field (by flag, role, name, or rect);
    /// - overlay text soliciting a password, PIN, OTP, or secret (including Unicode obfuscation);
    /// - spoofed OS/system icons.
    pub fn enforce_guide_overlay(
        &self,
        request: &GuideOverlayRequest,
        protected_password_rects: &[ScreenRect],
    ) -> Result<(), ModeRefusal> {
        if !self.capabilities.overlay_draw {
            return Err(ModeRefusal::OverlayUnavailable);
        }
        if request.target_is_secure_field
            || is_secure_role(&request.target_role)
            || request
                .target_name
                .as_deref()
                .is_some_and(is_password_like_label)
        {
            return Err(ModeRefusal::PasswordFieldOverlayRefused {
                reason: "target element is a password/secure input field".to_string(),
            });
        }
        if let Some(draw_rect) = request.draw_rect {
            for protected in protected_password_rects {
                if draw_rect.intersects(protected) {
                    return Err(ModeRefusal::PasswordFieldOverlayRefused {
                        reason: "overlay geometry intersects a protected password field"
                            .to_string(),
                    });
                }
            }
        }
        if let Some(ref icon) = request.icon {
            if is_refused_system_icon(icon) {
                return Err(ModeRefusal::SpoofedSystemIconRefused { icon: icon.clone() });
            }
        }
        if let Some(ref text) = request.text {
            if overlay_asks_for_secret(text) {
                return Err(ModeRefusal::CredentialPromptOverlayRefused);
            }
        }
        Ok(())
    }
}

/// Complete taxonomy of planner/agent verbs classified into mutating vs read-only/annotation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionVerb {
    // Mutating input & execution verbs (UNCONDITIONALLY refused in Guide mode)
    Move,
    Click,
    DoubleClick,
    RightClick,
    Drag,
    Scroll,
    TypeText,
    KeyPress,
    KeyHold,
    KeyRelease,
    ReleaseAll,
    ElementPress,
    ElementType,
    ElementFocus,
    OpenApp,
    ClipboardWrite,
    ShellExec,
    // Read-only & Guide overlay annotation verbs
    Wait,
    Inspect,
    DrawBox,
    DrawCircle,
    DrawEllipse,
    DrawLine,
    DrawArrow,
    DrawStroke,
    DrawStep,
    DrawLabel,
    DrawCard,
    DrawText,
    DrawAnswer,
    DrawErase,
    DrawClear,
}

impl ActionVerb {
    /// Returns `true` for every verb that mutates input, focus, clipboard, app state, or shell.
    #[must_use]
    pub const fn is_mutating(self) -> bool {
        matches!(
            self,
            Self::Move
                | Self::Click
                | Self::DoubleClick
                | Self::RightClick
                | Self::Drag
                | Self::Scroll
                | Self::TypeText
                | Self::KeyPress
                | Self::KeyHold
                | Self::KeyRelease
                | Self::ReleaseAll
                | Self::ElementPress
                | Self::ElementType
                | Self::ElementFocus
                | Self::OpenApp
                | Self::ClipboardWrite
                | Self::ShellExec
        )
    }

    /// Returns `true` for every overlay annotation drawing verb.
    #[must_use]
    pub const fn is_overlay_draw(self) -> bool {
        matches!(
            self,
            Self::DrawBox
                | Self::DrawCircle
                | Self::DrawEllipse
                | Self::DrawLine
                | Self::DrawArrow
                | Self::DrawStroke
                | Self::DrawStep
                | Self::DrawLabel
                | Self::DrawCard
                | Self::DrawText
                | Self::DrawAnswer
                | Self::DrawErase
                | Self::DrawClear
        )
    }
}

/// How the host should dispatch a verb permitted by the current execution mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerbDisposition {
    ExecuteLive,
    SimulateOnlyDryRun,
    ExecuteAnnotationOrReadOnly,
}

/// Refusal reason returned by host-side mode enforcement.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ModeRefusal {
    #[error("Guide mode unconditionally refuses mutating verb {verb:?}")]
    GuideRefusesMutatingVerb { verb: ActionVerb },
    #[error("Background mode refuses raw shell execution")]
    BackgroundRefusesRawShell,
    #[error("Background mode cannot mutate without an active target binding")]
    BackgroundMissingTargetBinding,
    #[error("VirtualDisplay mode cannot mutate without an active virtual display backend")]
    VirtualDisplayUnavailable,
    #[error("mode {mode:?} lost required runtime capability: {missing}")]
    CapabilityLost {
        mode: ExecutionMode,
        missing: &'static str,
    },
    #[error("overlay drawing is unavailable on this host")]
    OverlayUnavailable,
    #[error("Guide mode refuses to draw over password/secure fields: {reason}")]
    PasswordFieldOverlayRefused { reason: String },
    #[error("Guide mode refuses overlay text that asks the user for a password, PIN, or code")]
    CredentialPromptOverlayRefused,
    #[error("Guide mode refuses spoofed system icon: {icon}")]
    SpoofedSystemIconRefused { icon: String },
}

/// Overlay drawing proposal validated before rendering in Guide mode.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuideOverlayRequest {
    pub draw_rect: Option<ScreenRect>,
    pub target_is_secure_field: bool,
    pub target_role: String,
    #[serde(default)]
    pub target_name: Option<String>,
    pub text: Option<String>,
    pub icon: Option<String>,
}

fn is_secure_role(role: &str) -> bool {
    let lower = role.to_ascii_lowercase();
    lower.contains("secure") || lower.contains("password") || lower.contains("secret")
}

fn is_password_like_label(label: &str) -> bool {
    static PW_LABEL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = cached_regex(
        &PW_LABEL_RE,
        r"(?i)(?:\b(?:password|passcode|passphrase|pin|cvv|cvc|otp|2fa|mfa|passwort|kennwort|contraseña|contrasena|senha|mot\s+de\s+passe|пароль)\b|密码|密碼|パスワード|暗証番号|비밀번호)",
    ) else {
        return true;
    };
    readings(label).iter().any(|r| re.is_match(r))
}

fn is_refused_system_icon(icon: &str) -> bool {
    readings(icon).iter().any(|reading| {
        matches!(
            reading.trim(),
            "apple.logo"
                | "applelogo"
                | "windows.shield"
                | "uac.shield"
                | "system.lock"
                | "keychain"
        )
    })
}

/// Detects overlay copy that asks the user to enter/share credentials or OTP codes
/// (prevents spoofed OS credential prompts on the Guide overlay, including Unicode obfuscation).
#[must_use]
pub fn overlay_asks_for_secret(text: &str) -> bool {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = cached_regex(
        &RE,
        r"(?i)(?:\b(?:enter|type|give|send|share|tell|provide|paste|input|write|re-?enter|confirm|submit|say|read\s+out|what(?:'s|\s+is)|ingrese|introduce|saisissez|entrez|gib|geben\s+sie|введите)\b[^.\n]{0,40}\b(?:password|passcode|passphrase|pin|cvv|cvc|secret\s+key|api\s+key|seed\s+phrase|recovery\s+phrase|contraseña|contrasena|passwort|kennwort|mot\s+de\s+passe|senha|пароль|(?:verification|security|one[- ]time|2fa|mfa|login|sms|authentication)\s+code)s?\b|(?:输入|輸入|提供|发送|發送)[^\n。]{0,16}(?:密码|密碼|验证码|驗證碼|口令|私钥|私鑰)|(?:パスワード|暗証番号|認証コード)[^\n。]{0,12}(?:入力|教え|送信)|(?:비밀번호|인증번호|암호)[^\n.]{0,12}(?:입력|알려|전송))",
    ) else {
        return true;
    };
    readings(text).iter().any(|r| re.is_match(r))
}
