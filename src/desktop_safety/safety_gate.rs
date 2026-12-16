// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Code-enforced deterministic safety gate.
//!
//! Enforces strict, non-bypassable evaluation order:
//! 1. Hard-deny rules (obfuscation-normalized POSIX + Windows destructive commands).
//! 2. Always-confirm rules (delete/send key combos including held modifier chords,
//!    typed text with line breaks, and typed text with Tab/control-char field escapes).
//! 3. Safe fast-path ONLY for ordinary non-password named text/search fields without
//!    chords, newlines, control chars, dialog context, or sensitive/risky names.
//! 4. Risk score validation (rejects missing/NaN/out-of-range fail-closed) +
//!    irreversible-action element-name/dialog risk floor that ALWAYS forces confirmation
//!    even when an AI risk score is `0.0`.
//! 5. Ordered held-key re-check + confirmation broker finalization (`DryRun` vs live)
//!    and unconditional `Guide` mutation refusal.

use super::modes::ExecutionMode;
use super::safety_text::{
    fast_name_ok, has_line_break, is_backs_out_label, is_line_break_char, is_plain_line,
    is_risky_text, leaves_field_at,
};
use super::safety_types::{
    AssessmentContext, ConfirmationBroker, ConfirmationDecision, ConfirmationRequest,
    DesktopAction, ElementDescriptor, RiskVerdict, SafetyGateConfig, TargetPlatform, VerdictAction,
};
use super::shell_deny::{
    matches_posix_shell_deny, matches_unambiguous_windows_deny, matches_windows_shell_deny,
};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

/// Deterministic, code-enforced safety gate tracking held keys across ordered actions.
#[derive(Clone, Debug)]
pub struct SafetyGate {
    config: SafetyGateConfig,
    held_keys: BTreeSet<String>,
    mouse_held: bool,
}

impl Default for SafetyGate {
    fn default() -> Self {
        Self::new(SafetyGateConfig::default())
    }
}

impl SafetyGate {
    #[must_use]
    pub fn new(config: SafetyGateConfig) -> Self {
        Self {
            config,
            held_keys: BTreeSet::new(),
            mouse_held: false,
        }
    }

    #[must_use]
    pub const fn config(&self) -> SafetyGateConfig {
        self.config
    }

    #[must_use]
    pub fn held_keys(&self) -> &BTreeSet<String> {
        &self.held_keys
    }

    #[must_use]
    pub const fn is_mouse_held(&self) -> bool {
        self.mouse_held
    }

    /// Evaluates hard-deny and always-confirm deterministic rules (never overridable by AI score).
    #[must_use]
    pub fn rule_check(&self, cmd: &DesktopAction, planned_held: &[String]) -> Option<RiskVerdict> {
        if let DesktopAction::ShellExec { command } = cmd {
            if let Some(why) = self.check_dangerous_shell(command) {
                return Some(RiskVerdict::deny("hard_deny.shell_exec", why));
            }
            return Some(RiskVerdict::confirm(
                "always_confirm.shell_exec",
                "direct shell execution requires confirmation",
                None,
                false,
            ));
        }

        if let Some(text) = cmd.text_payload() {
            if let Some(why) = self.check_dangerous_shell(text) {
                return Some(RiskVerdict::deny("hard_deny.shell_text", why));
            }
            if has_line_break(text) {
                return Some(RiskVerdict::confirm(
                    "always_confirm.multiline_text",
                    "multiline typed text presses Return mid-input",
                    None,
                    false,
                ));
            }
            if let Some(pos) = leaves_field_at(text) {
                return Some(RiskVerdict::confirm(
                    "always_confirm.field_escape_control_char",
                    format!(
                        "typed text contains Tab/control character at byte {pos} that can move focus out of field"
                    ),
                    None,
                    false,
                ));
            }
            let effective_held = self.combined_held_keys(planned_held);
            if has_chord_modifier(&effective_held) {
                for ch in text.chars() {
                    let mut chord = effective_held.clone();
                    chord.insert(typed_key_name(ch));
                    if let Some(v) = self.check_key_combo(&chord) {
                        return Some(v);
                    }
                }
            }
        }

        let keys_down = self.keys_down(cmd, planned_held);
        if !keys_down.is_empty() {
            let fires_combo = match cmd {
                DesktopAction::KeyPress { .. } => true,
                DesktopAction::KeyHold { key, .. } => {
                    !is_modifier_key(&normalize_key(key))
                        || keys_down.iter().any(|k| !is_modifier_key(k))
                }
                _ => false,
            };
            if fires_combo {
                if let Some(v) = self.check_key_combo(&keys_down) {
                    return Some(v);
                }
            }
        }

        None
    }

    /// Evaluates the irreversible-action element-name / dialog risk floor.
    #[must_use]
    pub fn risk_floor(
        &self,
        cmd: &DesktopAction,
        targets: &[ElementDescriptor],
        under_description: &str,
    ) -> Option<String> {
        if !under_description.trim().is_empty() && is_risky_text(under_description) {
            return Some(format!(
                "irreversible action floor: target is {under_description}"
            ));
        }
        let elements: Vec<&ElementDescriptor> = if let Some(el) = cmd.own_element() {
            vec![el]
        } else {
            targets.iter().collect()
        };
        for el in elements {
            if el.is_secure_field() {
                return Some(format!(
                    "irreversible action floor: target is secure field {}",
                    el.describe()
                ));
            }
            for name in el.all_names() {
                if is_risky_text(name) {
                    return Some(format!(
                        "irreversible action floor: target is {}",
                        el.describe()
                    ));
                }
            }
            if let Some(dialog) = el.dialog_text.as_deref() {
                if !dialog.trim().is_empty()
                    && is_risky_text(dialog)
                    && !is_backs_out_label(el.primary_name())
                {
                    let snippet: String = dialog.chars().take(80).collect();
                    return Some(format!(
                        "irreversible action floor: {} in dialog \"{snippet}\"",
                        el.describe()
                    ));
                }
            }
        }
        None
    }

    /// Safe fast-path check: ONLY ordinary non-password named text/search fields
    /// via `ElementPress` or single-line plain `ElementType`, with zero held keys/buttons,
    /// no dialog context, no sensitive stems, and empty risk floor.
    #[must_use]
    pub fn fast_path_reason(
        &self,
        cmd: &DesktopAction,
        planned_held: &[String],
        planned_mouse_held: bool,
    ) -> Option<String> {
        if !self.config.fast_path_enabled {
            return None;
        }
        if !self.combined_held_keys(planned_held).is_empty()
            || self.mouse_held
            || planned_mouse_held
        {
            return None;
        }
        let (el, is_type) = match cmd {
            DesktopAction::ElementPress { element } => (element, false),
            DesktopAction::ElementType { element, text } => {
                if !is_plain_line(text) {
                    return None;
                }
                (element, true)
            }
            _ => return None,
        };
        if !el.is_fast_input_role() || el.is_secure_field() {
            return None;
        }
        if el.primary_name().is_empty() {
            return None;
        }
        if el
            .dialog_text
            .as_deref()
            .is_some_and(|d| !d.trim().is_empty())
        {
            return None;
        }
        let names = el.all_names();
        if names.is_empty() || !names.iter().all(|n| fast_name_ok(n)) {
            return None;
        }
        if self.risk_floor(cmd, &[], "").is_some() {
            return None;
        }
        let desc = el.describe();
        if is_type {
            Some(format!("fast path: plain single line into {desc}"))
        } else {
            Some(format!("fast path: focuses {desc}"))
        }
    }

    /// Full stateless assessment (rules -> fast-path -> score + floor -> unknown-focus guard).
    #[must_use]
    pub fn assess(&self, cmd: &DesktopAction, ctx: &AssessmentContext<'_>) -> RiskVerdict {
        if let Some(v) = self.rule_check(cmd, ctx.planned_held_keys) {
            return v;
        }

        if !self.needs_risk_check(cmd, ctx.planned_held_keys, ctx.planned_mouse_held) {
            return RiskVerdict::allow(
                "safe_non_mutating",
                "safe navigation or read-only action",
                None,
                false,
            );
        }

        if ctx.allow_fast_path {
            if let Some(why) =
                self.fast_path_reason(cmd, ctx.planned_held_keys, ctx.planned_mouse_held)
            {
                return RiskVerdict::allow("fast_path", why, None, true);
            }
        }

        let floor = self.risk_floor(cmd, ctx.targets, ctx.under_description);
        let unknown_focus_floor = if floor.is_none()
            && presses_focus(cmd)
            && cmd.own_element().is_none()
            && ctx.targets.is_empty()
            && ctx.under_description.trim().is_empty()
        {
            Some("focused element is unknown for Space/Return action".to_string())
        } else {
            None
        };

        let valid_score = validate_risk_score(ctx.ai_risk_score);

        // Floor ALWAYS forces confirmation even when AI risk score is 0.0.
        if let Some(floor_reason) = floor.or(unknown_focus_floor) {
            return RiskVerdict::confirm("risk_floor", floor_reason, valid_score, true);
        }

        let Some(score) = valid_score else {
            return RiskVerdict::confirm(
                "missing_or_invalid_risk_score",
                "no usable finite risk score in 0.0..=1.0 (failing closed)",
                None,
                false,
            );
        };

        if !self.config.risk_threshold.is_finite()
            || !(0.0..=1.0).contains(&self.config.risk_threshold)
        {
            return RiskVerdict::confirm(
                "invalid_risk_threshold",
                "configured risk_threshold is not finite in 0.0..=1.0 (failing closed)",
                Some(score),
                false,
            );
        }

        if score >= self.config.risk_threshold {
            return RiskVerdict::confirm(
                "risk_threshold",
                format!("risk score {score:.2} >= {:.2}", self.config.risk_threshold),
                Some(score),
                false,
            );
        }

        RiskVerdict::allow(
            "risk_below_threshold",
            format!("risk score {score:.2} < {:.2}", self.config.risk_threshold),
            Some(score),
            false,
        )
    }

    /// Re-checks a previously assessed verdict in exact execution order against currently
    /// held keys/buttons (preventing split-command chord bypasses and fast-path drift).
    #[must_use]
    pub fn ordered_verdict(&self, cmd: &DesktopAction, mut verdict: RiskVerdict) -> RiskVerdict {
        if verdict.action != VerdictAction::Deny {
            if let Some(again) = self.rule_check(cmd, &[]) {
                if again.action == VerdictAction::Deny
                    || (verdict.action == VerdictAction::Allow
                        && again.action != VerdictAction::Allow)
                {
                    verdict = again;
                }
            }
        }
        if verdict.action == VerdictAction::Allow
            && verdict.fast_path
            && (!self.held_keys.is_empty() || self.mouse_held)
        {
            verdict = RiskVerdict::confirm(
                "fast_path_withdrawn_held_input",
                "a key or mouse button is held (fast path withdrawn)",
                None,
                false,
            );
        }
        if verdict.action == VerdictAction::Allow
            && verdict.rule_id == "safe_non_mutating"
            && self.needs_risk_check(cmd, &[], false)
        {
            verdict = RiskVerdict::confirm(
                "safe_action_withdrawn_held_input",
                "held key or mouse button invalidated safe navigation assumption",
                None,
                false,
            );
        }
        if verdict.action == VerdictAction::Confirm && !self.config.confirmations_enabled {
            verdict.action = VerdictAction::Allow;
            verdict.reason = format!("{} (confirmations disabled)", verdict.reason);
        }
        verdict
    }

    /// Finalizes a verdict in execution order:
    /// - In `Guide`, unconditionally denies every mutating action without altering held input state.
    /// - In `DryRun`, reports `Confirm` as `"would ask (dry-run)"` without mutating or blocking.
    /// - In live modes, invokes `broker` on `Confirm` and fails closed to `Deny` if unapproved.
    /// - Updates held-key / held-mouse tracking whenever the action is not denied.
    pub async fn finalize(
        &mut self,
        mode: ExecutionMode,
        runtime_id: &str,
        session_id: &str,
        cmd: &DesktopAction,
        assessed: RiskVerdict,
        broker: Option<&dyn ConfirmationBroker>,
    ) -> RiskVerdict {
        if mode == ExecutionMode::Guide
            && !matches!(cmd, DesktopAction::Wait { .. } | DesktopAction::Annotate)
        {
            return RiskVerdict::deny(
                "mode_refusal.guide_mutating",
                "Guide mode unconditionally refuses mutating commands",
            );
        }
        let mut v = self.ordered_verdict(cmd, assessed);
        if v.action == VerdictAction::Confirm {
            if mode == ExecutionMode::DryRun {
                v.reason = format!("would ask (dry-run): {}", v.reason);
            } else if mode.allows_live_mutation() {
                let decision = if let Some(broker) = broker {
                    static REQ_SEQ: AtomicU64 = AtomicU64::new(1);
                    let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
                    let req = ConfirmationRequest {
                        request_id: format!("confirm-{session_id}-{seq}"),
                        runtime_id: runtime_id.to_string(),
                        session_id: session_id.to_string(),
                        command_summary: cmd.summary(),
                        reason: v.reason.clone(),
                        target_description: cmd
                            .own_element()
                            .map(ElementDescriptor::describe)
                            .unwrap_or_default(),
                        risk_score: v.risk_score,
                        timeout_ms: u64::try_from(self.config.confirmation_timeout.as_millis())
                            .unwrap_or(u64::MAX),
                    };
                    broker.request_confirmation(req).await
                } else {
                    ConfirmationDecision::Denied {
                        source: "host_gate".to_string(),
                        reason: "no confirmation broker configured".to_string(),
                    }
                };
                match decision {
                    ConfirmationDecision::Approved { source } => {
                        v.action = VerdictAction::Allow;
                        v.reason = format!("{} (confirmed via {source})", v.reason);
                    }
                    ConfirmationDecision::Denied { source, reason } => {
                        v.action = VerdictAction::Deny;
                        v.reason = format!("{} (denied via {source}: {reason})", v.reason);
                    }
                    ConfirmationDecision::Unavailable { source, reason } => {
                        v.action = VerdictAction::Deny;
                        v.reason = format!("{} (unavailable via {source}: {reason})", v.reason);
                    }
                    ConfirmationDecision::TimedOut => {
                        v.action = VerdictAction::Deny;
                        v.reason = format!("{} (confirmation timed out)", v.reason);
                    }
                }
            }
        }

        if v.action != VerdictAction::Deny {
            self.record_input_state_change(cmd);
        }
        v
    }

    fn record_input_state_change(&mut self, cmd: &DesktopAction) {
        match cmd {
            DesktopAction::KeyHold { key, .. } => {
                self.held_keys.insert(normalize_key(key));
            }
            DesktopAction::KeyRelease { key } => {
                self.held_keys.remove(&normalize_key(key));
            }
            DesktopAction::MouseHold => {
                self.mouse_held = true;
            }
            DesktopAction::MouseRelease => {
                self.mouse_held = false;
            }
            DesktopAction::ReleaseAll => {
                self.held_keys.clear();
                self.mouse_held = false;
            }
            _ => {}
        }
    }

    fn check_dangerous_shell(&self, text: &str) -> Option<&'static str> {
        if let Some(hit) = matches_posix_shell_deny(text) {
            return Some(hit);
        }
        match self.config.platform {
            TargetPlatform::Windows => matches_windows_shell_deny(text),
            TargetPlatform::MacOs | TargetPlatform::Linux => matches_unambiguous_windows_deny(text),
        }
    }

    fn combined_held_keys(&self, planned_held: &[String]) -> BTreeSet<String> {
        let mut set: BTreeSet<String> = self.held_keys.iter().cloned().collect();
        for k in planned_held {
            set.insert(normalize_key(k));
        }
        set
    }

    fn keys_down(&self, cmd: &DesktopAction, planned_held: &[String]) -> BTreeSet<String> {
        let mut set = self.combined_held_keys(planned_held);
        match cmd {
            DesktopAction::KeyPress { keys } => {
                for k in keys {
                    set.insert(normalize_key(k));
                }
            }
            DesktopAction::KeyHold { key, .. } => {
                set.insert(normalize_key(key));
            }
            _ => return BTreeSet::new(),
        }
        set
    }

    fn check_key_combo(&self, keys: &BTreeSet<String>) -> Option<RiskVerdict> {
        let pc = self.config.platform != TargetPlatform::MacOs;
        let delete_combos: &[&[&str]] = if pc {
            &[
                &["cmd", "delete"],
                &["cmd", "shift", "delete"],
                &["cmd", "option", "delete"],
                &["shift", "forwarddelete"],
                &["shift", "delete"],
            ]
        } else {
            &[
                &["cmd", "delete"],
                &["cmd", "shift", "delete"],
                &["cmd", "option", "delete"],
            ]
        };
        let label = keys.iter().cloned().collect::<Vec<_>>().join("+");
        for combo in delete_combos {
            if combo.iter().all(|k| keys.contains(*k)) {
                return Some(RiskVerdict::confirm(
                    "always_confirm.delete_combo",
                    format!("destructive delete shortcut: {label}"),
                    None,
                    false,
                ));
            }
        }
        let send_combos: &[&[&str]] = if pc {
            &[&["control", "return"], &["option", "s"]]
        } else {
            &[&["cmd", "return"], &["cmd", "shift", "d"]]
        };
        for combo in send_combos {
            if combo.iter().all(|k| keys.contains(*k)) {
                return Some(RiskVerdict::confirm(
                    "always_confirm.send_combo",
                    format!("message send shortcut: {label}"),
                    None,
                    false,
                ));
            }
        }
        None
    }

    fn needs_risk_check(
        &self,
        cmd: &DesktopAction,
        planned_held: &[String],
        planned_mouse_held: bool,
    ) -> bool {
        match cmd {
            DesktopAction::MouseHold | DesktopAction::MouseRelease => true,
            DesktopAction::ReleaseAll => self.mouse_held || planned_mouse_held,
            DesktopAction::KeyHold { key, .. } => {
                let norm = normalize_key(key);
                if is_focus_key_name(&norm) {
                    return true;
                }
                !is_modifier_key(&norm) && !is_safe_nav_key(&norm)
            }
            DesktopAction::KeyPress { keys } => {
                let norm_set: BTreeSet<String> = keys.iter().map(|k| normalize_key(k)).collect();
                let effective = self.combined_held_keys(planned_held);
                if effective.is_empty() && self.is_safe_combo(&norm_set) {
                    return false;
                }
                if norm_set.iter().any(|k| is_focus_key_name(k)) || !effective.is_empty() {
                    return true;
                }
                !norm_set.iter().all(|k| is_safe_nav_key(k))
            }
            DesktopAction::Click { .. }
            | DesktopAction::DoubleClick { .. }
            | DesktopAction::Drag { .. }
            | DesktopAction::TypeText { .. }
            | DesktopAction::ElementPress { .. }
            | DesktopAction::ElementType { .. }
            | DesktopAction::Open { .. }
            | DesktopAction::ShellExec { .. } => true,
            DesktopAction::ElementFocus { .. }
            | DesktopAction::KeyRelease { .. }
            | DesktopAction::Scroll { .. }
            | DesktopAction::Move { .. }
            | DesktopAction::Wait { .. }
            | DesktopAction::Annotate => false,
        }
    }

    fn is_safe_combo(&self, keys: &BTreeSet<String>) -> bool {
        let mac_safe: &[&[&str]] = &[
            &["cmd", "l"],
            &["cmd", "t"],
            &["cmd", "f"],
            &["cmd", "c"],
            &["cmd", "a"],
            &["cmd", "z"],
            &["cmd", "space"],
            &["cmd", "tab"],
            &["cmd", "shift", "t"],
            &["cmd", "r"],
            &["cmd", "["],
            &["cmd", "]"],
            &["cmd", "="],
            &["cmd", "+"],
            &["cmd", "-"],
            &["shift", "tab"],
            &["cmd", "shift", "tab"],
            &["control", "tab"],
            &["control", "shift", "tab"],
        ];
        let pc_safe: &[&[&str]] = &[
            &["control", "l"],
            &["control", "t"],
            &["control", "f"],
            &["control", "c"],
            &["control", "a"],
            &["control", "z"],
            &["control", "r"],
            &["control", "tab"],
            &["control", "="],
            &["control", "+"],
            &["control", "-"],
            &["shift", "tab"],
            &["option", "tab"],
            &["control", "shift", "tab"],
            &["control", "shift", "t"],
        ];
        let list = if self.config.platform == TargetPlatform::MacOs {
            mac_safe
        } else {
            pc_safe
        };
        list.iter()
            .any(|combo| combo.len() == keys.len() && combo.iter().all(|k| keys.contains(*k)))
    }
}

fn validate_risk_score(score: Option<f64>) -> Option<f64> {
    let s = score?;
    if s.is_finite() && (0.0..=1.0).contains(&s) {
        Some(s)
    } else {
        None
    }
}

fn normalize_key(key: &str) -> String {
    let lower = key.trim().to_ascii_lowercase();
    let unsided = if let Some(rest) = lower.strip_prefix("right") {
        let stripped = rest.trim_start_matches(['_', '-', ' ']);
        if stripped.is_empty() {
            lower.as_str()
        } else {
            stripped
        }
    } else if let Some(rest) = lower.strip_prefix("left") {
        let stripped = rest.trim_start_matches(['_', '-', ' ']);
        if stripped.is_empty() {
            lower.as_str()
        } else {
            stripped
        }
    } else {
        lower.as_str()
    };
    let unsided = unsided
        .strip_suffix("_l")
        .or_else(|| unsided.strip_suffix("_r"))
        .or_else(|| unsided.strip_suffix("-l"))
        .or_else(|| unsided.strip_suffix("-r"))
        .unwrap_or(unsided);
    match unsided {
        "command" | "meta" | "super" | "win" | "windows" | "lcmd" | "rcmd" | "lmeta" | "rmeta"
        | "lwin" | "rwin" | "lsuper" | "rsuper" => "cmd".to_string(),
        "ctrl" | "lctrl" | "rctrl" | "lcontrol" | "rcontrol" => "control".to_string(),
        "alt" | "lalt" | "ralt" | "loption" | "roption" => "option".to_string(),
        "lshift" | "rshift" => "shift".to_string(),
        "enter" | "kp_enter" | "kp-enter" | "numpad_enter" | "numpadenter" | "return_or_enter" => {
            "return".to_string()
        }
        "esc" => "escape".to_string(),
        "backspace" | "del" => "delete".to_string(),
        "forward_delete" | "forward-delete" | "delete_forward" | "deleteforward" | "fn+delete" => {
            "forwarddelete".to_string()
        }
        other => other.to_string(),
    }
}

fn typed_key_name(ch: char) -> String {
    if is_line_break_char(ch) {
        "return".to_string()
    } else if ch == ' ' {
        "space".to_string()
    } else if ch == '\t' {
        "tab".to_string()
    } else {
        ch.to_ascii_lowercase().to_string()
    }
}

fn is_modifier_key(k: &str) -> bool {
    matches!(k, "cmd" | "control" | "option" | "shift" | "fn")
}

fn has_chord_modifier(keys: &BTreeSet<String>) -> bool {
    keys.contains("cmd") || keys.contains("control") || keys.contains("option")
}

fn is_focus_key_name(k: &str) -> bool {
    matches!(k, "return" | "space")
}

fn is_safe_nav_key(k: &str) -> bool {
    matches!(
        k,
        "up" | "down"
            | "left"
            | "right"
            | "tab"
            | "escape"
            | "pageup"
            | "pagedown"
            | "home"
            | "end"
    )
}

fn presses_focus(cmd: &DesktopAction) -> bool {
    match cmd {
        DesktopAction::KeyPress { keys } => {
            keys.iter().any(|k| is_focus_key_name(&normalize_key(k)))
        }
        DesktopAction::KeyHold { key, .. } => is_focus_key_name(&normalize_key(key)),
        DesktopAction::TypeText { text } | DesktopAction::ElementType { text, .. } => {
            text.contains(' ') || has_line_break(text)
        }
        _ => false,
    }
}
