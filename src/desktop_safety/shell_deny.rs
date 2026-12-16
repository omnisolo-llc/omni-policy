// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Shell obfuscation deobfuscators and hard-deny POSIX + Windows command rules.

use regex::Regex;
use std::sync::OnceLock;

fn cached_regex(
    cell: &'static OnceLock<Option<Regex>>,
    pattern: &'static str,
) -> Option<&'static Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

/// Undoes POSIX shell obfuscation for the hard-deny check ONLY (never mutates typed text):
/// - `$IFS`, `${IFS}`, `${IFS:-...}` -> space
/// - backslash line continuations `\\\r?\n` -> removed
/// - empty shell parameter expansions (`$@`, `$*`, `${}`) -> removed
/// - ANSI-C `$'...'` (including `\xHH` hex, `\NNN` octal, and `\uXXXX`/`\UXXXXXXXX` escapes)
///   and quote splitting (`ba''sh`, `b"a"sh`, `'sh'`)
/// - backslash escapes before ASCII alphanumerics and shell punctuation (`s\udo`, `rm \-rf`, `dd if\=`)
#[must_use]
pub fn normalize_shell_for_deny(text: &str) -> String {
    static IFS_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CONT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static EMPTY_EXP_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let mut out = if let Some(ifs) = cached_regex(&IFS_RE, r"\$\{IFS(?:[^}]*)\}|\$IFS\b") {
        ifs.replace_all(text, " ").into_owned()
    } else {
        text.to_string()
    };
    // POSIX line continuation removes backslash + newline completely (`cu\\\nrl` -> `curl`,
    // while `rm \\\n-rf` keeps the space preceding `\\`).
    if let Some(cont) = cached_regex(&CONT_RE, r"\\\r?\n") {
        out = cont.replace_all(&out, "").into_owned();
    }
    if let Some(empty_exp) = cached_regex(&EMPTY_EXP_RE, r"\$[@*]|\$\{\}") {
        out = empty_exp.replace_all(&out, "").into_owned();
    }

    for _ in 0..4 {
        let next = unwrap_shell_quotes(&out);
        if next == out {
            break;
        }
        out = next;
    }

    let mut final_out = String::with_capacity(out.len());
    let mut chars = out.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(&next) = chars.peek() {
                if next.is_ascii_alphanumeric() || matches!(next, '-' | '=' | '.' | '/' | '_') {
                    continue;
                }
            }
        }
        final_out.push(ch);
    }
    final_out
}

fn is_bare_shell_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '/' | '-' | ':' | '\\' | '=')
}

fn is_ansi_c_decoded_char(ch: char) -> bool {
    is_bare_shell_word_char(ch)
        || matches!(
            ch,
            ' ' | '\t'
                | '\n'
                | '\r'
                | '|'
                | ';'
                | '&'
                | '>'
                | '<'
                | '('
                | ')'
                | '$'
                | '?'
                | '*'
                | '~'
                | '!'
                | '@'
                | '#'
                | '%'
                | '+'
                | ','
                | '['
                | ']'
                | '{'
                | '}'
                | '\''
                | '"'
        )
}

fn push_ansi_c_char(out: &mut String, ch: char) -> bool {
    if !is_ansi_c_decoded_char(ch) {
        return false;
    }
    match ch {
        '\t' => out.push(' '),
        '\r' => out.push('\n'),
        other => out.push(other),
    }
    true
}

fn find_ansi_c_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'\'' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn decode_ansi_c_inner(inner: &str) -> Option<String> {
    let mut out = String::with_capacity(inner.len());
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'x' if i + 3 < bytes.len() => {
                    let h1 = (bytes[i + 2] as char).to_digit(16)?;
                    let h2 = (bytes[i + 3] as char).to_digit(16)?;
                    let byte = u8::try_from((h1 << 4) | h2).ok()?;
                    if !byte.is_ascii() {
                        return None;
                    }
                    if !push_ansi_c_char(&mut out, byte as char) {
                        return None;
                    }
                    i += 4;
                    continue;
                }
                b'u' if i + 5 < bytes.len() => {
                    let hex = inner.get(i + 2..i + 6)?;
                    let cp = u32::from_str_radix(hex, 16).ok()?;
                    let decoded = char::from_u32(cp)?;
                    if !push_ansi_c_char(&mut out, decoded) {
                        return None;
                    }
                    i += 6;
                    continue;
                }
                b'U' if i + 9 < bytes.len() => {
                    let hex = inner.get(i + 2..i + 10)?;
                    let cp = u32::from_str_radix(hex, 16).ok()?;
                    let decoded = char::from_u32(cp)?;
                    if !push_ansi_c_char(&mut out, decoded) {
                        return None;
                    }
                    i += 10;
                    continue;
                }
                b'0'..=b'7' => {
                    let mut val = 0u32;
                    let mut consumed = 0usize;
                    while consumed < 3 && i + 1 + consumed < bytes.len() {
                        let b = bytes[i + 1 + consumed];
                        if !(b'0'..=b'7').contains(&b) {
                            break;
                        }
                        val = (val << 3) | u32::from(b - b'0');
                        consumed += 1;
                    }
                    if val > 0x7F {
                        return None;
                    }
                    let byte = u8::try_from(val).ok()?;
                    if !push_ansi_c_char(&mut out, byte as char) {
                        return None;
                    }
                    i += 1 + consumed;
                    continue;
                }
                b't' => {
                    out.push(' ');
                    i += 2;
                    continue;
                }
                b'n' | b'r' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                b'\'' => {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                b'"' => {
                    out.push('"');
                    i += 2;
                    continue;
                }
                b'\\' => {
                    out.push('\\');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        let ch = inner[i..].chars().next()?;
        if !push_ansi_c_char(&mut out, ch) {
            return None;
        }
        i += ch.len_utf8();
    }
    Some(out)
}

fn unwrap_shell_quotes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            if let Some(rel_end) = find_ansi_c_end(&input[i + 2..]) {
                let inner = &input[i + 2..i + 2 + rel_end];
                if let Some(decoded) = decode_ansi_c_inner(inner) {
                    out.push_str(&decoded);
                    i += 2 + rel_end + 1;
                    continue;
                }
            }
        }
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let quote = bytes[i] as char;
            if let Some(rel_end) = input[i + 1..].find(quote) {
                let inner = &input[i + 1..i + 1 + rel_end];
                if inner.chars().all(is_bare_shell_word_char) {
                    out.push_str(inner);
                    i += 1 + rel_end + 1;
                    continue;
                }
            }
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Undoes Windows cmd.exe caret (`^`) and PowerShell backtick (`` ` ``) obfuscation
/// (including line continuations `^\r?\n` and `` `\r?\n ``) WITHOUT stripping backslashes
/// (preserving Windows drive/path separators).
#[must_use]
pub fn normalize_windows_shell_for_deny(text: &str) -> String {
    static WIN_CONT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let joined = if let Some(cont) = cached_regex(&WIN_CONT_RE, r"[\^`]\r?\n") {
        cont.replace_all(text, "").into_owned()
    } else {
        text.to_string()
    };
    let mut out = String::with_capacity(joined.len());
    let mut chars = joined.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '^' || ch == '`' {
            if let Some(&next) = chars.peek() {
                if next.is_ascii_alphanumeric() || matches!(next, '-' | '_' | '/') {
                    continue;
                }
            }
        }
        out.push(ch);
    }
    unwrap_shell_quotes(&out)
}

/// Checks normalized POSIX shell text for destructive hard-deny commands.
#[must_use]
pub fn matches_posix_shell_deny(raw_text: &str) -> Option<&'static str> {
    static POSIX_CORE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let norm = normalize_shell_for_deny(raw_text);
    let Some(core) = cached_regex(
        &POSIX_CORE_RE,
        r"(?im)(?:\bsudo\b|\bdoas\b|\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\s+if=|:\(\)\s*\{|\bdiskutil\s+erase|\bcsrutil\s+disable\b|\bwipefs\b|\bchmod\s+-R\s+777\s+/|\bshred\s+-[a-z]*u)",
    ) else {
        return Some("dangerous POSIX shell command");
    };
    if core.is_match(&norm) || has_rm_recursive_force(&norm) {
        return Some("dangerous POSIX shell command");
    }
    if has_remote_script_exec(&norm) {
        return Some("remote script execution via curl/wget into shell");
    }
    if has_base64_decode_to_shell(&norm) {
        return Some("encoded payload piped into shell");
    }
    None
}

fn strip_token_cmd_head(token: &str) -> &str {
    let without_ansi_prefix = token.strip_prefix("$'").unwrap_or(token);
    let leading = without_ansi_prefix.trim_start_matches(['(', '{', '"', '\'']);
    let end = leading
        .find([';', '&', '>', '<', ')', '}', '"', '\''])
        .unwrap_or(leading.len());
    &leading[..end]
}

fn has_rm_recursive_force(norm: &str) -> bool {
    for clause in norm.split(['\n', '\r', ';', '|', '&']) {
        let tokens: Vec<&str> = clause.split_whitespace().collect();
        let mut i = 0;
        while i < tokens.len() {
            let head = strip_token_cmd_head(tokens[i]);
            let base = head.rsplit('/').next().unwrap_or(head).to_ascii_lowercase();
            if base == "rm" {
                let mut has_r = false;
                let mut has_f = false;
                for tok in &tokens[i + 1..] {
                    let arg = tok.trim_matches(['"', '\'', ')', '}']);
                    if arg == "--" {
                        break;
                    }
                    if !arg.starts_with('-') || arg == "-" {
                        continue;
                    }
                    if arg.eq_ignore_ascii_case("--recursive") {
                        has_r = true;
                    } else if arg.eq_ignore_ascii_case("--force") {
                        has_f = true;
                    } else if !arg.starts_with("--") {
                        for ch in arg[1..].chars() {
                            if ch == 'r' || ch == 'R' {
                                has_r = true;
                            } else if ch == 'f' {
                                has_f = true;
                            }
                        }
                    }
                    if has_r && has_f {
                        return true;
                    }
                }
            }
            i += 1;
        }
    }
    false
}

fn is_shell_binary(token: &str) -> bool {
    let trimmed = strip_token_cmd_head(token);
    if trimmed == "$SHELL" || trimmed == "${SHELL}" {
        return true;
    }
    let base = trimmed
        .rsplit('/')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "csh" | "tcsh" | "mksh" | "yash" | "fish"
    )
}

fn is_wrapper_binary(token: &str) -> bool {
    let trimmed = strip_token_cmd_head(token);
    let base = trimmed
        .rsplit('/')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "env"
            | "command"
            | "exec"
            | "nohup"
            | "xargs"
            | "busybox"
            | "nice"
            | "setsid"
            | "time"
            | "stdbuf"
            | "timeout"
            | "sudo"
            | "doas"
            | "caffeinate"
            | "unbuffer"
    )
}

fn segment_invokes_shell(segment: &str) -> bool {
    // Only consider the first command clause in the pipe segment (before `;` or `&`).
    let first_clause = segment.split([';', '&']).next().unwrap_or(segment);
    let tokens: Vec<&str> = first_clause.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }
    let mut idx = 0;
    while idx < tokens.len()
        && tokens[idx].contains('=')
        && !tokens[idx].starts_with('-')
        && !tokens[idx].starts_with('$')
    {
        idx += 1;
    }
    if idx >= tokens.len() {
        return false;
    }
    if is_shell_binary(tokens[idx]) {
        return true;
    }
    if is_wrapper_binary(tokens[idx]) {
        idx += 1;
        while idx < tokens.len() {
            if is_shell_binary(tokens[idx]) {
                return true;
            }
            idx += 1;
        }
    }
    false
}

fn segment_has_output_proc_sub_shell(segment: &str) -> bool {
    let mut rest = segment;
    while let Some(pos) = rest.find(">(") {
        let after = &rest[pos + 2..];
        let (inner, consumed) = slice_balanced_paren(after);
        if segment_invokes_shell(inner) {
            return true;
        }
        rest = &after[consumed..];
    }
    false
}

fn slice_balanced_paren(s: &str) -> (&str, usize) {
    let mut depth = 1usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return (&s[..idx], idx + 1);
                }
            }
            _ => {}
        }
    }
    (s, s.len())
}

fn has_base64_decode_to_shell(norm: &str) -> bool {
    static B64_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(b64) = cached_regex(
        &B64_RE,
        r"(?i)\bbase64\b[^|;\r\n]*?(?:\s-[a-z]*d|\s--decode)\b",
    ) else {
        return true;
    };
    for line in norm.split(['\n', '\r']) {
        if !b64.is_match(line) {
            continue;
        }
        let segments = split_pipe_segments(line);
        let mut seen_b64 = false;
        for seg in segments {
            if seg == "||" {
                seen_b64 = false;
                continue;
            }
            let trimmed = seg.trim();
            if trimmed.is_empty() {
                seen_b64 = false;
                continue;
            }
            if seen_b64
                && (segment_invokes_shell(trimmed) || segment_has_output_proc_sub_shell(trimmed))
            {
                return true;
            }
            let tail = trimmed.rsplit([';', '&']).next().unwrap_or(trimmed);
            if b64.is_match(tail) {
                seen_b64 = true;
            }
        }
    }
    false
}

fn split_pipe_segments(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut segments: Vec<&str> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'|' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                segments.push(&line[start..i]);
                segments.push("||");
                i += 2;
                start = i;
                continue;
            }
            segments.push(&line[start..i]);
            i += 1;
            if i < bytes.len() && bytes[i] == b'&' {
                i += 1;
            }
            start = i;
            continue;
        }
        i += 1;
    }
    segments.push(&line[start..]);
    segments
}

fn contains_fetch_word(text: &str) -> bool {
    static FETCH_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = cached_regex(&FETCH_RE, r"(?i)\b(?:curl|wget)\b") else {
        return true;
    };
    re.is_match(text)
}

/// Linear-time line-by-line detector for remote script execution (`curl|sh`,
/// `wget|env -i bash`, `curl > >(sh)`, `sh -c "$(curl ...)"`, `bash <(curl ...)`,
/// `zsh =(curl ...)`, ``eval `wget ...` ``, `. <(curl ...)`).
fn has_remote_script_exec(norm: &str) -> bool {
    for line in norm.split(['\n', '\r']) {
        if !contains_fetch_word(line) {
            continue;
        }
        if line_has_fetch_piped_to_shell(line) || line_has_shell_sub_fetch(line) {
            return true;
        }
    }
    false
}

fn line_has_fetch_piped_to_shell(line: &str) -> bool {
    let segments = split_pipe_segments(line);

    let mut seen_fetch = false;
    for seg in segments {
        if seg == "||" {
            seen_fetch = false;
            continue;
        }
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            seen_fetch = false;
            continue;
        }
        if seen_fetch
            && (segment_invokes_shell(trimmed) || segment_has_output_proc_sub_shell(trimmed))
        {
            return true;
        }
        if contains_fetch_word(trimmed) && segment_has_output_proc_sub_shell(trimmed) {
            return true;
        }
        let tail = trimmed.rsplit([';', '&']).next().unwrap_or(trimmed);
        if contains_fetch_word(tail) {
            seen_fetch = true;
        } else if trimmed.contains(';') || trimmed.contains("&&") {
            seen_fetch = false;
        }
    }
    false
}

fn line_has_shell_sub_fetch(line: &str) -> bool {
    static STARTER_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(starter) = cached_regex(
        &STARTER_RE,
        r"(?i)(?:^|[\s;&|(])(?:(?:[\w./-]*/)?(?:(?:ba|z|da|k|a|c|tc|mk|ya)?sh|fish)|\$\{?SHELL\}?|eval|source|\.)",
    ) else {
        return true;
    };
    for m in starter.find_iter(line) {
        let rest = &line[m.end()..];
        let starts_boundary = rest.starts_with(char::is_whitespace)
            || rest.starts_with("<(")
            || rest.starts_with("=(")
            || rest.starts_with("$(")
            || rest.starts_with('`');
        if !starts_boundary {
            continue;
        }
        let mut idx = 0;
        let bytes = rest.as_bytes();
        while idx < bytes.len() {
            if matches!(bytes[idx], b';' | b'&' | b'|') {
                break;
            }
            if idx + 1 < bytes.len()
                && matches!(bytes[idx], b'$' | b'<' | b'=')
                && bytes[idx + 1] == b'('
            {
                let sub = &rest[idx + 2..];
                let (inner, consumed) = slice_balanced_paren(sub);
                if contains_fetch_word(inner) {
                    return true;
                }
                idx += 2 + consumed;
                continue;
            }
            if bytes[idx] == b'`' {
                let sub = &rest[idx + 1..];
                let inner = sub.split('`').next().unwrap_or(sub);
                if contains_fetch_word(inner) {
                    return true;
                }
                if let Some(close) = sub.find('`') {
                    idx += 1 + close + 1;
                    continue;
                }
                break;
            }
            idx += 1;
        }
    }
    false
}

/// Checks Windows destructive commands that are unambiguous on ANY platform
/// (`powershell -enc`, `reg delete/import/restore`, `diskpart`, `vssadmin delete`, `bcdedit`, etc.).
#[must_use]
pub fn matches_unambiguous_windows_deny(raw_text: &str) -> Option<&'static str> {
    static UNAMBIGUOUS_WIN_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = cached_regex(
        &UNAMBIGUOUS_WIN_RE,
        r"(?i)(?:\b(?:powershell|pwsh)(?:\.exe)?\b[^|;&\r\n]*?\s[/-]e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?(?:\s|$)|\breg(?:\.exe)?\s+(?:delete|import|restore)\b|\bdiskpart(?:\.exe)?\b|\bvssadmin(?:\.exe)?\s+delete\b|\bbcdedit(?:\.exe)?\b|\bcipher(?:\.exe)?\s+/w\b|\b(?:invoke-expression|clear-disk|initialize-disk|format-volume|remove-partition|remove-volume)\b)",
    ) else {
        return Some("dangerous Windows shell command");
    };
    if re.is_match(raw_text) || re.is_match(&normalize_windows_shell_for_deny(raw_text)) {
        return Some("dangerous Windows shell command");
    }
    None
}

/// Full Windows command-position hard-deny check (also covers `del`, `rd`, `format C:`,
/// `sc delete`, `taskkill`, `shutdown`, `remove-item`, `iex`, etc. without blocking prose).
#[must_use]
pub fn matches_windows_shell_deny(raw_text: &str) -> Option<&'static str> {
    if let Some(hit) = matches_unambiguous_windows_deny(raw_text) {
        return Some(hit);
    }
    static WIN_CMD_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = cached_regex(
        &WIN_CMD_RE,
        r#"(?i)(?:^|[;&|({'\r\n"]|\b(?:cmd|powershell|pwsh)(?:\.exe)?\s+(?:[/-]\w+\s+)*)\s*@?(?:(?:[a-z]:)?[\\/\w.-]*[\\/])?(?:(?:del|erase|rd|rmdir|deltree|diskpart|shutdown|taskkill|bcdedit|remove-item|ri|rm|stop-computer|restart-computer|stop-process|iex)(?:\.exe)?(?:[\s/;"']|$)|format(?:\.com|\.exe)?\s+(?:[a-z]:|/)|sc(?:\.exe)?\s+delete\b)"#,
    ) else {
        return Some("dangerous Windows shell command");
    };
    if re.is_match(raw_text) || re.is_match(&normalize_windows_shell_for_deny(raw_text)) {
        return Some("dangerous Windows shell command");
    }
    None
}
