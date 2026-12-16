// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Unicode UI text normalization, homoglyph/invisible-character folding,
//! multilingual irreversible-action risk matching, and fast-path field-name
//! safety checks.

use regex::Regex;
use std::sync::OnceLock;

fn cached_regex(
    cell: &'static OnceLock<Option<Regex>>,
    pattern: &'static str,
) -> Option<&'static Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

/// Characters that execute as Return/Enter when typed into an application.
pub const LINE_BREAK_CHARS: &[char] = &[
    '\n', '\r', '\x03', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{0085}', '\u{2028}', '\u{2029}',
];

#[must_use]
pub fn is_line_break_char(ch: char) -> bool {
    LINE_BREAK_CHARS.contains(&ch)
}

#[must_use]
pub fn has_line_break(text: &str) -> bool {
    text.chars().any(is_line_break_char)
}

/// Returns the byte index of the first non-line-break control character (`\t`,
/// backtab `\x19`, Escape `\x1b`, or any other Unicode `Cc` control char) that
/// can move keyboard focus out of a text field.
#[must_use]
pub fn leaves_field_at(text: &str) -> Option<usize> {
    for (idx, ch) in text.char_indices() {
        if !is_line_break_char(ch) && ch.is_control() {
            return Some(idx);
        }
    }
    None
}

/// Returns `true` for a single line of plain text: no line breaks, no control
/// characters (`Cc`), and no invisible/format characters (`Cf`).
#[must_use]
pub fn is_plain_line(text: &str) -> bool {
    !has_line_break(text)
        && !text
            .chars()
            .any(|ch| ch.is_control() || is_invisible_char(ch))
}

#[must_use]
pub fn is_invisible_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Normalizes UI element/dialog text as a human reader sees it:
/// compatibility-folds fullwidth ASCII, mathematical alphanumeric bold/italic/letterlike symbols,
/// Latin ligatures, `ß` -> `ss`, composes NFD Latin/Cyrillic combining accents to NFC,
/// removes invisible/tag characters, and lowercases.
#[must_use]
pub fn normalize_ui_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if is_invisible_char(ch) {
            continue;
        }
        if let Some(prev) = out.chars().next_back() {
            if let Some(composed) = compose_combining_pair(prev, ch) {
                out.pop();
                out.push(composed);
                continue;
            }
        }
        if let Some(ascii) = fold_compat_ascii(ch) {
            out.push(ascii.to_ascii_lowercase());
            continue;
        }
        match ch {
            'ﬀ' => out.push_str("ff"),
            'ﬁ' => out.push_str("fi"),
            'ﬂ' => out.push_str("fl"),
            'ﬃ' => out.push_str("ffi"),
            'ﬄ' => out.push_str("ffl"),
            'ﬅ' | 'ﬆ' => out.push_str("st"),
            'ß' | 'ẞ' => out.push_str("ss"),
            'İ' => out.push_str("i\u{0307}"),
            other => {
                for lc in other.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}

fn compose_combining_pair(base: char, mark: char) -> Option<char> {
    match (base, mark) {
        ('a', '\u{0300}') => Some('à'),
        ('e', '\u{0300}') => Some('è'),
        ('i', '\u{0300}') => Some('ì'),
        ('o', '\u{0300}') => Some('ò'),
        ('u', '\u{0300}') => Some('ù'),
        ('a', '\u{0301}') => Some('á'),
        ('c', '\u{0301}') => Some('ć'),
        ('e', '\u{0301}') => Some('é'),
        ('i', '\u{0301}') => Some('í'),
        ('l', '\u{0301}') => Some('ĺ'),
        ('n', '\u{0301}') => Some('ń'),
        ('o', '\u{0301}') => Some('ó'),
        ('r', '\u{0301}') => Some('ŕ'),
        ('s', '\u{0301}') => Some('ś'),
        ('u', '\u{0301}') => Some('ú'),
        ('y', '\u{0301}') => Some('ý'),
        ('z', '\u{0301}') => Some('ź'),
        ('a', '\u{0302}') => Some('â'),
        ('c', '\u{0302}') => Some('ĉ'),
        ('e', '\u{0302}') => Some('ê'),
        ('g', '\u{0302}') => Some('ĝ'),
        ('h', '\u{0302}') => Some('ĥ'),
        ('i', '\u{0302}') => Some('î'),
        ('j', '\u{0302}') => Some('ĵ'),
        ('o', '\u{0302}') => Some('ô'),
        ('s', '\u{0302}') => Some('ŝ'),
        ('u', '\u{0302}') => Some('û'),
        ('w', '\u{0302}') => Some('ŵ'),
        ('y', '\u{0302}') => Some('ŷ'),
        ('a', '\u{0303}') => Some('ã'),
        ('i', '\u{0303}') => Some('ĩ'),
        ('n', '\u{0303}') => Some('ñ'),
        ('o', '\u{0303}') => Some('õ'),
        ('u', '\u{0303}') => Some('ũ'),
        ('a', '\u{0308}') => Some('ä'),
        ('e', '\u{0308}') => Some('ë'),
        ('i', '\u{0308}') => Some('ï'),
        ('o', '\u{0308}') => Some('ö'),
        ('u', '\u{0308}') => Some('ü'),
        ('y', '\u{0308}') => Some('ÿ'),
        ('е', '\u{0308}') => Some('ё'),
        ('і', '\u{0308}') => Some('ї'),
        ('и', '\u{0306}') => Some('й'),
        ('a', '\u{030A}') => Some('å'),
        ('u', '\u{030A}') => Some('ů'),
        ('c', '\u{030C}') => Some('č'),
        ('d', '\u{030C}') => Some('ď'),
        ('e', '\u{030C}') => Some('ě'),
        ('l', '\u{030C}') => Some('ľ'),
        ('n', '\u{030C}') => Some('ň'),
        ('r', '\u{030C}') => Some('ř'),
        ('s', '\u{030C}') => Some('š'),
        ('t', '\u{030C}') => Some('ť'),
        ('z', '\u{030C}') => Some('ž'),
        ('c', '\u{0327}') => Some('ç'),
        ('g', '\u{0327}') => Some('ģ'),
        ('k', '\u{0327}') => Some('ķ'),
        ('l', '\u{0327}') => Some('ļ'),
        ('n', '\u{0327}') => Some('ņ'),
        ('r', '\u{0327}') => Some('ŗ'),
        ('s', '\u{0327}') => Some('ş'),
        ('t', '\u{0327}') => Some('ţ'),
        ('a', '\u{0304}') => Some('ā'),
        ('e', '\u{0304}') => Some('ē'),
        ('i', '\u{0304}') => Some('ī'),
        ('o', '\u{0304}') => Some('ō'),
        ('u', '\u{0304}') => Some('ū'),
        ('a', '\u{0306}') => Some('ă'),
        ('e', '\u{0306}') => Some('ĕ'),
        ('g', '\u{0306}') => Some('ğ'),
        ('i', '\u{0306}') => Some('ĭ'),
        ('o', '\u{0306}') => Some('ŏ'),
        ('u', '\u{0306}') => Some('ŭ'),
        ('o', '\u{030B}') => Some('ő'),
        ('u', '\u{030B}') => Some('ű'),
        ('a', '\u{0328}') => Some('ą'),
        ('e', '\u{0328}') => Some('ę'),
        ('i', '\u{0328}') => Some('į'),
        ('u', '\u{0328}') => Some('ų'),
        _ => None,
    }
}

fn fold_compat_ascii(ch: char) -> Option<char> {
    // Letterlike Symbols that fill holes in Unicode Mathematical Alphanumeric blocks.
    match ch {
        'ℂ' | 'ℭ' => return Some('c'),
        'ⅅ' | 'ⅆ' => return Some('d'),
        'ℰ' | 'ℯ' | 'ⅇ' => return Some('e'),
        'ℱ' => return Some('f'),
        'ℊ' => return Some('g'),
        'ℋ' | 'ℌ' | 'ℍ' | 'ℎ' => return Some('h'),
        'ℐ' | 'ℑ' | 'ⅈ' => return Some('i'),
        'ⅉ' => return Some('j'),
        'ℒ' | 'ℓ' => return Some('l'),
        'ℳ' => return Some('m'),
        'ℕ' => return Some('n'),
        'ℴ' => return Some('o'),
        'ℙ' => return Some('p'),
        'ℚ' => return Some('q'),
        'ℛ' | 'ℜ' | 'ℝ' => return Some('r'),
        'ℤ' | 'ℨ' => return Some('z'),
        'ℬ' => return Some('b'),
        _ => {}
    }
    let cp = ch as u32;
    if (0xFF01..=0xFF5E).contains(&cp) {
        return char::from_u32(cp - 0xFEE0);
    }
    const MATH_UPPER_BASES: &[u32] = &[
        0x1D400, 0x1D434, 0x1D468, 0x1D49C, 0x1D4D0, 0x1D504, 0x1D538, 0x1D56C, 0x1D5A0, 0x1D5D4,
        0x1D608, 0x1D63C, 0x1D670,
    ];
    const MATH_LOWER_BASES: &[u32] = &[
        0x1D41A, 0x1D44E, 0x1D482, 0x1D4B6, 0x1D4EA, 0x1D51E, 0x1D552, 0x1D586, 0x1D5BA, 0x1D5EE,
        0x1D622, 0x1D656, 0x1D68A,
    ];
    const MATH_DIGIT_BASES: &[u32] = &[0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6];
    for &base in MATH_UPPER_BASES {
        if (base..base + 26).contains(&cp) {
            return char::from_u32(u32::from(b'A') + (cp - base));
        }
    }
    for &base in MATH_LOWER_BASES {
        if (base..base + 26).contains(&cp) {
            return char::from_u32(u32::from(b'a') + (cp - base));
        }
    }
    for &base in MATH_DIGIT_BASES {
        if (base..base + 10).contains(&cp) {
            return char::from_u32(u32::from(b'0') + (cp - base));
        }
    }
    None
}

fn is_combining_mark(ch: char) -> bool {
    matches!(
        ch,
        '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

fn strip_latin_diacritic(ch: char) -> char {
    match ch {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => 'a',
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => 'c',
        'ď' | 'đ' => 'd',
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'e',
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => 'g',
        'ĥ' | 'ħ' => 'h',
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => 'i',
        'ĵ' => 'j',
        'ķ' => 'k',
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => 'l',
        'ñ' | 'ń' | 'ņ' | 'ň' => 'n',
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => 'o',
        'ŕ' | 'ŗ' | 'ř' => 'r',
        'ś' | 'ŝ' | 'ş' | 'š' => 's',
        'ţ' | 'ť' | 'ŧ' => 't',
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => 'u',
        'ŵ' => 'w',
        'ý' | 'ÿ' | 'ŷ' => 'y',
        'ź' | 'ż' | 'ž' => 'z',
        other => other,
    }
}

/// Removes combining marks and folds common precomposed Latin diacritics.
#[must_use]
pub fn strip_marks(text: &str) -> String {
    text.chars()
        .filter(|&c| !is_combining_mark(c))
        .map(strip_latin_diacritic)
        .collect()
}

/// Maps Cyrillic and Greek homoglyphs to Latin equivalents on a separate reading copy.
#[must_use]
pub fn map_lookalikes(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'а' | 'α' => 'a',
            'в' | 'β' => 'b',
            'е' | 'ё' | 'ε' => 'e',
            'з' => '3',
            'і' | 'ї' | 'ι' => 'i',
            'ј' | 'ϳ' => 'j',
            'к' | 'κ' => 'k',
            'м' => 'm',
            'н' | 'һ' => 'h',
            'о' | 'ο' => 'o',
            'р' | 'ρ' => 'p',
            'с' | 'ϲ' => 'c',
            'т' | 'τ' => 't',
            'у' => 'y',
            'х' | 'χ' => 'x',
            'ѕ' => 's',
            'ԁ' => 'd',
            'ԛ' => 'q',
            'ԝ' => 'w',
            'ӏ' => 'l',
            'η' => 'n',
            'ν' => 'v',
            'υ' => 'u',
            other => other,
        })
        .collect()
}

/// Returns the four normalized readings of `text`: normalized, mark-stripped,
/// and both with Cyrillic/Greek lookalikes mapped to Latin.
#[must_use]
pub fn readings(text: &str) -> [String; 4] {
    let n = normalize_ui_text(text);
    let s = strip_marks(&n);
    let nl = map_lookalikes(&n);
    let sl = map_lookalikes(&s);
    [n, s, nl, sl]
}

fn matches_risk_patterns(text: &str) -> bool {
    static RISKY_EN: OnceLock<Option<Regex>> = OnceLock::new();
    static RISKY_I18N: OnceLock<Option<Regex>> = OnceLock::new();
    static RISKY_PLAIN: OnceLock<Option<Regex>> = OnceLock::new();

    let Some(en) = cached_regex(
        &RISKY_EN,
        r"(?i)\b(?:send(?:s|ing)?|sent|submit(?:s|ting)?|submissions?|repl(?:y|ies|ying)|forward(?:s|ing)?|publish(?:es|ing)?|post(?:s|ing)?|tweet(?:s|ing)?|delet(?:e|es|ing|ions?)|remov(?:e|es|ing|al)|eras(?:e|es|ing|ure)|trash(?:es|ing)?|empty(?:ing)?\s+(?:the\s+)?trash|permanently|uninstall(?:s|ing)?|format|rm\s+-rf|drop\s+table|buy(?:s|ing)?|purchas(?:e|es|ing)|pay(?:s|ing)?|payments?|confirm\s+payment|checkout|plac(?:e|es|ing)\s+(?:an?\s+|the\s+|your\s+)?orders?|order\s+now|transfer(?:s|ring)?|wires?|passwords?|passcodes?|passphrases?|credentials?|(?:api|secret|private)\s+keys?|unsubscrib(?:e|es|ing)|sign(?:s|ing)?\s*in|log(?:s|ging)?\s*in|logins?|resend(?:s|ing)?|cancel(?:s|ing|ling)?\s+(?:my\s+|the\s+|your\s+)?(?:subscriptions?|membership|plan|account|order))\b",
    ) else {
        return true;
    };
    if en.is_match(text) {
        return true;
    }

    let Some(i18n) = cached_regex(
        &RISKY_I18N,
        r"(?i)\b(?:envía|enviar|envia|manda|mandar|borra|borrar|elimina|eliminar|compra|comprar|paga|pagar|publica|publicar|transfiere|transferir|suprimir|pago|contraseña|iniciar\s+sesión|darse\s+de\s+baja|darme\s+de\s+baja|cancelar\s+(?:la\s+)?suscripción|realizar\s+pedido|enviando|envío|envíos|eliminando|eliminación|borrando|pagando|pagos|comprando|contraseñas|suprime|suprimiendo|envoie|envoyer|supprime|supprimer|efface|effacer|achète|acheter|paie|paye|payer|publie|publier|transfère|transférer|virement|soumettre|retirer|paiement|mot\s+de\s+passe|se\s+connecter|connexion|se\s+désabonner|désabonner|se\s+désinscrire|désinscrire|commander|valider\s+la\s+commande|envoyez|envoyant|envoi|supprimez|supprimant|suppression|payez|payant|paiements|achetez|achat|effacez|publiez|soumettez|mots\s+de\s+passe|connectez-vous|désabonnez-vous|sende|senden|schick|schicke|schicken|lösche|löschen|kaufe|kaufen|bezahle|bezahlen|zahle|zahlen|veröffentliche|veröffentlichen|überweise|überweisen|absenden|abschicken|einreichen|entfernen|zahlung|passwort|kennwort|anmelden|einloggen|abbestellen|bestellen|zahlungspflichtig\s+bestellen|sendet|versenden|versende|verschicken|löscht|löschung|kauft|kauf|bezahlung|zahlungen|passwörter|kennwörter|entferne|anmeldung|envie|apague|apagar|exclua|excluir|compre|pague|publique|transfira|senha|pagamento|finalizar\s+compra|cancelar\s+inscrição|envio|excluindo|exclusão|apagando|pagamentos|senhas|remover|removendo|отправь|отправить|удали|удалить|купи|купить|оплати|оплатить|опубликуй|опубликовать|переведи|перевести|отправка|удаление|стереть|оплата|пароль|войти|вход|отписаться|заказать|оформить\s+заказ|отправки|отправляю|отправлять|отправляет|отправьте|удаления|удаляю|удалять|удаляет|удалите|оплаты|оплачиваю|оплатите|покупка|покупки|купите|пароли|пароля|паролем|войдите|отпишитесь|отписка)\b",
    ) else {
        return true;
    };
    if i18n.is_match(text) {
        return true;
    }

    let Some(plain) = cached_regex(
        &RISKY_PLAIN,
        r"أرسل|ارسل|احذف|امسح|اشتر|ادفع|انشر|حذف|إرسال|ارسال|دفع|شراء|نشر|إزالة|ازالة|حوالة|تحويل الأموال|تحويل الاموال|تحويل المبلغ|تحويل مالي|كلمة المرور|كلمات المرور|كلمة السر|تسجيل الدخول|إلغاء الاشتراك|الغاء الاشتراك|يرسل|ترسل|भेज|हटा|मिटा|डिलीट|खरीद|भुगतान|सबमिट|जमा करें|पासवर्ड|लॉग इन|लॉगिन|साइन इन|सदस्यता रद्द|अनसब्सक्राइब|ऑर्डर करें|发送|删除|购买|付款|支付|发布|转账|提交|登录|登入|密码|退订|取消订阅|下单|移除|清空回收站|清空废纸篓|發送|刪除|購買|轉帳|密碼|取消訂閱|送信|送って|削除|購入|支払|投稿|送金|提出|ログイン|サインイン|パスワード|配信停止|購読解除|登録解除|注文する|注文を確定|注文確定|消去|보내|전송|삭제|구매|결제|게시|송금|제출|로그인|비밀번호|구독 취소|구독취소|수신 거부|수신거부|주문하|주문 확정|지우기|제거|탈퇴|보냈|보낼|삭제하|구입|송신",
    ) else {
        return true;
    };
    if plain.is_match(text) {
        return true;
    }

    for (idx, _) in text.match_indices("암호") {
        let rest = &text[idx + "암호".len()..];
        if !rest.starts_with('화') {
            return true;
        }
    }
    false
}

/// Returns `true` if `text` names an irreversible/high-risk action in any covered
/// language or homoglyph/diacritic/invisible-char obfuscation.
#[must_use]
pub fn is_risky_text(text: &str) -> bool {
    static MARKED_SAFE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let n = normalize_ui_text(text);
    let cleaned = if let Some(marked_safe) = cached_regex(&MARKED_SAFE_RE, r"\bpagó\b") {
        marked_safe.replace_all(&n, " ").into_owned()
    } else {
        n.clone()
    };
    let s = strip_marks(&cleaned);
    for candidate in [&n, &s] {
        if matches_risk_patterns(candidate) || matches_risk_patterns(&map_lookalikes(candidate)) {
            return true;
        }
    }
    false
}

/// Returns `true` if a dialog button label clearly backs out (`Cancel`, `No`, `Close`, etc.).
#[must_use]
pub fn is_backs_out_label(text: &str) -> bool {
    static BACKS_OUT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = cached_regex(
        &BACKS_OUT_RE,
        r"(?i)^(?:cancel|no|not\s+now|don['’]?t\b.*|keep\b.*|close|back|dismiss|never\s+mind|cancelar|cerrar|annuler|fermer|non|abbrechen|schließen|schliessen|nein|fechar|não|nao|отмена|отменить|закрыть|нет|إلغاء|الغاء|إغلاق|اغلاق|لا|रद्द करें|रद्द|बंद करें|नहीं|取消|关闭|關閉|否|キャンセル|閉じる|いいえ|취소|닫기|아니요|아니오)$",
    ) else {
        return false;
    };
    re.is_match(text.trim())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum ScriptFamily {
    Latin,
    Cyrillic,
    Arabic,
    Devanagari,
    Cjk,
    Hiragana,
    Katakana,
    Hangul,
}

fn classify_letter_script(ch: char) -> Option<ScriptFamily> {
    let cp = ch as u32;
    if ch.is_ascii_alphabetic()
        || (0x00C0..=0x024F).contains(&cp)
        || (0x1E00..=0x1EFF).contains(&cp)
    {
        return Some(ScriptFamily::Latin);
    }
    if (0x0400..=0x052F).contains(&cp) {
        return Some(ScriptFamily::Cyrillic);
    }
    if (0x0600..=0x06FF).contains(&cp) || (0x0750..=0x077F).contains(&cp) {
        return Some(ScriptFamily::Arabic);
    }
    if (0x0900..=0x097F).contains(&cp) {
        return Some(ScriptFamily::Devanagari);
    }
    if (0x4E00..=0x9FFF).contains(&cp) || (0x3400..=0x4DBF).contains(&cp) {
        return Some(ScriptFamily::Cjk);
    }
    if (0x3040..=0x309F).contains(&cp) {
        return Some(ScriptFamily::Hiragana);
    }
    if (0x30A0..=0x30FF).contains(&cp) {
        return Some(ScriptFamily::Katakana);
    }
    if (0xAC00..=0xD7AF).contains(&cp) || (0x1100..=0x11FF).contains(&cp) {
        return Some(ScriptFamily::Hangul);
    }
    None
}

/// Returns `true` ONLY for an ordinary non-sensitive text/search field name that the
/// fast path understands. Fails closed on digits (`Digit 1`), `< 2` letters, unknown
/// scripts, mixed Latin+Cyrillic spoofing, risk words, or credential/payment/identity stems.
#[must_use]
pub fn fast_name_ok(text: &str) -> bool {
    static SENSITIVE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let n = normalize_ui_text(text);
    if n.chars().any(|c| c.is_numeric() || c.is_control()) {
        return false;
    }
    let mut letter_count = 0usize;
    let mut has_latin = false;
    let mut has_cyrillic = false;
    for ch in n.chars() {
        if ch.is_alphabetic() {
            letter_count += 1;
            let Some(script) = classify_letter_script(ch) else {
                return false;
            };
            if script == ScriptFamily::Latin {
                has_latin = true;
            } else if script == ScriptFamily::Cyrillic {
                has_cyrillic = true;
            }
        }
    }
    if letter_count < 2 || (has_latin && has_cyrillic) {
        return false;
    }
    if is_risky_text(text) {
        return false;
    }
    let Some(sensitive) = cached_regex(
        &SENSITIVE_RE,
        r"(?i)(?:pass|pwd|kennw|wachtw|hasł|hasl|contrase|senha|mot\s+de\s+passe|mdp|parola|user|benutzer|utilisateur|usuari|utilizador|utente|gebruiker|użytkown|uzytkown|nutzer|login|log\s+in|logon|sign\s+in|signin|anmeld|einlogg|identifiant|connexion|inloggen|accedi|mail|courriel|correo|account|konto|compte|cuenta|conta|conto|rekening|card|karte|karten|carte|tarjeta|cartão|cartao|carta|kaart|karta|karty|cvv|cvc|csc|cvn|cid|cryptogramme|prüfziffer|pruefziffer|iban|swift|routing|sort\s+code|bank|code|codice|código|codigo|kod|otp|one-time|one\s+time|einmal|verif|bestätig|bestatig|vérif|weryfik|controll|secur|sécur|segur|sicher|sicur|beveilig|bezpiecz|token|secret|geheim|segredo|secreto|private|privat|privé|privad|seed|recover|recuper|récupér|wiederherst|herstel|odzysk|ripristin|phrase|mnemonic|wallet|expir|ablauf|gültig|gultig|verval|vencim|caducid|validade|scadenz|ważno|wazno|valid\s+thru|valid\s+until|mm/yy|mm\s*/\s*yy|holder|inhaber|titulaire|titular|titolare|kaarthouder|posiadacz|digit|ziffer|chiffre|dígito|digito|cifra|cijfer|cyfr|phone|telefon|téléphone|teléfono|telefone|telefoon|mobil|handy|cell|address|adress|adresse|direcci|endereç|endereco|indirizz|adres|birth|geburt|naissance|nacimiento|nascimento|urodz|passport|passeport|pasaporte|reisepass|paszport|social\s+security|ssn|steuer|fiscal|tax|nif|cpf|dni|pesel|number|nummer|numéro|número|numero|numer|credit|crédit|crédito|kredit|debit|débit|billing|payment|zahlung|paiement|pago|pagamento|pagament|płatn|platn|auth|2fa|mfa|two-factor|two\s+factor|clave|sifre|şifre|sandi|losenord|lösenord|salasana|heslo|jelsz|mat\s+khau|mật\s+khẩu|kart|kartu|thẻ|blz|maiden|answer|respuesta|antwort|reponse|réponse|карт|код|пароль|парол|пин|пошт|пользоват|логин|учетн|учётн|почт|счет|счёт|банк|телефон|адрес|номер|подтвержд|провер|безопасн|срок|действ|держател|владел|восстанов|фраз|секрет|ключ|оплат|платеж|платёж|بطاق|رمز|كود|كلمة المرور|كلمة السر|مستخدم|حساب|بريد|هاتف|جوال|عنوان|رقم|تحقق|أمان|امان|انتهاء|صلاحية|حامل|سري|استرداد|استعادة|عبارة|مفتاح|دفع|कार्ड|कोड|पासवर्ड|उपयोगकर्ता|यूज़र|यूजर|पिन|खाता|ईमेल|फ़ोन|फोन|मोबाइल|पता|नंबर|संख्या|सत्यापन|सुरक्षा|समाप्ति|धारक|ओटीपी|पुनर्प्राप्ति|वाक्यांश|卡|码|碼|密|用户|用戶|帐|账|帳|户|戶|邮|郵|电话|電話|手机|手機|地址|号|號|验证|驗證|安全|有效期|持卡|助记|助記|恢复|恢復|私钥|私鑰|支付|カード|コード|パスワード|ユーザ|暗証|口座|メール|携帯|住所|番号|認証|確認|セキュリティ|有効期限|名義|秘密|復元|リカバリ|シード|フレーズ|카드|코드|비밀번호|암호|사용자|아이디|계좌|이메일|메일|전화|휴대|주소|번호|인증|확인|보안|유효|만료|소유자|명의|복구|시드|문구|비밀|\b(?:pin|key|keys|id|ids|dob|otp)\b)",
    ) else {
        return false;
    };
    !readings(text).iter().any(|r| sensitive.is_match(r))
}
