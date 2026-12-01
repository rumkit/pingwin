//! Bold text for Telegram, plain text everywhere else.
//!
//! Alert texts are built once and used for three things: the Telegram message, the
//! email, and the queue row (which is stored and may be sent days later, by either
//! channel). To keep one text for all three, bold parts are wrapped in two invisible
//! marker characters from the Unicode private-use area:
//!
//! ```text
//! <BOLD_ON>web-1: host RECOVERED<BOLD_OFF> after 12m (down since 14:02 UTC)
//! ```
//!
//! - [`html`] turns that into Telegram HTML (`parse_mode: "HTML"`): everything is
//!   escaped (`&`, `<`, `>`), the markers become `<b>` and `</b>`. Text without
//!   markers, such as rows queued before bold existed, is simply escaped.
//! - [`plain`] drops the markers: used for email and for the dashboard's queue list.
//!
//! The markers are never HTML, so nothing that comes from outside (target names,
//! error texts) can inject a tag: it is escaped like all other text. [`html`] also
//! guarantees balanced tags whatever the input looks like. Anything that shows a
//! stored message outside Telegram (email, dashboard, CSV dump) must go through
//! [`plain`].

/// Start of a bold part.
pub const BOLD_ON: char = '\u{E000}';
/// End of a bold part.
pub const BOLD_OFF: char = '\u{E001}';

fn is_marker(c: char) -> bool {
    c == BOLD_ON || c == BOLD_OFF
}

/// Wrap `text` in bold markers. Markers inside `text` are removed first, so a
/// hostile name cannot end the bold part early.
pub fn bold(text: &str) -> String {
    let inner: String = text.chars().filter(|c| !is_marker(*c)).collect();
    format!("{BOLD_ON}{inner}{BOLD_OFF}")
}

/// The text without markers (email, dashboard, logs).
pub fn plain(text: &str) -> String {
    text.chars().filter(|c| !is_marker(*c)).collect()
}

/// Cut to at most `max` visible characters (markers do not count). Cutting happens on
/// the marked text, *before* HTML conversion, so no tag or entity can be split;
/// [`html`] closes a bold part that the cut left open.
pub fn truncate(text: &str, max: usize) -> String {
    let mut visible = 0;
    let mut out = String::new();
    for c in text.chars() {
        if !is_marker(c) {
            if visible == max {
                break;
            }
            visible += 1;
        }
        out.push(c);
    }
    out
}

/// Telegram HTML: escape `&`, `<`, `>` and turn markers into `<b>` / `</b>`.
/// A nested start or a stray end is ignored and an open bold part is closed at the
/// end, so the result is always balanced.
pub fn html(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut open = false;
    for c in text.chars() {
        match c {
            BOLD_ON if !open => {
                open = true;
                out.push_str("<b>");
            }
            BOLD_OFF if open => {
                open = false;
                out.push_str("</b>");
            }
            BOLD_ON | BOLD_OFF => {}
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    if open {
        out.push_str("</b>");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escapes_and_bolds() {
        let text = format!("{}a<b&c: ok{} > x", BOLD_ON, BOLD_OFF);
        assert_eq!(html(&text), "<b>a&lt;b&amp;c: ok</b> &gt; x");
        assert_eq!(plain(&text), "a<b&c: ok > x");
    }

    #[test]
    fn unmarked_text_is_only_escaped() {
        assert_eq!(html("old <row> & more"), "old &lt;row&gt; &amp; more");
    }

    #[test]
    fn html_is_always_balanced() {
        let messy = format!("{BOLD_ON}a{BOLD_ON}b{BOLD_OFF}{BOLD_OFF}{BOLD_OFF}c{BOLD_ON}d");
        assert_eq!(html(&messy), "<b>ab</b>c<b>d</b>");
    }

    #[test]
    fn bold_strips_markers_from_its_content() {
        assert_eq!(plain(&bold(&format!("x{BOLD_OFF}y"))), "xy");
        assert_eq!(html(&bold(&format!("x{BOLD_OFF}y"))), "<b>xy</b>");
    }

    #[test]
    fn truncate_counts_visible_chars_and_html_closes_bold() {
        let text = format!("{}{}{}", BOLD_ON, "a".repeat(10), BOLD_OFF);
        let cut = truncate(&text, 4);
        assert_eq!(html(&cut), "<b>aaaa</b>");
        assert_eq!(truncate("&&&&", 2), "&&");
    }
}
