//! Names that other programs chose, made safe to log or show: a filter's or
//! a network adapter's, say.

/// The most characters of a name that are kept.
pub const MAX_CHARS: usize = 64;

/// What replaces a character that could change how a line reads.
const REPLACEMENT: char = '?';

/// What ends a name that was cut.
const CUT: char = '…';

/// `text`, another program's name for something, as it may be logged or
/// shown:
///
/// - **A path** in it keeps only its file name. Whatever runs from the start
///   of the first word that holds a `\` or `/` to the last such separator is
///   dropped, so a folder such as a user's profile never shows, even when
///   its name has spaces.
/// - **Control characters**, such as a line break or a tab, and **format
///   characters**, such as bidi overrides, are each replaced with `?`: they
///   could forge a log line or reorder what is read.
/// - **At most [`MAX_CHARS`] characters** are kept, cut between characters,
///   and a cut name ends in `…`.
#[must_use]
pub fn foreign_name(text: &str) -> String {
    let text = without_folders(text);
    let safe = text
        .chars()
        .map(|one| if hides(one) { REPLACEMENT } else { one });
    let mut kept: String = safe.clone().take(MAX_CHARS).collect();
    if safe.count() > MAX_CHARS {
        kept.pop();
        kept.push(CUT);
    }
    kept
}

/// `text` without the folders of any path in it: see [`foreign_name`].
fn without_folders(text: &str) -> String {
    let is_separator = |one: char| one == '\\' || one == '/';
    let (Some(first), Some(last)) = (text.find(is_separator), text.rfind(is_separator)) else {
        return text.to_string();
    };
    let start = text[..first].rfind(char::is_whitespace).map_or(0, |at| {
        at + text[at..].chars().next().map_or(0, char::len_utf8)
    });
    format!("{}{}", &text[..start], &text[last + 1..])
}

/// Whether `one` is a control or format character, which could change how
/// the line around it reads.
fn hides(one: char) -> bool {
    one.is_control()
        || matches!(
            one,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Security rule: another program's name never brings a folder, a line
    // break, a bidi override or an unbounded tail into a log line.
    #[test]
    fn a_path_a_control_character_and_a_long_tail_are_not_kept() {
        assert_eq!(foreign_name("Made-up guard"), "Made-up guard");
        assert_eq!(
            foreign_name(r"Permit C:\Users\Made Up Person\AppData\updater.exe"),
            "Permit updater.exe"
        );
        assert_eq!(foreign_name("/home/made-up/bin/agent"), "agent");
        assert_eq!(
            foreign_name(r"\\server\share\tool.exe rule"),
            "tool.exe rule"
        );
        assert_eq!(foreign_name("trailing folder/"), "trailing ");
        assert_eq!(
            foreign_name("one\nforged line\r\tend"),
            "one?forged line??end"
        );
        assert_eq!(foreign_name("abc\u{202E}fed\u{2066}x"), "abc?fed?x");
        let long = format!("Made-up {}", "é".repeat(100));
        let kept = foreign_name(&long);
        assert_eq!(kept.chars().count(), MAX_CHARS);
        assert!(kept.ends_with(CUT), "{kept}");
        assert!(kept.starts_with("Made-up é"), "{kept}");
        let exact = "x".repeat(MAX_CHARS);
        assert_eq!(foreign_name(&exact), exact);
        assert_eq!(foreign_name(""), "");
    }
}
