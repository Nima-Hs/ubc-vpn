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
///   its name has spaces. Where a folder of the path is a profile root
///   ([`PROFILE_ROOTS`]), the file name is kept only when it is at least two
///   levels below that root, so that it is not a user's own folder;
///   otherwise the whole path, and what follows it, becomes `…`. Empty and
///   `.` folders are not counted, a DOS short name such as `DOCUME~1` counts
///   as a profile root, and a path with a `..` folder anywhere in it is
///   always dropped whole, as nothing can tell where it ends up. A folder of
///   more dots counts as `..`, and trailing dots, spaces and `$` are not
///   compared, as Windows ignores them or a share adds them.
///
///   A known limit: a relative path that starts inside a profile, such as
///   `Made Up Person\tool.exe`, cannot be told from other text, and the
///   words before the one that holds the first separator are kept.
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

/// Folders whose children are users' own: a path through one names a user
/// one level below it. Matched without regard to case.
const PROFILE_ROOTS: [&str; 5] = [
    "Users",
    "home",
    "homes",
    "Documents and Settings",
    "Profiles",
];

/// `text` without the folders of any path in it: see [`foreign_name`].
fn without_folders(text: &str) -> String {
    let is_separator = |one: char| one == '\\' || one == '/';
    let (Some(first), Some(last)) = (text.find(is_separator), text.rfind(is_separator)) else {
        return text.to_string();
    };
    let start = text[..first].rfind(char::is_whitespace).map_or(0, |at| {
        at + text[at..].chars().next().map_or(0, char::len_utf8)
    });
    if names_a_profile(&text[start..last]) {
        return format!("{}{CUT}", &text[..start]);
    }
    format!("{}{}", &text[..start], &text[last + 1..])
}

/// Whether the file name after `folders`, a path's folders, could be a
/// user's own folder: it is less than two levels below a profile root, or
/// the path climbs with `..`, so its depth cannot be known.
fn names_a_profile(folders: &str) -> bool {
    let folders: Vec<&str> = folders
        .split(['\\', '/'])
        .map(as_compared)
        .filter(|folder| !folder.is_empty() && *folder != ".")
        .collect();
    if folders.contains(&"..") {
        return true;
    }
    let is_root = |folder: &&str| {
        let short = folder
            .split_once('~')
            .is_some_and(|(_, after)| after.starts_with(|one: char| one.is_ascii_digit()));
        short
            || PROFILE_ROOTS
                .iter()
                .any(|root| root.eq_ignore_ascii_case(folder))
    };
    // The file name is one level below the last folder, at `len`.
    let root = folders.iter().rposition(is_root);
    root.is_some_and(|root| folders.len() - root < 2)
}

/// A path's `folder` as it is compared, spelled as Windows would read it:
/// a folder of two or more dots climbs, as `..` does, and trailing dots,
/// spaces and a share's `$` are not part of the name, so `Users.` and
/// `Profiles$` are the profile roots they look like.
fn as_compared(folder: &str) -> &str {
    let folder = folder.trim();
    if folder.len() > 1 && folder.chars().all(|one| one == '.') {
        return "..";
    }
    folder.trim_end_matches(['.', ' ', '$'])
}

/// Whether `one` is a control or format character, which could change how
/// the line around it reads.
fn hides(one: char) -> bool {
    one.is_control()
        || matches!(
            one,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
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
        let tagged = "a\u{E0041}\u{E007F}b\u{034F}c";
        assert_eq!(foreign_name(tagged), "a??b?c");
        let long = format!("Made-up {}", "é".repeat(100));
        let kept = foreign_name(&long);
        assert_eq!(kept.chars().count(), MAX_CHARS);
        assert!(kept.ends_with(CUT), "{kept}");
        assert!(kept.starts_with("Made-up é"), "{kept}");
        let exact = "x".repeat(MAX_CHARS);
        assert_eq!(foreign_name(&exact), exact);
        assert_eq!(foreign_name(""), "");
    }

    // Security rule: a path that ends at a user's own folder, one level
    // below a profile root, never shows it: the whole path goes. Two
    // levels below, the file name is kept.
    #[test]
    fn a_users_own_folder_below_a_profile_root_is_never_kept() {
        for (name, kept) in [
            (r"Allow C:\Users\Made Up Person", "Allow …"),
            (r"Allow C:\users\Made Up Person rule", "Allow …"),
            ("/home/madeup", "…"),
            ("Rule /HOME/madeup/", "Rule "),
            (r"C:\Documents and Settings\madeup", "…"),
            (r"\\?\C:\Profiles\madeup", "…"),
            (r"C:\Users\.\Made Up Person", "…"),
            (r"C:\Users\\Made Up Person", "…"),
            (r"C:\\Users\\Made Up Person", "…"),
            (r"C:\Users\Public\..\Made Up Person", "…"),
            (r"C:\Program Files\..\x.exe", "…"),
            (r"C:\DOCUME~1\madeup", "…"),
            (r"C:\Users.\Made Up Person", "…"),
            (r"C:\Users \Made Up Person", "…"),
            (r"C:\Users\...\Made Up Person", "…"),
            (r"C:\Users\Public\...\Made Up Person", "…"),
            (r"\\server\Profiles$\madeup", "…"),
            (r"\\server\homes\madeup", "…"),
            ("/homes/madeup", "…"),
            (r"C:\Users\.\Made Up Person\x.exe", "x.exe"),
            (r"C:\Users", "Users"),
            (r"C:\Users\Made Up Person\x.exe", "x.exe"),
            ("/home/madeup/bin/agent", "agent"),
            (r"C:\Program Files\Example\tool.exe", "tool.exe"),
        ] {
            assert_eq!(foreign_name(name), kept, "{name}");
        }
    }
}
