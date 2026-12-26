//! How udev turns an attribute into link text.

use std::fs;
use std::path::Path;

/// What udev keeps in a link name besides ASCII letters and digits.
const NAME_CHARS: &str = "#+-.:=@_";
/// What it also keeps when a rule reads an attribute; a link name loses these later.
const ATTR_CHARS: &str = "/ $%?,";
const PATH_SEPARATOR: char = '/';
const REPLACEMENT: char = '_';
/// udev keeps `\x` escapes as they are, so a value with a backslash is left out.
const BACKSLASH: u8 = b'\\';

/// An attribute as a rule's `$attr{}` reads it. `None` when it is missing, blank, or
/// holds text udev treats specially ([`is_plain`]).
pub(super) fn attr(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let value = raw.trim_end_matches([' ', '\t', '\n', '\r']);
    is_plain(value).then(|| replace_except(value, ATTR_CHARS))
}

/// Whether `value` is non-empty printable ASCII without a backslash: the only text
/// whose replacement is the same in every udev version.
pub(super) fn is_plain(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| (b.is_ascii_graphic() || b == b' ') && b != BACKSLASH)
}

/// A value put in a link name by a rule without `string_escape`: whitespace collapsed,
/// then the other characters replaced. `None` for a value with a `/`, which would make
/// a subdirectory.
pub(super) fn link_name(value: &str) -> Option<String> {
    (!value.contains(PATH_SEPARATOR)).then(|| replace(&collapse_whitespace(value)))
}

/// Drop the whitespace at both ends and turn each run in between into one `_`.
pub(super) fn collapse_whitespace(value: &str) -> String {
    value.split_ascii_whitespace().collect::<Vec<_>>().join("_")
}

/// Turn each character a link name can't have into `_`, one by one.
pub(super) fn replace(value: &str) -> String {
    replace_except(value, "")
}

fn replace_except(value: &str, also_kept: &str) -> String {
    let kept =
        |c: char| c.is_ascii_alphanumeric() || NAME_CHARS.contains(c) || also_kept.contains(c);
    value
        .chars()
        .map(|c| if kept(c) { c } else { REPLACEMENT })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::testutil::{write, Scratch};

    fn read(contents: &str) -> Option<String> {
        let s = Scratch::new("rule-attr");
        write(s.path(), "attr", contents);
        attr(&s.path().join("attr"))
    }

    #[test]
    fn attr_drops_trailing_whitespace_only_and_replaces_specials() {
        assert_eq!(read("  Disk A  \n").as_deref(), Some("  Disk A"));
        assert_eq!(read("A(B)*C,D/E%F\n").as_deref(), Some("A_B__C,D/E%F"));
    }

    #[test]
    fn attr_refuses_blank_and_special_text() {
        for value in ["", "\n", "   \n", "A\\x20B\n", "A\u{1}B\n", "Dis\u{e9}\n"] {
            assert_eq!(read(value), None, "{value:?}");
        }
        assert_eq!(attr(Path::new("/nonexistent/attr")), None);
    }

    #[test]
    fn link_name_collapses_whitespace_and_replaces_the_rest() {
        assert_eq!(link_name("  A  B C ").as_deref(), Some("A_B_C"));
        assert_eq!(link_name("A,B$C?D%E").as_deref(), Some("A_B_C_D_E"));
        assert_eq!(link_name("a#+-.:=@_9").as_deref(), Some("a#+-.:=@_9"));
        assert_eq!(link_name("A/B"), None);
    }

    #[test]
    fn replace_maps_each_character() {
        assert_eq!(replace(" A  B/C"), "_A__B_C");
    }
}
