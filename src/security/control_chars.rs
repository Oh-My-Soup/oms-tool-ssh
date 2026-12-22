//! Control characters that SSH values must not contain.

use oms_sdk::is_bidi_control;

use crate::error::SshError;

/// Reject NUL, raw ESC, C0/C1 control characters, and Unicode bidirectional overrides.
pub fn validate_no_control_chars(value: &str, field: &str) -> Result<(), SshError> {
    for ch in value.chars() {
        let cp = ch as u32;
        if ch == '\0' {
            return Err(SshError::OptionInjectionBlocked(format!(
                "{field} contains forbidden NUL byte"
            )));
        }
        if ch == '\x1b' {
            return Err(SshError::OptionInjectionBlocked(format!(
                "{field} contains forbidden ESC escape sequence"
            )));
        }
        if is_bidi_control(ch) {
            return Err(SshError::OptionInjectionBlocked(format!(
                "{field} contains forbidden Unicode bidirectional control U+{cp:04X}"
            )));
        }
        if cp < 0x20 || cp == 0x7f || (0x80..=0x9f).contains(&cp) {
            return Err(SshError::OptionInjectionBlocked(format!(
                "{field} contains forbidden control character U+{cp:04X}"
            )));
        }
    }
    Ok(())
}
