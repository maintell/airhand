use airhand_proto::session::{InputEvent, MouseButton};

use crate::error::{ToolError, ToolResult};

pub fn key_code(name: &str) -> Option<String> {
    let n = name.trim();
    if n.chars().count() == 1 {
        let c = n.chars().next().unwrap();
        if c.is_ascii_alphabetic() {
            return Some(format!("Key{}", c.to_ascii_uppercase()));
        }
        if c.is_ascii_digit() {
            return Some(format!("Digit{c}"));
        }
    }
    let lower = n.to_ascii_lowercase();
    let fixed = match lower.as_str() {
        "enter" | "return" => "Enter",
        "tab" => "Tab",
        "esc" | "escape" => "Escape",
        "space" | "spacebar" => "Space",
        "backspace" | "back" => "Backspace",
        "delete" | "del" => "Delete",
        "insert" | "ins" => "Insert",
        "home" => "Home",
        "end" => "End",
        "pageup" | "pgup" => "PageUp",
        "pagedown" | "pgdn" => "PageDown",
        "up" | "arrowup" => "ArrowUp",
        "down" | "arrowdown" => "ArrowDown",
        "left" | "arrowleft" => "ArrowLeft",
        "right" | "arrowright" => "ArrowRight",
        "printscreen" | "prtsc" => "PrintScreen",
        "pause" => "Pause",
        "contextmenu" | "menu" => "ContextMenu",
        "`" | "backquote" => "Backquote",
        "-" | "minus" => "Minus",
        "=" | "equal" => "Equal",
        "[" | "bracketleft" => "BracketLeft",
        "]" | "bracketright" => "BracketRight",
        "\\" | "backslash" => "Backslash",
        ";" | "semicolon" => "Semicolon",
        "'" | "quote" => "Quote",
        "," | "comma" => "Comma",
        "." | "period" => "Period",
        "/" | "slash" => "Slash",
        "f1" => "F1",
        "f2" => "F2",
        "f3" => "F3",
        "f4" => "F4",
        "f5" => "F5",
        "f6" => "F6",
        "f7" => "F7",
        "f8" => "F8",
        "f9" => "F9",
        "f10" => "F10",
        "f11" => "F11",
        "f12" => "F12",
        _ => return None,
    };
    Some(fixed.to_string())
}

fn modifier(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "ctrl" | "control" => Some("ControlLeft"),
        "shift" => Some("ShiftLeft"),
        "alt" | "option" => Some("AltLeft"),
        "meta" | "cmd" | "command" | "win" | "super" => Some("MetaLeft"),
        _ => None,
    }
}

pub fn parse_combo(combo: &str) -> ToolResult<Vec<InputEvent>> {
    let parts: Vec<&str> = combo.split('+').map(str::trim).filter(|s| !s.is_empty()).collect();
    let Some((key, mods)) = parts.split_last() else {
        return Err(ToolError::invalid("empty key combo"));
    };
    let mut modifier_codes: Vec<&str> = Vec::new();
    for m in mods {
        let Some(code) = modifier(m) else {
            return Err(ToolError::invalid(format!("`{m}` isn't a modifier (use ctrl, shift, alt, meta)")));
        };
        if !modifier_codes.contains(&code) {
            modifier_codes.push(code);
        }
    }
    let Some(code) = key_code(key) else {
        return Err(ToolError::invalid(format!("unknown key `{key}`")));
    };
    let mut events: Vec<InputEvent> = modifier_codes
        .iter()
        .map(|c| InputEvent::Key { code: (*c).into(), down: true, caps_lock: None })
        .collect();
    events.push(InputEvent::Key { code: code.clone(), down: true, caps_lock: None });
    events.push(InputEvent::Key { code, down: false, caps_lock: None });
    for c in modifier_codes.iter().rev() {
        events.push(InputEvent::Key { code: (*c).into(), down: false, caps_lock: None });
    }
    Ok(events)
}

pub fn parse_modifiers(names: &[String]) -> ToolResult<Vec<&'static str>> {
    let mut out: Vec<&'static str> = Vec::new();
    for raw in names {
        let name = raw.trim();
        if name.is_empty() {
            continue;
        }
        let Some(code) = modifier(name) else {
            return Err(ToolError::invalid(format!("`{name}` isn't a modifier (use ctrl, shift, alt, meta)")));
        };
        if !out.contains(&code) {
            out.push(code);
        }
    }
    Ok(out)
}

/// Keys to hold down together: every part may be a modifier or a normal key.
pub fn parse_hold_keys(combo: &str) -> ToolResult<Vec<String>> {
    let parts: Vec<&str> = combo.split('+').map(str::trim).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err(ToolError::invalid("empty key"));
    }
    let mut out: Vec<String> = Vec::new();
    for part in parts {
        let code = if let Some(m) = modifier(part) {
            m.to_string()
        } else if let Some(k) = key_code(part) {
            k
        } else {
            return Err(ToolError::invalid(format!("unknown key `{part}`")));
        };
        if !out.contains(&code) {
            out.push(code);
        }
    }
    Ok(out)
}

pub fn mouse_button(name: &str) -> Option<MouseButton> {
    match name.trim().to_ascii_lowercase().as_str() {
        "left" => Some(MouseButton::Left),
        "right" => Some(MouseButton::Right),
        "middle" => Some(MouseButton::Middle),
        "back" => Some(MouseButton::Back),
        "forward" => Some(MouseButton::Forward),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_combo_to_press_and_release() {
        let ev = parse_combo("ctrl+shift+p").unwrap();
        assert_eq!(
            ev,
            vec![
                InputEvent::Key { code: "ControlLeft".into(), down: true, caps_lock: None },
                InputEvent::Key { code: "ShiftLeft".into(), down: true, caps_lock: None },
                InputEvent::Key { code: "KeyP".into(), down: true, caps_lock: None },
                InputEvent::Key { code: "KeyP".into(), down: false, caps_lock: None },
                InputEvent::Key { code: "ShiftLeft".into(), down: false, caps_lock: None },
                InputEvent::Key { code: "ControlLeft".into(), down: false, caps_lock: None },
            ]
        );
    }

    #[test]
    fn maps_named_and_character_keys() {
        assert_eq!(key_code("enter").as_deref(), Some("Enter"));
        assert_eq!(key_code("f5").as_deref(), Some("F5"));
        assert_eq!(key_code("a").as_deref(), Some("KeyA"));
        assert_eq!(key_code("7").as_deref(), Some("Digit7"));
        assert_eq!(key_code(",").as_deref(), Some("Comma"));
        assert!(parse_combo("p+ctrl").is_err());
        assert!(parse_combo("ctrl+nope").is_err());
    }

    #[test]
    fn parses_modifier_lists_and_hold_keys() {
        assert_eq!(
            parse_modifiers(&["ctrl".into(), "shift".into(), "ctrl".into()]).unwrap(),
            vec!["ControlLeft", "ShiftLeft"]
        );
        assert!(parse_modifiers(&["nope".into()]).is_err());
        assert_eq!(parse_hold_keys("shift").unwrap(), vec!["ShiftLeft"]);
        assert_eq!(parse_hold_keys("ctrl+shift").unwrap(), vec!["ControlLeft", "ShiftLeft"]);
        assert_eq!(parse_hold_keys("ctrl+a").unwrap(), vec!["ControlLeft", "KeyA"]);
        assert!(parse_hold_keys("").is_err());
        assert!(parse_hold_keys("ctrl+nope").is_err());
    }
}
