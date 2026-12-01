//! Single-key map — every binding is also shown on the action/toggle bars.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    Quit,
    NextDrive,
    PrevDrive,
    Check,
    Fix,
    RecoverDeleted,
    RecoverCarve,
    RecoverMftCarve,
    Stop,
    Pause,
    ToggleRescue,
    ToggleDeep,
    ToggleFrag,
    ToggleHints,
    TogglePartial,
    ToggleHash,
    ToggleDryRun,
    CycleBudget,
    SetOutput,
    ZoomGrid,
    Image,
    AutoRescue,
    ToggleLog,
    ViewManifest,
    ConfirmYes,
    Ignore,
}

pub fn map_key(code: crossterm::event::KeyCode) -> KeyAction {
    use crossterm::event::KeyCode;
    match code {
        KeyCode::Char('q') | KeyCode::Esc => KeyAction::Quit,
        KeyCode::Tab => KeyAction::NextDrive,
        KeyCode::Char('b') | KeyCode::BackTab => KeyAction::PrevDrive,
        KeyCode::Char('c') => KeyAction::Check,
        KeyCode::Char('i') => KeyAction::Fix,
        KeyCode::Char('d') => KeyAction::RecoverDeleted,
        KeyCode::Char('r') => KeyAction::RecoverCarve,
        KeyCode::Char('m') => KeyAction::RecoverMftCarve,
        KeyCode::Char('s') => KeyAction::Stop,
        KeyCode::Char('p') => KeyAction::Pause,
        KeyCode::Char('1') => KeyAction::ToggleRescue,
        KeyCode::Char('2') => KeyAction::ToggleDeep,
        KeyCode::Char('3') => KeyAction::ToggleFrag,
        KeyCode::Char('4') => KeyAction::ToggleHints,
        KeyCode::Char('5') => KeyAction::TogglePartial,
        KeyCode::Char('6') => KeyAction::CycleBudget,
        KeyCode::Char('7') => KeyAction::ToggleHash,
        KeyCode::Char('8') => KeyAction::ToggleDryRun,
        KeyCode::Char('o') => KeyAction::SetOutput,
        KeyCode::Char('z') => KeyAction::ZoomGrid,
        KeyCode::Char('g') => KeyAction::Image,
        KeyCode::Char('a') => KeyAction::AutoRescue,
        KeyCode::Char('l') => KeyAction::ToggleLog,
        KeyCode::Char('v') => KeyAction::ViewManifest,
        KeyCode::Char('y') => KeyAction::ConfirmYes,
        _ => KeyAction::Ignore,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyCode;

    #[test]
    fn core_bindings() {
        assert_eq!(map_key(KeyCode::Char('c')), KeyAction::Check);
        assert_eq!(map_key(KeyCode::Char('i')), KeyAction::Fix);
        assert_eq!(map_key(KeyCode::Char('d')), KeyAction::RecoverDeleted);
        assert_eq!(map_key(KeyCode::Char('r')), KeyAction::RecoverCarve);
        assert_eq!(map_key(KeyCode::Char('m')), KeyAction::RecoverMftCarve);
        assert_eq!(map_key(KeyCode::Tab), KeyAction::NextDrive);
        assert_eq!(map_key(KeyCode::Char('s')), KeyAction::Stop);
        assert_eq!(map_key(KeyCode::Char('g')), KeyAction::Image);
        assert_eq!(map_key(KeyCode::Char('a')), KeyAction::AutoRescue);
        assert_eq!(map_key(KeyCode::Char('z')), KeyAction::ZoomGrid);
        assert_eq!(map_key(KeyCode::Char('7')), KeyAction::ToggleHash);
        assert_eq!(map_key(KeyCode::Char('8')), KeyAction::ToggleDryRun);
        assert_eq!(map_key(KeyCode::Char('6')), KeyAction::CycleBudget);
    }
}
