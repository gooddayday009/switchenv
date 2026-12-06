use std::time::{Duration, Instant};

const MAX_UNDO_STEPS: usize = 200;
const COALESCE_WINDOW: Duration = Duration::from_millis(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditKind {
    Insert,
    Delete,
    Other,
}

/// Undo/redo history for a plain-text buffer (such as a `cpui` textarea).
#[derive(Debug, Clone)]
pub struct TextUndoHistory {
    undo_stack: Vec<String>,
    redo_stack: Vec<String>,
    current: String,
    last_edit_at: Option<Instant>,
    last_edit_kind: Option<EditKind>,
}

impl Default for TextUndoHistory {
    fn default() -> Self {
        Self::new(String::new())
    }
}

impl TextUndoHistory {
    pub fn new(initial: String) -> Self {
        Self {
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            current: initial,
            last_edit_at: None,
            last_edit_kind: None,
        }
    }

    pub fn current(&self) -> &str {
        &self.current
    }

    pub fn reset(&mut self, value: String) {
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.current = value;
        self.last_edit_at = None;
        self.last_edit_kind = None;
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    /// Record a new text state. Set `force_new_step` to `true` for discrete commands
    /// (like toggling comments) that should never coalesce with prior typing.
    pub fn record(&mut self, next: &str, force_new_step: bool) {
        self.record_at(next, force_new_step, Instant::now());
    }

    pub fn record_at(&mut self, next: &str, force_new_step: bool, now: Instant) {
        if next == self.current {
            return;
        }

        let kind = if force_new_step {
            EditKind::Other
        } else {
            classify_edit(&self.current, next)
        };

        let should_coalesce = !force_new_step
            && matches!(kind, EditKind::Insert | EditKind::Delete)
            && self.last_edit_kind == Some(kind)
            && self
                .last_edit_at
                .is_some_and(|t| now.saturating_duration_since(t) <= COALESCE_WINDOW)
            && !self.undo_stack.is_empty();

        if should_coalesce {
            self.current = next.to_string();
            self.last_edit_at = Some(now);
            self.redo_stack.clear();
            return;
        }

        let prev = std::mem::replace(&mut self.current, next.to_string());
        self.undo_stack.push(prev);
        if self.undo_stack.len() > MAX_UNDO_STEPS {
            let overflow = self.undo_stack.len() - MAX_UNDO_STEPS;
            self.undo_stack.drain(0..overflow);
        }
        self.redo_stack.clear();
        self.last_edit_at = Some(now);
        self.last_edit_kind = Some(kind);
    }

    pub fn undo(&mut self) -> Option<String> {
        let prev = self.undo_stack.pop()?;
        let cur = std::mem::replace(&mut self.current, prev.clone());
        self.redo_stack.push(cur);
        self.last_edit_at = None;
        self.last_edit_kind = None;
        Some(prev)
    }

    pub fn redo(&mut self) -> Option<String> {
        let next = self.redo_stack.pop()?;
        let cur = std::mem::replace(&mut self.current, next.clone());
        self.undo_stack.push(cur);
        self.last_edit_at = None;
        self.last_edit_kind = None;
        Some(next)
    }
}

fn classify_edit(prev: &str, next: &str) -> EditKind {
    // Line count changes (e.g., pressing Enter or deleting a newline) start a new undo step.
    if prev.matches('\n').count() != next.matches('\n').count()
        || prev.matches('\r').count() != next.matches('\r').count()
    {
        return EditKind::Other;
    }

    let prev_chars = prev.chars().count();
    let next_chars = next.chars().count();
    if next_chars == prev_chars + 1 {
        EditKind::Insert
    } else if prev_chars == next_chars + 1 {
        EditKind::Delete
    } else {
        EditKind::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undo_and_redo_basic_steps() {
        let mut h = TextUndoHistory::new("A=1".to_string());
        assert!(!h.can_undo());
        assert!(!h.can_redo());

        let t0 = Instant::now();
        h.record_at("A=1\nB=2", false, t0);
        assert!(h.can_undo());
        assert!(!h.can_redo());

        assert_eq!(h.undo().as_deref(), Some("A=1"));
        assert!(!h.can_undo());
        assert!(h.can_redo());

        assert_eq!(h.redo().as_deref(), Some("A=1\nB=2"));
        assert!(h.can_undo());
        assert!(!h.can_redo());
    }

    #[test]
    fn coalesces_rapid_typing_and_splits_on_pause_or_newline() {
        let mut h = TextUndoHistory::new(String::new());
        let t0 = Instant::now();

        h.record_at("A", false, t0);
        h.record_at("AB", false, t0 + Duration::from_millis(100));
        h.record_at("ABC", false, t0 + Duration::from_millis(200));

        // Pressing Enter starts a new step
        h.record_at("ABC\n", false, t0 + Duration::from_millis(250));
        // Pause > 600ms starts a new step
        h.record_at("ABC\nD", false, t0 + Duration::from_millis(1000));

        assert_eq!(h.undo().as_deref(), Some("ABC\n"));
        assert_eq!(h.undo().as_deref(), Some("ABC"));
        assert_eq!(h.undo().as_deref(), Some(""));
        assert_eq!(h.undo(), None);
    }

    #[test]
    fn new_edit_clears_redo_stack() {
        let mut h = TextUndoHistory::new("A=1".to_string());
        let t0 = Instant::now();

        h.record_at("A=2", true, t0);
        assert_eq!(h.undo().as_deref(), Some("A=1"));
        assert!(h.can_redo());

        h.record_at("A=3", true, t0 + Duration::from_secs(1));
        assert!(!h.can_redo());
        assert_eq!(h.undo().as_deref(), Some("A=1"));
    }

    #[test]
    fn force_new_step_never_coalesces() {
        let mut h = TextUndoHistory::new("A=1".to_string());
        let t0 = Instant::now();

        h.record_at("A=12", false, t0);
        h.record_at("# A=12", true, t0 + Duration::from_millis(50));

        assert_eq!(h.undo().as_deref(), Some("A=12"));
        assert_eq!(h.undo().as_deref(), Some("A=1"));
    }

    #[test]
    fn reset_clears_history() {
        let mut h = TextUndoHistory::new("A=1".to_string());
        h.record("A=2", true);
        assert!(h.can_undo());

        h.reset("A=1".to_string());
        assert!(!h.can_undo());
        assert!(!h.can_redo());
        assert_eq!(h.current(), "A=1");
    }
}
