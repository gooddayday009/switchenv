pub mod icon;
mod undo;
mod views;

use undo::TextUndoHistory;

use crate::core::engine::SwitchPlan;
use crate::core::model::{
    AppSettings, AppearanceSetting, AppliedState, BackupPayload, CloseBehavior, ConflictItem,
    EnvScope, HistoryActionKind, HistoryEntry, PendingRecovery, Profile, RegType, VarAction,
};
use crate::core::parser::{
    parse_path_text, parse_profile_text_with_path, remove_key_from_text, serialize_actions,
    sync_path_into_text, toggle_comment_lines, upsert_action_in_text, validate_var_key,
    ParseErrorKind,
};
use crate::core::path::PathPreview;
use crate::core::transfer::{parse_import_content, serialize_export, ExportFormat};
use crate::i18n::{is_en, set_language, tr};
use crate::platform::windows::{
    hide_main_window, relaunch_as_admin, restore_main_window, WindowsTray,
};
use crate::platform::{TrayEvent, TrayProfileItem, TrayStateSnapshot};
use crate::worker::{
    EnvViewsSnapshot, RestorePreviewData, WorkerCommand, WorkerEvent, WorkerHandle,
};
use cpui::{
    App, Appearance, Color, FontSpec, IconName, Key, Options, Rect, Shortcut, Theme, Ui, Window,
};
use std::collections::HashMap;
use std::sync::mpsc::Receiver;
use std::sync::Arc;

pub const MAIN_WINDOW_TITLE: &str = "SwitchEnv";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceView {
    ProfileEditor,
    PathEditor,
    DiffReview,
    ConflictResolution,
    CurrentEnv,
    History,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorMode {
    Table,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathEditMode {
    List,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvTabMode {
    Effective,
    System,
    User,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarOp {
    Set,
    Unset,
}

pub struct VarFormState {
    pub open: bool,
    pub editing_original_key: Option<String>,
    pub key: String,
    pub op: VarOp,
    pub value: String,
    pub error: Option<String>,
    pub show_path_link: bool,
}

impl Default for VarFormState {
    fn default() -> Self {
        Self {
            open: false,
            editing_original_key: None,
            key: String::new(),
            op: VarOp::Set,
            value: String::new(),
            error: None,
            show_path_link: false,
        }
    }
}

pub struct DirectEnvFormState {
    pub open: bool,
    pub scope: EnvScope,
    pub original_key: Option<String>,
    pub key: String,
    pub value: String,
    pub reg_type: RegType,
    pub error: Option<String>,
}

impl Default for DirectEnvFormState {
    fn default() -> Self {
        Self {
            open: false,
            scope: EnvScope::System,
            original_key: None,
            key: String::new(),
            value: String::new(),
            reg_type: RegType::Sz,
            error: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportTargetMode {
    MergeCurrent,
    CreateNew,
}

pub struct SelectableActionItem {
    pub selected: bool,
    pub action: VarAction,
}

pub struct ExportDialogState {
    pub source_name: String,
    pub format: ExportFormat,
    pub items: Vec<SelectableActionItem>,
    pub path_entries: Vec<String>,
    pub include_path: bool,
    pub error: Option<String>,
}

impl Default for ExportDialogState {
    fn default() -> Self {
        Self {
            source_name: String::new(),
            format: ExportFormat::Env,
            items: Vec::new(),
            path_entries: Vec::new(),
            include_path: false,
            error: None,
        }
    }
}

pub struct ImportDialogState {
    pub file_label: String,
    pub target_mode: ImportTargetMode,
    pub new_profile_name: String,
    pub items: Vec<SelectableActionItem>,
    pub path_entries: Vec<String>,
    pub include_path: bool,
    pub error: Option<String>,
}

impl Default for ImportDialogState {
    fn default() -> Self {
        Self {
            file_label: String::new(),
            target_mode: ImportTargetMode::MergeCurrent,
            new_profile_name: String::new(),
            items: Vec::new(),
            path_entries: Vec::new(),
            include_path: false,
            error: None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ValueDetailOrigin {
    EffectiveReadOnly,
    DirectEnv { scope: EnvScope, reg_type: RegType },
    ProfileVar,
}

#[derive(Debug, Clone)]
pub struct ValueDetailState {
    pub key: String,
    pub value: String,
    pub origin: ValueDetailOrigin,
}

#[derive(Debug, Clone)]
pub struct BackupInspectState {
    pub title: String,
    pub payload: BackupPayload,
}

pub struct PendingDiffState {
    pub plan: SwitchPlan,
    pub kind: HistoryActionKind,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub enum UpdateCheckState {
    Idle,
    Checking,
    Loaded(crate::platform::windows::LatestReleaseInfo),
    Failed(String),
}

pub struct SwitchEnvApp {
    pub worker: WorkerHandle,
    pub tray: Option<Arc<WindowsTray>>,
    pub tray_rx: Receiver<TrayEvent>,
    pub waker_registered: bool,
    pub should_quit: bool,

    // Core persisted/live state synced from worker
    pub profiles: Vec<Profile>,
    pub applied: Option<AppliedState>,
    pub conflicts: Vec<ConflictItem>,
    pub pending_recovery: Option<PendingRecovery>,
    pub history: Vec<HistoryEntry>,
    pub settings: AppSettings,
    pub read_only_error: Option<String>,
    pub tray_init_warning: Option<String>,

    // Navigation & feedback
    pub view: WorkspaceView,
    pub selected_profile_id: Option<String>,
    pub status_notice: Option<String>,
    pub broadcast_warning: Option<String>,
    pub error_banner: Option<String>,
    pub sidebar_error: Option<String>,

    // Sidebar forms
    pub new_profile_open: bool,
    pub new_profile_name: String,
    pub new_profile_note: String,
    pub new_profile_error: Option<String>,
    pub renaming_profile_id: Option<String>,
    pub rename_name: String,

    // Profile Editor state (per-profile unsaved drafts like prototype)
    pub editor_mode: EditorMode,
    pub drafts: HashMap<String, String>,
    pub text_histories: HashMap<String, TextUndoHistory>,
    pub text_draft: String,
    pub text_error: Option<String>,
    pub text_status: Option<String>,
    pub var_form: VarFormState,
    pub selected_var_row: Option<usize>,

    // Dedicated Path Editor state
    pub path_mode: PathEditMode,
    pub path_draft: Vec<String>,
    pub path_text_draft: String,
    pub path_text_history: TextUndoHistory,
    pub path_input: String,
    pub path_preview: Option<PathPreview>,

    // Diff review
    pub pending_diff: Option<PendingDiffState>,

    // Current Applied Env view
    pub env_tab: EnvTabMode,
    pub env_search: String,
    pub env_views: Option<EnvViewsSnapshot>,
    pub direct_env_form: DirectEnvFormState,

    // Dialog triggers & state
    pub open_notes_dialog: bool,
    pub open_settings_dialog: bool,
    pub open_restore_dialog: bool,
    pub open_export_dialog: bool,
    pub open_import_dialog: bool,
    pub open_value_detail_dialog: bool,
    pub open_backup_view_dialog: bool,
    pub open_var_form_dialog: bool,
    pub open_direct_env_dialog: bool,
    pub open_about_dialog: bool,
    pub update_state: UpdateCheckState,
    pub restore_preview: Option<RestorePreviewData>,
    pub value_detail: Option<ValueDetailState>,
    pub backup_inspect: Option<BackupInspectState>,
    pub export_state: ExportDialogState,
    pub import_state: ImportDialogState,
    pub applied_appearance: Option<AppearanceSetting>,
    pub sidebar_width: f32,
}

impl SwitchEnvApp {
    pub fn new(
        worker: WorkerHandle,
        tray: Option<Arc<WindowsTray>>,
        tray_rx: Receiver<TrayEvent>,
        tray_init_warning: Option<String>,
    ) -> Self {
        worker.send(WorkerCommand::Initialize);
        Self {
            worker,
            tray,
            tray_rx,
            waker_registered: false,
            should_quit: false,
            profiles: Vec::new(),
            applied: None,
            conflicts: Vec::new(),
            pending_recovery: None,
            history: Vec::new(),
            settings: AppSettings::default(),
            read_only_error: None,
            tray_init_warning,
            view: WorkspaceView::ProfileEditor,
            selected_profile_id: None,
            status_notice: None,
            broadcast_warning: None,
            error_banner: None,
            sidebar_error: None,
            new_profile_open: false,
            new_profile_name: String::new(),
            new_profile_note: String::new(),
            new_profile_error: None,
            renaming_profile_id: None,
            rename_name: String::new(),
            editor_mode: EditorMode::Table,
            drafts: HashMap::new(),
            text_histories: HashMap::new(),
            text_draft: String::new(),
            text_error: None,
            text_status: None,
            var_form: VarFormState::default(),
            selected_var_row: None,
            path_mode: PathEditMode::List,
            path_draft: Vec::new(),
            path_text_draft: String::new(),
            path_text_history: TextUndoHistory::default(),
            path_input: String::new(),
            path_preview: None,
            pending_diff: None,
            env_tab: EnvTabMode::Effective,
            env_search: String::new(),
            env_views: None,
            direct_env_form: DirectEnvFormState::default(),
            open_notes_dialog: false,
            open_settings_dialog: false,
            open_restore_dialog: false,
            open_export_dialog: false,
            open_import_dialog: false,
            open_value_detail_dialog: false,
            open_backup_view_dialog: false,
            open_var_form_dialog: false,
            open_direct_env_dialog: false,
            open_about_dialog: false,
            update_state: UpdateCheckState::Idle,
            restore_preview: None,
            value_detail: None,
            backup_inspect: None,
            export_state: ExportDialogState::default(),
            import_state: ImportDialogState::default(),
            applied_appearance: None,
            sidebar_width: 232.0,
        }
    }

    pub fn selected_profile(&self) -> Option<&Profile> {
        let id = self.selected_profile_id.as_deref()?;
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn is_selected_dirty(&self) -> bool {
        self.selected_profile_id
            .as_deref()
            .is_some_and(|id| self.drafts.contains_key(id))
    }

    pub fn select_profile(&mut self, id: String) {
        self.selected_profile_id = Some(id.clone());
        self.view = WorkspaceView::ProfileEditor;
        self.var_form = VarFormState::default();
        self.selected_var_row = None;
        self.text_error = None;
        self.text_status = None;
        self.error_banner = None;
        self.sidebar_error = None;
        if let Some(draft) = self.drafts.get(&id).cloned() {
            self.text_draft = draft;
            self.text_histories
                .entry(id)
                .or_insert_with(|| TextUndoHistory::new(self.text_draft.clone()));
        } else if let Some(p) = self.selected_profile().cloned() {
            self.text_draft = p.raw_text.clone();
            let hist = self
                .text_histories
                .entry(id)
                .or_insert_with(|| TextUndoHistory::new(p.raw_text.clone()));
            if hist.current() != p.raw_text {
                hist.reset(p.raw_text);
            }
        }
    }

    pub fn reset_text_history_for(&mut self, profile_id: &str, value: &str) {
        self.text_histories
            .insert(profile_id.to_string(), TextUndoHistory::new(value.to_string()));
    }

    pub fn record_text_edit(&mut self, force_new_step: bool) {
        if let Some(id) = self.selected_profile_id.clone() {
            let initial = self
                .selected_profile()
                .map(|p| p.raw_text.clone())
                .unwrap_or_default();
            let hist = self
                .text_histories
                .entry(id)
                .or_insert_with(|| TextUndoHistory::new(initial));
            hist.record(&self.text_draft, force_new_step);
        }
        self.track_text_draft();
    }

    pub fn can_undo_text_draft(&self) -> bool {
        self.selected_profile_id
            .as_deref()
            .and_then(|id| self.text_histories.get(id))
            .is_some_and(TextUndoHistory::can_undo)
    }

    pub fn can_redo_text_draft(&self) -> bool {
        self.selected_profile_id
            .as_deref()
            .and_then(|id| self.text_histories.get(id))
            .is_some_and(TextUndoHistory::can_redo)
    }

    pub fn undo_text_draft(&mut self) {
        let Some(id) = self.selected_profile_id.clone() else {
            return;
        };
        if let Some(prev) = self.text_histories.get_mut(&id).and_then(TextUndoHistory::undo) {
            self.text_draft = prev;
            self.track_text_draft();
        }
    }

    pub fn redo_text_draft(&mut self) {
        let Some(id) = self.selected_profile_id.clone() else {
            return;
        };
        if let Some(next) = self.text_histories.get_mut(&id).and_then(TextUndoHistory::redo) {
            self.text_draft = next;
            self.track_text_draft();
        }
    }

    pub fn track_text_draft(&mut self) {
        let Some(p) = self.selected_profile().cloned() else {
            return;
        };
        if self.text_draft == p.raw_text {
            self.drafts.remove(&p.id);
        } else {
            self.drafts.insert(p.id, self.text_draft.clone());
        }
        self.text_error = None;
        self.text_status = None;
    }

    pub fn discard_selected_draft(&mut self) {
        if let Some(p) = self.selected_profile().cloned() {
            self.drafts.remove(&p.id);
            self.text_draft = p.raw_text.clone();
            self.reset_text_history_for(&p.id, &p.raw_text);
            self.text_error = None;
            self.text_status = None;
        }
    }

    pub fn open_path_editor(&mut self) {
        if let Some(p) = self.selected_profile().cloned() {
            self.path_draft = p.path_entries.clone();
            self.path_text_draft = p.path_entries.join("\n");
            self.path_text_history.reset(self.path_text_draft.clone());
            self.path_input.clear();
            self.view = WorkspaceView::PathEditor;
            self.worker.send(WorkerCommand::EvaluatePathPreview {
                entries: self.path_draft.clone(),
            });
        }
    }

    pub fn sync_tray(&self) {
        let Some(ref tray) = self.tray else {
            return;
        };
        let status_text = if !self.conflicts.is_empty() {
            tr("存在外部冲突", "External conflict detected").to_string()
        } else if let Some(ref a) = self.applied {
            if is_en() {
                format!("Active: {}", a.profile_name)
            } else {
                format!("当前生效：{}", a.profile_name)
            }
        } else {
            tr("当前未启用方案", "No active profile").to_string()
        };
        let active_id = self.applied.as_ref().map(|a| a.profile_id.as_str());
        let profiles = self
            .profiles
            .iter()
            .map(|p| TrayProfileItem {
                id: p.id.clone(),
                name: p.name.clone(),
                is_active: active_id == Some(p.id.as_str()),
            })
            .collect();
        tray.update_state(TrayStateSnapshot {
            status_text,
            profiles,
            has_active: self.applied.is_some(),
        });
    }

    fn drain_events(&mut self, ui: &mut Ui<'_>) {
        while let Ok(ev) = self.tray_rx.try_recv() {
            match ev {
                TrayEvent::OpenWindow => {
                    restore_main_window(MAIN_WINDOW_TITLE);
                    ui.focus_window();
                    self.worker.send(WorkerCommand::RefreshStatus);
                }
                TrayEvent::SwitchProfile(id) => {
                    self.worker.send(WorkerCommand::PreviewOrSwitchProfile {
                        profile_id: id,
                        allow_quick_switch: true,
                        from_tray: true,
                    });
                }
                TrayEvent::Deactivate => {
                    self.worker.send(WorkerCommand::DeactivateActive {
                        allow_quick_switch: true,
                        from_tray: true,
                    });
                }
                TrayEvent::ExitApp => {
                    self.should_quit = true;
                    if let Some(ref tray) = self.tray {
                        tray.shutdown();
                    }
                    ui.quit();
                }
            }
        }

        while let Ok(ev) = self.worker.rx.try_recv() {
            match ev {
                WorkerEvent::StateUpdated {
                    snapshot,
                    notice,
                    broadcast_warning,
                    select_profile_id,
                } => {
                    self.profiles = snapshot.profiles;
                    self.applied = snapshot.applied;
                    self.conflicts = snapshot.conflicts;
                    self.pending_recovery = snapshot.pending_recovery;
                    self.history = snapshot.history;
                    if let Some(lang) = snapshot.settings.language {
                        set_language(lang);
                    }
                    self.settings = snapshot.settings;
                    self.read_only_error = snapshot.read_only_error;
                    if let Some(n) = notice {
                        self.status_notice = Some(n);
                    }
                    self.broadcast_warning = broadcast_warning;
                    self.error_banner = None;
                    self.pending_diff = None;

                    if let Some(pid) = select_profile_id {
                        self.drafts.remove(&pid);
                        self.text_histories.remove(&pid);
                        self.select_profile(pid);
                        self.text_status = Some(tr("方案已保存", "Profile saved").to_string());
                    } else if self.selected_profile_id.is_none()
                        || !self
                            .profiles
                            .iter()
                            .any(|p| Some(p.id.as_str()) == self.selected_profile_id.as_deref())
                    {
                        if let Some(first) = self.profiles.first() {
                            self.select_profile(first.id.clone());
                        } else {
                            self.selected_profile_id = None;
                        }
                    } else if !self.is_selected_dirty() {
                        if let Some(p) = self.selected_profile().cloned() {
                            if self.text_draft != p.raw_text {
                                self.text_draft = p.raw_text.clone();
                                self.reset_text_history_for(&p.id, &p.raw_text);
                            }
                        }
                    }

                    if self.view == WorkspaceView::DiffReview
                        || self.view == WorkspaceView::ConflictResolution
                    {
                        self.view = WorkspaceView::ProfileEditor;
                    }
                    self.sync_tray();
                }
                WorkerEvent::PlanReady {
                    plan,
                    kind,
                    summary,
                    open_window,
                } => {
                    if open_window {
                        restore_main_window(MAIN_WINDOW_TITLE);
                        ui.focus_window();
                    }
                    self.pending_diff = Some(PendingDiffState {
                        plan: *plan,
                        kind,
                        summary,
                    });
                    self.view = WorkspaceView::DiffReview;
                    self.error_banner = None;
                }
                WorkerEvent::ConflictsDetected {
                    conflicts,
                    open_window,
                } => {
                    if open_window {
                        restore_main_window(MAIN_WINDOW_TITLE);
                        ui.focus_window();
                    }
                    self.conflicts = conflicts;
                    self.view = WorkspaceView::ConflictResolution;
                    self.sync_tray();
                }
                WorkerEvent::PathPreviewReady { preview } => {
                    self.path_preview = Some(preview);
                }
                WorkerEvent::EnvViewsLoaded { views } => {
                    self.env_views = Some(views);
                }
                WorkerEvent::RestorePreviewReady { data } => {
                    self.restore_preview = Some(data);
                    self.open_restore_dialog = true;
                }
                WorkerEvent::BackupContentLoaded { title, payload } => {
                    self.backup_inspect = Some(BackupInspectState { title, payload });
                    self.open_backup_view_dialog = true;
                }
                WorkerEvent::UpdateCheckResult(res) => match res {
                    Ok(info) => self.update_state = UpdateCheckState::Loaded(info),
                    Err(err) => self.update_state = UpdateCheckState::Failed(err),
                },
                WorkerEvent::Error {
                    message,
                    open_window,
                } => {
                    if open_window {
                        restore_main_window(MAIN_WINDOW_TITLE);
                        ui.focus_window();
                    }
                    if self.view == WorkspaceView::ProfileEditor
                        && self.editor_mode == EditorMode::Text
                    {
                        self.text_error = Some(message);
                    } else {
                        self.error_banner = Some(message);
                    }
                }
            }
        }
    }

    pub fn apply_var_form_save(&mut self) {
        let key = self.var_form.key.trim().to_string();
        let Some(profile) = self.selected_profile().cloned() else {
            return;
        };

        // Special handling for PATH matching prototype lines 2918-2931
        if key.eq_ignore_ascii_case("PATH") {
            if self.var_form.op == VarOp::Unset {
                self.var_form.error = Some(
                    tr(
                        "不能移除整个用户 Path。如需清除前置目录，请在 Path 编辑器中移除。",
                        "Cannot unset the entire user Path. Remove prepend entries in the Path editor instead.",
                    )
                    .to_string(),
                );
                self.var_form.show_path_link = true;
                return;
            }
            let entries: Vec<String> = self
                .var_form
                .value
                .split([';', '\n', '\r'])
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            if entries.is_empty() {
                self.var_form.error = Some(
                    tr(
                        "请输入至少一个本地目录路径，多个目录以分号 ; 分隔。",
                        "Enter at least one local directory path, separated by semicolons `;`.",
                    )
                    .to_string(),
                );
                self.var_form.show_path_link = true;
                return;
            }
            let next_text = sync_path_into_text(&profile.raw_text, &entries);
            self.var_form = VarFormState::default();
            self.drafts.remove(&profile.id);
            self.text_draft = next_text.clone();
            self.reset_text_history_for(&profile.id, &next_text);
            self.worker.send(WorkerCommand::SaveProfileContent {
                profile_id: profile.id,
                raw_text: next_text,
                path_entries: entries,
            });
            return;
        }

        if let Err((kind, msg)) = validate_var_key(&key) {
            self.var_form.error = Some(msg);
            self.var_form.show_path_link = kind == ParseErrorKind::ReservedPathKey;
            return;
        }

        let action = match self.var_form.op {
            VarOp::Set => {
                if self.var_form.value.is_empty() || self.var_form.value.contains('\0') {
                    self.var_form.error = Some(
                        tr(
                            "变量值不能为空，且不能包含 NUL 字符。",
                            "Value cannot be empty or contain NUL characters.",
                        )
                        .to_string(),
                    );
                    self.var_form.show_path_link = false;
                    return;
                }
                let val_len = self.var_form.value.chars().count();
                if val_len > crate::core::path::MAX_ENV_VALUE_LEN {
                    self.var_form.error = Some(if is_en() {
                        format!(
                            "Value cannot exceed 8,191 characters (currently {}).",
                            val_len
                        )
                    } else {
                        format!(
                            "变量值不能超过 8,191 字符（当前 {} 字符）。",
                            val_len
                        )
                    });
                    self.var_form.show_path_link = false;
                    return;
                }
                VarAction::Set {
                    key,
                    value: self.var_form.value.clone(),
                }
            }
            VarOp::Unset => VarAction::Unset { key },
        };

        let new_text = upsert_action_in_text(
            &profile.raw_text,
            self.var_form.editing_original_key.as_deref(),
            &action,
        );
        self.var_form = VarFormState::default();
        self.drafts.remove(&profile.id);
        self.text_draft = new_text.clone();
        self.reset_text_history_for(&profile.id, &new_text);
        self.worker.send(WorkerCommand::SaveProfileContent {
            profile_id: profile.id,
            raw_text: new_text,
            path_entries: profile.path_entries,
        });
    }

    pub fn apply_var_form_delete(&mut self) {
        let Some(orig_key) = self.var_form.editing_original_key.clone() else {
            return;
        };
        let Some(profile) = self.selected_profile().cloned() else {
            return;
        };
        let new_text = remove_key_from_text(&profile.raw_text, &orig_key);
        self.var_form = VarFormState::default();
        self.drafts.remove(&profile.id);
        self.text_draft = new_text.clone();
        self.reset_text_history_for(&profile.id, &new_text);
        self.worker.send(WorkerCommand::SaveProfileContent {
            profile_id: profile.id,
            raw_text: new_text,
            path_entries: profile.path_entries,
        });
    }

    pub fn save_text_draft(&mut self) {
        match parse_profile_text_with_path(&self.text_draft) {
            Ok(parsed) => {
                self.text_error = None;
                if let Some(profile) = self.selected_profile().cloned() {
                    self.worker.send(WorkerCommand::SaveProfileContent {
                        profile_id: profile.id,
                        raw_text: self.text_draft.clone(),
                        path_entries: parsed.path_entries,
                    });
                }
            }
            Err(errs) => {
                let msg = errs
                    .into_iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("\n");
                self.text_error = Some(msg);
            }
        }
    }

    pub fn toggle_text_comments(&mut self) {
        let line_count = self.text_draft.lines().count().max(1);
        self.text_draft = toggle_comment_lines(&self.text_draft, 0, line_count - 1);
        self.record_text_edit(true);
    }

    pub fn toggle_path_text_comments(&mut self) {
        let line_count = self.path_text_draft.lines().count().max(1);
        self.path_text_draft = toggle_comment_lines(&self.path_text_draft, 0, line_count - 1);
        self.record_path_text_edit(true);
    }

    pub fn record_path_text_edit(&mut self, force_new_step: bool) {
        self.path_text_history
            .record(&self.path_text_draft, force_new_step);
        self.sync_path_text_to_list();
    }

    pub fn can_undo_path_text(&self) -> bool {
        self.path_text_history.can_undo()
    }

    pub fn can_redo_path_text(&self) -> bool {
        self.path_text_history.can_redo()
    }

    pub fn undo_path_text_draft(&mut self) {
        if let Some(prev) = self.path_text_history.undo() {
            self.path_text_draft = prev;
            self.sync_path_text_to_list();
        }
    }

    pub fn redo_path_text_draft(&mut self) {
        if let Some(next) = self.path_text_history.redo() {
            self.path_text_draft = next;
            self.sync_path_text_to_list();
        }
    }

    pub fn sync_path_text_to_list(&mut self) {
        self.path_draft = parse_path_text(&self.path_text_draft);
        self.worker.send(WorkerCommand::EvaluatePathPreview {
            entries: self.path_draft.clone(),
        });
    }

    pub fn apply_direct_env_save(&mut self) {
        let key = self.direct_env_form.key.trim().to_string();
        if key.is_empty() {
            self.direct_env_form.error =
                Some(tr("变量名不能为空。", "Variable name cannot be empty.").to_string());
            return;
        }
        let bytes = key.as_bytes();
        let valid_key = (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
        if !valid_key {
            self.direct_env_form.error = Some(
                tr(
                    "变量名只能包含字母、数字和下划线，且不能以数字开头。",
                    "Variable name may only contain letters, digits, and underscores, and cannot start with a digit.",
                )
                .to_string(),
            );
            return;
        }
        if self.direct_env_form.value.contains('\0') {
            self.direct_env_form.error = Some(
                tr(
                    "变量值不能包含 NUL 字符。",
                    "Value cannot contain NUL characters.",
                )
                .to_string(),
            );
            return;
        }
        let value = if key.eq_ignore_ascii_case("PATH") && self.direct_env_form.value.contains('\n')
        {
            self.direct_env_form
                .value
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join(";")
        } else {
            self.direct_env_form.value.clone()
        };

        let val_len = value.chars().count();
        if val_len > crate::core::path::MAX_ENV_VALUE_LEN {
            self.direct_env_form.error = Some(if is_en() {
                format!(
                    "Value cannot exceed 8,191 characters (currently {}).",
                    val_len
                )
            } else {
                format!(
                    "变量值不能超过 8,191 字符（当前 {} 字符）。",
                    val_len
                )
            });
            return;
        }

        let scope = self.direct_env_form.scope;
        let original_key = self.direct_env_form.original_key.clone();
        let reg_type = self.direct_env_form.reg_type;
        self.direct_env_form = DirectEnvFormState::default();
        self.worker.send(WorkerCommand::DirectSetEnvVar {
            scope,
            original_key,
            key,
            value,
            reg_type,
        });
    }

    pub fn apply_direct_env_delete(&mut self) {
        let Some(key) = self.direct_env_form.original_key.clone() else {
            return;
        };
        let scope = self.direct_env_form.scope;
        self.direct_env_form = DirectEnvFormState::default();
        self.worker
            .send(WorkerCommand::DirectDeleteEnvVar { scope, key });
    }

    pub fn trigger_relaunch_as_admin(&mut self, ui: &mut Ui<'_>) {
        match relaunch_as_admin() {
            Ok(()) => {
                self.should_quit = true;
                if let Some(ref tray) = self.tray {
                    tray.shutdown();
                }
                ui.quit();
            }
            Err(e) => {
                self.error_banner = Some(e);
            }
        }
    }

    pub fn open_export_for_selected_profile(&mut self) {
        let Some(p) = self.selected_profile().cloned() else {
            return;
        };
        let actions = parse_profile_text_with_path(&p.raw_text)
            .map(|r| r.actions)
            .unwrap_or_default();
        self.export_state = ExportDialogState {
            source_name: p.name,
            format: ExportFormat::Env,
            items: actions
                .into_iter()
                .map(|action| SelectableActionItem {
                    selected: true,
                    action,
                })
                .collect(),
            include_path: !p.path_entries.is_empty(),
            path_entries: p.path_entries,
            error: None,
        };
        self.open_export_dialog = true;
    }

    pub fn open_export_for_env_rows(&mut self, source_name: &str, rows: &[crate::core::model::EnvDisplayRow]) {
        let mut items = Vec::new();
        let mut path_entries = Vec::new();
        for r in rows {
            if r.key.eq_ignore_ascii_case("PATH") {
                path_entries = crate::core::path::split_path_raw(&r.value)
                    .into_iter()
                    .filter(|s| !s.trim().is_empty())
                    .collect();
            } else if !r.value.is_empty() {
                items.push(SelectableActionItem {
                    selected: true,
                    action: VarAction::Set {
                        key: r.key.clone(),
                        value: r.value.clone(),
                    },
                });
            }
        }
        self.export_state = ExportDialogState {
            source_name: source_name.to_string(),
            format: ExportFormat::Env,
            items,
            include_path: !path_entries.is_empty(),
            path_entries,
            error: None,
        };
        self.open_export_dialog = true;
    }

    pub fn write_export_to_path(&mut self, dest: &std::path::Path) {
        let selected_actions: Vec<VarAction> = self
            .export_state
            .items
            .iter()
            .filter(|i| i.selected)
            .map(|i| i.action.clone())
            .collect();
        let selected_paths = if self.export_state.include_path {
            self.export_state.path_entries.clone()
        } else {
            Vec::new()
        };
        let format = if dest
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            ExportFormat::Json
        } else {
            self.export_state.format
        };

        match serialize_export(
            &self.export_state.source_name,
            &selected_actions,
            &selected_paths,
            format,
        )
        .and_then(|content| {
            std::fs::write(dest, content).map_err(|e| {
                if is_en() {
                    format!("Failed to write export file: {}", e)
                } else {
                    format!("写入导出文件失败：{}", e)
                }
            })
        }) {
            Ok(()) => {
                let count = selected_actions.len() + usize::from(!selected_paths.is_empty());
                self.status_notice = Some(if is_en() {
                    format!("Exported {} item(s) to {}", count, dest.display())
                } else {
                    format!("已导出 {} 项配置到 {}", count, dest.display())
                });
                self.export_state.error = None;
            }
            Err(e) => {
                self.error_banner = Some(e);
            }
        }
    }

    pub fn load_import_from_path(&mut self, path: &std::path::Path) {
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => {
                self.error_banner = Some(if is_en() {
                    format!("Failed to read import file: {}", e)
                } else {
                    format!("读取导入文件失败：{}", e)
                });
                return;
            }
        };
        let fname = path.file_name().and_then(|s| s.to_str());
        match parse_import_content(&content, fname) {
            Ok(parsed) => {
                let default_mode = if self.selected_profile().is_some() {
                    ImportTargetMode::MergeCurrent
                } else {
                    ImportTargetMode::CreateNew
                };
                self.import_state = ImportDialogState {
                    file_label: fname.unwrap_or(tr("配置文件", "Config File")).to_string(),
                    target_mode: default_mode,
                    new_profile_name: parsed
                        .suggested_name
                        .unwrap_or_else(|| tr("导入方案", "Imported Profile").to_string()),
                    items: parsed
                        .actions
                        .into_iter()
                        .map(|action| SelectableActionItem {
                            selected: true,
                            action,
                        })
                        .collect(),
                    include_path: !parsed.path_entries.is_empty(),
                    path_entries: parsed.path_entries,
                    error: None,
                };
                self.open_import_dialog = true;
            }
            Err(e) => {
                self.error_banner = Some(if is_en() {
                    format!("Failed to parse import file: {}", e)
                } else {
                    format!("解析导入文件失败：{}", e)
                });
            }
        }
    }

    pub fn commit_import(&mut self) -> bool {
        let selected_actions: Vec<VarAction> = self
            .import_state
            .items
            .iter()
            .filter(|i| i.selected)
            .map(|i| i.action.clone())
            .collect();
        let selected_paths = if self.import_state.include_path {
            self.import_state.path_entries.clone()
        } else {
            Vec::new()
        };
        if selected_actions.is_empty() && selected_paths.is_empty() {
            self.import_state.error = Some(
                tr(
                    "请至少勾选一项要导入的变量或 Path。",
                    "Select at least one variable or Path entry to import.",
                )
                .to_string(),
            );
            return false;
        }

        match self.import_state.target_mode {
            ImportTargetMode::MergeCurrent => {
                let Some(profile) = self.selected_profile().cloned() else {
                    self.import_state.error = Some(
                        tr("当前未选中目标方案。", "No target profile selected.").to_string(),
                    );
                    return false;
                };
                let mut next_text = profile.raw_text.clone();
                for act in &selected_actions {
                    next_text = upsert_action_in_text(&next_text, None, act);
                }
                let mut next_paths = profile.path_entries.clone();
                if !selected_paths.is_empty() {
                    for p in selected_paths {
                        if !next_paths.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                            next_paths.push(p);
                        }
                    }
                    next_text = sync_path_into_text(&next_text, &next_paths);
                }
                self.drafts.remove(&profile.id);
                self.text_draft = next_text.clone();
                self.reset_text_history_for(&profile.id, &next_text);
                self.worker.send(WorkerCommand::SaveProfileContent {
                    profile_id: profile.id,
                    raw_text: next_text,
                    path_entries: next_paths,
                });
                true
            }
            ImportTargetMode::CreateNew => {
                let name = self.import_state.new_profile_name.trim().to_string();
                if name.is_empty() {
                    self.import_state.error = Some(
                        tr("请输入新方案名称。", "Enter a name for the new profile.").to_string(),
                    );
                    return false;
                }
                if self
                    .profiles
                    .iter()
                    .any(|p| p.name.eq_ignore_ascii_case(&name))
                {
                    self.import_state.error = Some(
                        tr(
                            "方案名称已存在，请修改名称。",
                            "A profile with this name already exists.",
                        )
                        .to_string(),
                    );
                    return false;
                }
                let mut raw_text = serialize_actions(&selected_actions);
                if !selected_paths.is_empty() {
                    raw_text = sync_path_into_text(&raw_text, &selected_paths);
                }
                let note = if is_en() {
                    format!("Imported from {}", self.import_state.file_label)
                } else {
                    format!("从 {} 导入", self.import_state.file_label)
                };
                self.worker.send(WorkerCommand::CreateProfileWithContent {
                    name,
                    note,
                    raw_text,
                    path_entries: selected_paths,
                });
                true
            }
        }
    }

    pub fn save_path_draft(&mut self) {
        if self.path_mode == PathEditMode::Text {
            self.path_draft = parse_path_text(&self.path_text_draft);
        }
        if self
            .path_preview
            .as_ref()
            .is_some_and(|p| p.has_blocking_errors)
        {
            return;
        }
        if let Some(profile) = self.selected_profile().cloned() {
            let next_text = sync_path_into_text(&profile.raw_text, &self.path_draft);
            self.drafts.remove(&profile.id);
            self.text_draft = next_text.clone();
            self.reset_text_history_for(&profile.id, &next_text);
            self.worker.send(WorkerCommand::SaveProfileContent {
                profile_id: profile.id,
                raw_text: next_text,
                path_entries: self.path_draft.clone(),
            });
            self.view = WorkspaceView::ProfileEditor;
        }
    }
}

/// Draw a small colored circular dot (matching prototype `.se-state-dot` and `.se-status-dot`).
pub fn paint_dot(ui: &mut Ui<'_>, size: f32, color: Color) {
    ui.canvas(size, size).paint(move |p| {
        let (w, h) = p.size();
        p.rounded(Rect::new(0.0, 0.0, w, h), w / 2.0, color);
    });
}

impl App for SwitchEnvApp {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        if !self.waker_registered {
            let waker = ui.waker();
            self.worker.set_waker(waker.clone());
            if let Some(ref tray) = self.tray {
                tray.set_waker(waker);
            }
            self.waker_registered = true;
        }

        self.drain_events(ui);

        // Apply appearance setting dynamically
        if self.applied_appearance != Some(self.settings.appearance) {
            let ap = match self.settings.appearance {
                AppearanceSetting::Auto => Appearance::System,
                AppearanceSetting::Light => Appearance::Light,
                AppearanceSetting::Dark => Appearance::Dark,
            };
            ui.set_appearance(ap);
            self.applied_appearance = Some(self.settings.appearance);
        }

        // Undo / Redo shortcuts in Profile Text mode & Path Text mode
        if !self.new_profile_open && self.renaming_profile_id.is_none() {
            let undo_pressed = ui.shortcut_pressed(Shortcut::command('z'));
            let redo_pressed = ui.shortcut_pressed(Shortcut::command('y'))
                || ui.shortcut_pressed(Shortcut::command('z').shift());
            if undo_pressed {
                if self.view == WorkspaceView::ProfileEditor
                    && self.editor_mode == EditorMode::Text
                {
                    self.undo_text_draft();
                } else if self.view == WorkspaceView::PathEditor
                    && self.path_mode == PathEditMode::Text
                {
                    self.undo_path_text_draft();
                }
            } else if redo_pressed {
                if self.view == WorkspaceView::ProfileEditor
                    && self.editor_mode == EditorMode::Text
                {
                    self.redo_text_draft();
                } else if self.view == WorkspaceView::PathEditor
                    && self.path_mode == PathEditMode::Text
                {
                    self.redo_path_text_draft();
                }
            }
        }

        // Ctrl+/ shortcut in Profile Text mode & Path Text mode
        if ui.shortcut_pressed(Shortcut::command('/')) {
            if self.view == WorkspaceView::ProfileEditor && self.editor_mode == EditorMode::Text {
                self.toggle_text_comments();
            } else if self.view == WorkspaceView::PathEditor
                && self.path_mode == PathEditMode::Text
            {
                self.toggle_path_text_comments();
            }
        }

        // Escape key layering matching prototype lines 2983-2992
        if ui.shortcut_pressed(Shortcut::new(Key::Escape)) {
            if self.renaming_profile_id.is_some() {
                self.renaming_profile_id = None;
                self.sidebar_error = None;
            } else if self.direct_env_form.open {
                self.direct_env_form = DirectEnvFormState::default();
            } else if self.var_form.open {
                self.var_form = VarFormState::default();
            } else if self.new_profile_open {
                self.new_profile_open = false;
                self.new_profile_error = None;
            } else if self.view == WorkspaceView::DiffReview {
                self.pending_diff = None;
                self.view = WorkspaceView::ProfileEditor;
            } else if self.view == WorkspaceView::PathEditor {
                self.view = WorkspaceView::ProfileEditor;
            }
        }

        // Dialog triggers
        if std::mem::take(&mut self.open_notes_dialog) {
            ui.open_dialog("notes_dialog");
        }
        if std::mem::take(&mut self.open_settings_dialog) {
            ui.open_dialog("settings_dialog");
        }
        if std::mem::take(&mut self.open_restore_dialog) {
            ui.open_dialog("restore_dialog");
        }
        if std::mem::take(&mut self.open_export_dialog) {
            ui.open_dialog("export_dialog");
        }
        if std::mem::take(&mut self.open_import_dialog) {
            ui.open_dialog("import_dialog");
        }
        if std::mem::take(&mut self.open_value_detail_dialog) {
            ui.open_dialog("value_detail_dialog");
        }
        if std::mem::take(&mut self.open_backup_view_dialog) {
            ui.open_dialog("backup_view_dialog");
        }
        if std::mem::take(&mut self.open_var_form_dialog) {
            ui.open_dialog("var_form_dialog");
        }
        if std::mem::take(&mut self.open_direct_env_dialog) {
            ui.open_dialog("direct_env_dialog");
        }
        if std::mem::take(&mut self.open_about_dialog) {
            ui.open_dialog("about_dialog");
        }

        // Handle import/export native file dialog results
        if let Some([path]) = ui.file_dialog_result("import_config_file") {
            let p = path.clone();
            self.load_import_from_path(&p);
        }
        if let Some([path]) = ui.file_dialog_result("export_config_file") {
            let p = path.clone();
            self.write_export_to_path(&p);
        }

        let theme = ui.theme();
        let border_col = theme.border;
        let rail_bg = theme.surface;
        let (win_w, _) = ui.window_size();
        let narrow = win_w < 680.0;

        // Root vertical layout: Top Bar + Split Body + Footer Bar
        ui.column().w_fill().h_fill().children(|ui| {
            // 1. Top utility bar matching prototype .se-titlebar (responsive at <=680px per PRD)
            ui.row()
                .w_fill()
                .px(if narrow { 10 } else { 14 })
                .py(6)
                .gap(if narrow { 6 } else { 10 })
                .bg(rail_bg)
                .border(1, border_col)
                .center()
                .children(|ui| {
                    ui.spacer();

                    // Active status text (hidden on narrow windows per prototype @media <=680px)
                    if !narrow {
                        if !self.conflicts.is_empty() {
                            let name = self
                                .applied
                                .as_ref()
                                .map(|a| a.profile_name.as_str())
                                .unwrap_or("");
                            let txt = if is_en() {
                                format!("External conflict · {}", name)
                            } else {
                                format!("存在外部冲突 · {}", name)
                            };
                            ui.text(txt).text_color(theme.danger);
                        } else if let Some(ref applied) = self.applied {
                            let txt = if is_en() {
                                format!("Active · {}", applied.profile_name)
                            } else {
                                format!("当前生效 · {}", applied.profile_name)
                            };
                            ui.text(txt).text_color(theme.success);
                        } else {
                            ui.text(tr("当前未启用方案", "No active profile")).muted();
                        }
                    }

                    let history_active = self.view == WorkspaceView::History;
                    let hist_btn = ui
                        .button(tr("历史与备份", "History & Backups"))
                        .icon(IconName::History)
                        .small();
                    let hist_btn = if narrow {
                        hist_btn.icon_only()
                    } else {
                        hist_btn
                    };
                    let hist_btn = if history_active {
                        hist_btn.primary()
                    } else {
                        hist_btn.ghost()
                    };
                    if hist_btn.clicked() {
                        self.view = WorkspaceView::History;
                        self.worker.send(WorkerCommand::RefreshStatus);
                    }

                    if ui
                        .button(tr("设置", "Settings"))
                        .icon(IconName::Gear)
                        .icon_only()
                        .small()
                        .ghost()
                        .clicked()
                    {
                        self.open_settings_dialog = true;
                    }
                });

            // 2. Main Split Workspace: Draggable Left Sidebar + Right Main Area
            let max_sidebar = (win_w * 0.48).clamp(180.0, 420.0);
            let mut sidebar_w = self.sidebar_width.clamp(150.0, max_sidebar);
            let main_w = (win_w - sidebar_w - 5.0).max(200.0);
            let main_pad = if narrow { 12 } else { 22 };
            ui.resizable(&mut sidebar_w)
                .min(150.0)
                .max(max_sidebar)
                .first(|ui| {
                    self.render_sidebar(ui);
                })
                .second(|ui| {
                    // Right Workspace (scrollable, constrained to available width so long values never overflow)
                    ui.scroll().w_fill().h_fill().min_w(0).max_w(main_w).children(|ui| {
                        ui.column()
                            .w_fill()
                            .min_w(0)
                            .max_w(main_w)
                            .p(main_pad)
                            .gap(12)
                            .children(|ui| {
                                // Global banners
                                if let Some(ref ro) = self.read_only_error {
                                    ui.alert(ro)
                                        .title(tr(
                                            "数据库处于只读保护状态",
                                            "Database in Read-Only Protection Mode",
                                        ))
                                        .danger();
                                }
                                if let Some(ref warn) = self.tray_init_warning {
                                    ui.alert(warn)
                                        .title(tr("托盘初始化提示", "System Tray Notice"))
                                        .warning();
                                }
                                if let Some(ref bwarn) = self.broadcast_warning {
                                    ui.alert(bwarn)
                                        .title(tr(
                                            "系统刷新通知提示",
                                            "Environment Broadcast Notice",
                                        ))
                                        .warning();
                                }
                                if let Some(ref err) = self.error_banner {
                                    ui.alert(err).danger();
                                }
                                if !self.conflicts.is_empty()
                                    && self.view != WorkspaceView::ConflictResolution
                                {
                                    ui.row()
                                        .w_fill()
                                        .p(10)
                                        .gap(10)
                                        .rounded(6)
                                        .border(1, theme.danger)
                                        .items_center()
                                        .children(|ui| {
                                            ui.text(tr(
                                                "检测到受管变量被外部修改，切换前需先处理冲突。",
                                                "Managed variables were modified externally. Resolve conflicts before switching.",
                                            ));
                                            ui.spacer();
                                            if ui
                                                .button(tr("处理冲突", "Resolve"))
                                                .danger()
                                                .small()
                                                .clicked()
                                            {
                                                self.view = WorkspaceView::ConflictResolution;
                                            }
                                        });
                                }

                                match self.view {
                                    WorkspaceView::ProfileEditor => {
                                        views::render_profile_editor(self, ui)
                                    }
                                    WorkspaceView::PathEditor => views::render_path_editor(self, ui),
                                    WorkspaceView::DiffReview => views::render_diff_review(self, ui),
                                    WorkspaceView::ConflictResolution => {
                                        views::render_conflict_resolution(self, ui)
                                    }
                                    WorkspaceView::CurrentEnv => views::render_current_env(self, ui),
                                    WorkspaceView::History => views::render_history(self, ui),
                                }
                            });
                    });
                });
            self.sidebar_width = sidebar_w;

            // 3. Bottom Status Footer matching prototype .se-footer
            ui.row()
                .w_fill()
                .px(14)
                .py(7)
                .gap(8)
                .bg(rail_bg)
                .border(1, border_col)
                .center()
                .children(|ui| {
                    let (dot_color, live_text) = if !self.conflicts.is_empty() {
                        (
                            theme.danger,
                            tr(
                                "检测到外部修改 · 切换已暂停",
                                "External change detected · Switching paused",
                            )
                            .to_string(),
                        )
                    } else if let Some(ref applied) = self.applied {
                        let msg = if let Some(ref notice) = self.status_notice {
                            notice.clone()
                        } else {
                            let var_count = applied
                                .managed_keys
                                .keys()
                                .filter(|k| k.as_str() != "PATH")
                                .count();
                            let has_path = applied.managed_keys.contains_key("PATH");
                            if is_en() {
                                if has_path {
                                    format!(
                                        "{} active · {} var(s) · Path prepend applied",
                                        applied.profile_name, var_count
                                    )
                                } else {
                                    format!("{} active · {} var(s)", applied.profile_name, var_count)
                                }
                            } else if has_path {
                                format!("{}已启用 · {} 项 · Path 前置已应用", applied.profile_name, var_count)
                            } else {
                                format!("{}已启用 · {} 项", applied.profile_name, var_count)
                            }
                        };
                        (theme.success, msg)
                    } else {
                        let msg = self
                            .status_notice
                            .clone()
                            .unwrap_or_else(|| tr("当前未启用方案", "No active profile").to_string());
                        (theme.muted_foreground, msg)
                    };

                    paint_dot(ui, 7.0, dot_color);
                    ui.text(live_text).muted().selectable();
                    ui.spacer();
                    if ui
                        .button(tr("验证终端", "Verify Terminal"))
                        .icon(IconName::Terminal)
                        .small()
                        .ghost()
                        .clicked()
                    {
                        self.worker.send(WorkerCommand::OpenVerificationTerminal);
                    }
                });
        });

        // Dialogs
        views::render_notes_dialog(ui);
        views::render_settings_dialog(self, ui);
        views::render_restore_dialog(self, ui);
        views::render_export_dialog(self, ui);
        views::render_import_dialog(self, ui);
        views::render_value_detail_dialog(self, ui);
        views::render_backup_view_dialog(self, ui);
        views::render_var_form_dialog(self, ui);
        views::render_direct_env_dialog(self, ui);
        views::render_about_dialog(self, ui);
    }

    fn close_requested(&mut self, _window: Window) -> bool {
        if self.should_quit {
            return true;
        }
        if self.settings.close_behavior == CloseBehavior::Tray && self.tray.is_some() {
            hide_main_window(MAIN_WINDOW_TITLE);
            false
        } else {
            if let Some(ref tray) = self.tray {
                tray.shutdown();
            }
            true
        }
    }
}

impl SwitchEnvApp {
    fn render_sidebar(&mut self, ui: &mut Ui<'_>) {
        let theme = ui.theme();
        let border_col = theme.border;
        let rail_bg = theme.surface;
        let win_w = ui.window_size().0;
        let pad = if win_w < 680.0 { 8 } else { 12 };

        ui.column()
            .w_fill()
            .h_fill()
            .p(pad)
            .gap(8)
            .bg(rail_bg)
            .children(|ui| {
                // 1. "System Env" nav link with Monitor icon
                let env_selected = self.view == WorkspaceView::CurrentEnv;
                let mut env_tab_val = if env_selected { 1u8 } else { 0u8 };
                if ui
                    .sidebar_item(&mut env_tab_val, 1u8, tr("系统Env", "System Env"))
                    .icon(IconName::Monitor)
                    .clicked()
                {
                    self.view = WorkspaceView::CurrentEnv;
                    self.worker.send(WorkerCommand::LoadCurrentEnv);
                }

                // 2. "Profiles" heading + "+" button
                ui.row().w_fill().center().children(|ui| {
                    ui.sidebar_label(tr("环境方案", "Profiles"));
                    ui.spacer();
                    if ui
                        .button(tr("新建方案", "New Profile"))
                        .icon(IconName::Plus)
                        .icon_only()
                        .small()
                        .ghost()
                        .clicked()
                    {
                        self.new_profile_open = !self.new_profile_open;
                        self.new_profile_error = None;
                    }
                });

                // Inline New Profile Form
                if self.new_profile_open {
                    ui.column()
                        .w_fill()
                        .p(8)
                        .gap(6)
                        .rounded(6)
                        .border(1, border_col)
                        .bg(theme.background)
                        .children(|ui| {
                            ui.text(tr("方案名称", "Profile Name")).muted();
                            let name_input = ui
                                .text_input(&mut self.new_profile_name)
                                .placeholder(tr("例如：预发环境", "e.g., Staging"))
                                .w_fill()
                                .small();
                            let submitted = name_input.submitted();
                            ui.text(tr("备注（可选）", "Note (optional)")).muted();
                            ui.text_input(&mut self.new_profile_note)
                                .placeholder(tr("用途说明", "Description"))
                                .w_fill()
                                .small();
                            if let Some(ref err) = self.new_profile_error {
                                ui.text(err).text_color(theme.danger);
                            }
                            ui.row().w_fill().gap(6).children(|ui| {
                                if ui.button(tr("取消", "Cancel")).small().ghost().clicked() {
                                    self.new_profile_open = false;
                                    self.new_profile_name.clear();
                                    self.new_profile_note.clear();
                                    self.new_profile_error = None;
                                }
                                ui.spacer();
                                if ui.button(tr("创建", "Create")).small().primary().clicked()
                                    || submitted
                                {
                                    let name = self.new_profile_name.trim().to_string();
                                    let dup = self
                                        .profiles
                                        .iter()
                                        .any(|p| p.name.eq_ignore_ascii_case(&name));
                                    if name.is_empty() {
                                        self.new_profile_error = Some(
                                            tr("请输入方案名称。", "Please enter a profile name.")
                                                .to_string(),
                                        );
                                    } else if dup {
                                        self.new_profile_error = Some(
                                            tr(
                                                "方案名称已存在。",
                                                "A profile with this name already exists.",
                                            )
                                            .to_string(),
                                        );
                                    } else {
                                        let note = self.new_profile_note.trim().to_string();
                                        self.new_profile_open = false;
                                        self.new_profile_name.clear();
                                        self.new_profile_note.clear();
                                        self.new_profile_error = None;
                                        self.worker
                                            .send(WorkerCommand::CreateProfile { name, note });
                                    }
                                }
                            });
                        });
                }

                if let Some(ref err) = self.sidebar_error {
                    ui.text(err).text_color(theme.danger);
                }

                // 3. Profile list with right-click context menu & inline rename
                let profiles_snapshot = self.profiles.clone();
                let profile_count = profiles_snapshot.len();
                let active_id = self.applied.as_ref().map(|a| a.profile_id.clone());
                let active_rev = self.applied.as_ref().map(|a| a.revision);
                let has_conflicts = !self.conflicts.is_empty();

                ui.scroll().w_fill().h_fill().children(|ui| {
                    ui.column().w_fill().gap(4).children(|ui| {
                        for profile in &profiles_snapshot {
                            let is_active = active_id.as_deref() == Some(profile.id.as_str());
                            let is_selected = self.selected_profile_id.as_deref()
                                == Some(profile.id.as_str())
                                && matches!(
                                    self.view,
                                    WorkspaceView::ProfileEditor
                                        | WorkspaceView::PathEditor
                                        | WorkspaceView::DiffReview
                                );
                            let has_draft = self.drafts.contains_key(&profile.id);
                            let needs_reapply =
                                is_active && active_rev != Some(profile.revision);
                            let is_renaming =
                                self.renaming_profile_id.as_deref() == Some(profile.id.as_str());

                            ui.key(&profile.id, |ui| {
                                let row_bg = if is_selected {
                                    theme.muted
                                } else {
                                    rail_bg
                                };

                                ui.row()
                                    .w_fill()
                                    .px(6)
                                    .py(4)
                                    .gap(4)
                                    .rounded(5)
                                    .bg(row_bg)
                                    .center()
                                    .children(|ui| {
                                        // Left accent indicator bar when selected (matching ::before in prototype)
                                        let bar_col = if is_selected {
                                            theme.accent
                                        } else {
                                            row_bg
                                        };
                                        ui.canvas(3.0, 16.0).paint(move |p| {
                                            p.rounded(Rect::new(0.0, 0.0, 3.0, 16.0), 1.5, bar_col);
                                        });

                                        if is_renaming {
                                            let input = ui
                                                .text_input(&mut self.rename_name)
                                                .w_fill()
                                                .small()
                                                .autofocus();
                                            if input.submitted() {
                                                let next = self.rename_name.trim().to_string();
                                                let dup = profiles_snapshot.iter().any(|p| {
                                                    p.id != profile.id
                                                        && p.name.eq_ignore_ascii_case(&next)
                                                });
                                                if next.is_empty() {
                                                    self.sidebar_error = Some(
                                                        tr(
                                                            "方案名称不能为空。",
                                                            "Profile name cannot be empty.",
                                                        )
                                                        .to_string(),
                                                    );
                                                } else if dup {
                                                    self.sidebar_error = Some(
                                                        tr(
                                                            "方案名称已存在。",
                                                            "A profile with this name already exists.",
                                                        )
                                                        .to_string(),
                                                    );
                                                } else {
                                                    self.sidebar_error = None;
                                                    self.renaming_profile_id = None;
                                                    if next != profile.name {
                                                        self.worker.send(
                                                            WorkerCommand::RenameProfile {
                                                                profile_id: profile.id.clone(),
                                                                name: next,
                                                                note: None,
                                                            },
                                                        );
                                                    }
                                                }
                                            }
                                        } else {
                                            let mut item_sel = if is_selected { 1u8 } else { 0u8 };
                                            let btn_resp = ui
                                                .sidebar_item(&mut item_sel, 1u8, &profile.name)
                                                .icon(IconName::FileText)
                                                .response();
                                            if btn_resp.clicked() {
                                                self.select_profile(profile.id.clone());
                                            }

                                            // Right-click context menu matching prototype (重命名 / 复制方案 / 删除方案)
                                            let can_delete = !is_active && profile_count > 1;
                                            let menu_choice =
                                                ui.context_menu(&btn_resp).children(|ui| {
                                                    if ui
                                                        .menu_item(tr("重命名", "Rename"))
                                                        .icon(IconName::Edit)
                                                        .clicked()
                                                    {
                                                        return Some(0u8);
                                                    }
                                                    if ui
                                                        .menu_item(tr("复制方案", "Duplicate"))
                                                        .icon(IconName::Copy)
                                                        .clicked()
                                                    {
                                                        return Some(1u8);
                                                    }
                                                    ui.separator();
                                                    if ui
                                                        .menu_item(tr("删除", "Delete"))
                                                        .icon(IconName::Trash)
                                                        .danger()
                                                        .disabled(!can_delete)
                                                        .clicked()
                                                    {
                                                        return Some(2u8);
                                                    }
                                                    None
                                                });

                                            if let Some(Some(action)) = menu_choice {
                                                match action {
                                                    0 => {
                                                        self.renaming_profile_id =
                                                            Some(profile.id.clone());
                                                        self.rename_name = profile.name.clone();
                                                        self.sidebar_error = None;
                                                    }
                                                    1 => {
                                                        self.worker.send(
                                                            WorkerCommand::DuplicateProfile {
                                                                profile_id: profile.id.clone(),
                                                            },
                                                        );
                                                    }
                                                    2 if can_delete => {
                                                        self.worker.send(
                                                            WorkerCommand::DeleteProfile {
                                                                profile_id: profile.id.clone(),
                                                            },
                                                        );
                                                    }
                                                    _ => {}
                                                }
                                            }

                                            // Dual state dot: conflict > unsaved draft > saved pending re-apply
                                            if is_active && has_conflicts {
                                                paint_dot(ui, 7.0, theme.danger);
                                            } else if has_draft {
                                                paint_dot(ui, 7.0, theme.warning);
                                            } else if needs_reapply {
                                                paint_dot(ui, 7.0, theme.accent);
                                            }

                                            // Row-end switch representing actual applied state
                                            let mut checked = is_active;
                                            if ui.switch(&mut checked, "").changed() {
                                                if checked {
                                                    self.worker.send(
                                                        WorkerCommand::PreviewOrSwitchProfile {
                                                            profile_id: profile.id.clone(),
                                                            allow_quick_switch: true,
                                                            from_tray: false,
                                                        },
                                                    );
                                                } else {
                                                    self.worker.send(
                                                        WorkerCommand::DeactivateActive {
                                                            allow_quick_switch: true,
                                                            from_tray: false,
                                                        },
                                                    );
                                                }
                                            }
                                        }
                                    });
                            });
                        }
                    });
                });

                // 4. Bottom-pinned "Notes" & "About" buttons
                ui.row().w_fill().gap(4).children(|ui| {
                    if ui
                        .button(tr("注意事项", "Notes"))
                        .icon(IconName::Info)
                        .small()
                        .ghost()
                        .w_fill()
                        .clicked()
                    {
                        self.open_notes_dialog = true;
                    }
                    if ui
                        .button(tr("关于", "About"))
                        .icon(IconName::Help)
                        .small()
                        .ghost()
                        .w_fill()
                        .clicked()
                    {
                        self.open_about_dialog = true;
                        if matches!(
                            self.update_state,
                            UpdateCheckState::Idle | UpdateCheckState::Failed(_)
                        ) {
                            self.update_state = UpdateCheckState::Checking;
                            self.worker.send(WorkerCommand::CheckForUpdates);
                        }
                    }
                });
            });
    }
}

/// Build CPUI window options with brand icon, Windows 11 Fluent accent & Chinese font fallbacks.
pub fn build_window_options() -> Options {
    let accent = Color::hex(0x005fb8);
    let accent_dark = Color::hex(0x8ec0ff);
    Options::new(MAIN_WINDOW_TITLE)
        .size(1060.0, 680.0)
        .min_size(480.0, 400.0)
        .icon(icon::brand_bitmap())
        .appearance(Appearance::System)
        .themes(
            Theme::light().with_accent(accent),
            Theme::dark().with_accent(accent_dark),
        )
        .font(FontSpec::Name("Segoe UI Variable Text".into()))
        .font(FontSpec::Name("Microsoft YaHei UI".into()))
        .font(FontSpec::Name("Segoe UI".into()))
}
