use crate::core::model::{
    default_env_audit_watch_rules, normalize_key, AppearanceSetting, BackupPayload, BaselineValue,
    CloseBehavior, DiffCategory, EnvAccessCaptureChannel, EnvAccessKind, EnvAccessOrigin,
    EnvAuditWatchRule, EnvKeyMatchMode, EnvRuleScope, EnvScope, HistoryActionKind, RegType,
    VarAction,
};
use crate::core::parser::parse_profile_text_with_path;
use crate::core::path::{split_path_raw, PathEntryStatus};
use crate::core::transfer::ExportFormat;
use crate::i18n::{is_en, set_language, tr, Language};
use crate::platform::usb::UsbProvisionStrategy;
use crate::storage::key_guard::{format_usb_key_id, KeyProtectionMode};
use crate::ui::{
    DirectEnvFormState, EditorMode, EnvAuditOriginFilter, EnvAuditScopeFilter, EnvTabMode,
    ImportTargetMode, KeyExportTarget, KeyImportSecurityChoice, KeyImportSource, KeyTransferTab,
    PathEditMode, RecoveryPostAction, SwitchEnvApp, ValueDetailOrigin, ValueDetailState,
    VarFormState, VarOp, WorkspaceView,
};
use crate::worker::{
    ImportTargetSecurityMode, RestorePreviewData, WorkerCommand, MIN_MASTER_PASSWORD_CHARS,
};
use cpui::{FileDialog, IconName, Ui};
use std::collections::HashSet;

const VALUE_COLLAPSE_CHARS: usize = 140;
const PATH_COLLAPSE_ITEMS: usize = 3;

fn dialog_width(ui: &Ui<'_>, max_w: f32) -> f32 {
    // cpui::Dialog panel outer width is min(512, window_w - 32) with padding spacing * 2.5 per side.
    let outer = 512.0_f32.min(ui.window_size().0 - 32.0).max(240.0);
    let pad = ui.theme().spacing * 5.0;
    let inner = (outer - pad).max(200.0);
    inner.min(max_w)
}

fn truncate_value_preview(val: &str) -> (String, bool) {
    let count = val.chars().count();
    if count > VALUE_COLLAPSE_CHARS {
        let head: String = val.chars().take(VALUE_COLLAPSE_CHARS).collect();
        let preview = if is_en() {
            format!("{}… ({} chars)", head, count)
        } else {
            format!("{}…（共 {} 字符）", head, count)
        };
        (preview, true)
    } else {
        (val.to_string(), false)
    }
}

// ============================================================================
// 1. Profile Variable Editor (Matches prototype: no redundant title header)
// ============================================================================

pub fn render_profile_editor(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let Some(profile) = app.selected_profile().cloned() else {
        ui.empty(tr("尚未选择或创建方案", "No profile selected"))
            .description(tr(
                "点击左侧「＋」按钮新建一个环境变量方案。",
                "Click the \"+\" button on the left to create an environment profile.",
            ));
        return;
    };

    let theme = ui.theme();
    let dirty = app.is_selected_dirty();
    let has_conflicts = !app.conflicts.is_empty();
    let is_active = app
        .applied
        .as_ref()
        .is_some_and(|a| a.profile_id == profile.id);
    let needs_reapply = app
        .applied
        .as_ref()
        .is_some_and(|a| a.profile_id == profile.id && a.revision != profile.revision);
    let is_up_to_date_active = is_active && !needs_reapply && !has_conflicts;

    let parsed_actions = parse_profile_text_with_path(&profile.raw_text)
        .map(|p| p.actions)
        .unwrap_or_default();
    let has_path = !profile.path_entries.is_empty();
    let total_count = parsed_actions.len() + usize::from(has_path);

    let win_w = ui.window_size().0;
    let compact = win_w < 780.0;
    let very_narrow = win_w < 580.0;

    // Section toolbar: responsive (1 row on wide screens, 2 clean rows on compact screens)
    let render_mode_switch = |app: &mut SwitchEnvApp, ui: &mut Ui<'_>| {
        ui.row()
            .p(2)
            .gap(2)
            .rounded(6)
            .border(1, theme.border)
            .bg(theme.surface)
            .children(|ui| {
                let table_btn = ui.button(tr("表格", "Table")).small();
                let table_btn = if app.editor_mode == EditorMode::Table {
                    table_btn.primary()
                } else {
                    table_btn.ghost()
                };
                if table_btn.clicked() {
                    app.editor_mode = EditorMode::Table;
                    app.var_form = VarFormState::default();
                }

                let text_btn = ui.button(tr("文本", "Text")).small();
                let text_btn = if app.editor_mode == EditorMode::Text {
                    text_btn.primary()
                } else {
                    text_btn.ghost()
                };
                if text_btn.clicked() {
                    if !dirty {
                        app.text_draft = profile.raw_text.clone();
                        app.reset_text_history_for(&profile.id, &profile.raw_text);
                    }
                    app.editor_mode = EditorMode::Text;
                    app.var_form = VarFormState::default();
                }
            });
    };

    let render_action_buttons = |app: &mut SwitchEnvApp, ui: &mut Ui<'_>| {
        if ui
            .button(tr("导入", "Import"))
            .icon(IconName::Download)
            .small()
            .ghost()
            .disabled(dirty)
            .clicked()
        {
            ui.show_file_dialog(
                "import_config_file",
                FileDialog::open_file()
                    .title(tr("选择要导入的环境配置文件", "Select Environment Config File to Import"))
                    .filter(tr("环境配置文件", "Environment Config Files"), &["env", "json", "txt"]),
            );
        }

        if ui
            .button(tr("导出", "Export"))
            .icon(IconName::Upload)
            .small()
            .ghost()
            .disabled(dirty || total_count == 0)
            .clicked()
        {
            app.open_export_for_selected_profile();
        }

        if ui
            .button(tr("新增变量", "Add Variable"))
            .icon(IconName::Plus)
            .small()
            .disabled(dirty)
            .clicked()
        {
            app.editor_mode = EditorMode::Table;
            app.var_form = VarFormState {
                open: true,
                ..Default::default()
            };
            app.open_var_form_dialog = true;
        }

        let (preview_label, preview_disabled, is_conflict_action) =
            if has_conflicts && is_active {
                (tr("处理外部冲突", "Resolve Conflicts"), false, true)
            } else if needs_reapply {
                (tr("预览并重新应用", "Preview & Reapply"), dirty, false)
            } else if is_up_to_date_active {
                (tr("已生效", "Active"), true, false)
            } else {
                (tr("预览并切换", "Preview & Switch"), dirty, false)
            };

        let preview_btn = ui
            .button(preview_label)
            .icon(IconName::ArrowLeftRight)
            .small()
            .disabled(preview_disabled);
        let preview_btn = if is_conflict_action {
            preview_btn.danger()
        } else {
            preview_btn.primary()
        };
        if preview_btn.clicked() {
            if is_conflict_action {
                app.view = WorkspaceView::ConflictResolution;
            } else {
                app.worker.send(WorkerCommand::PreviewOrSwitchProfile {
                    profile_id: profile.id.clone(),
                    allow_quick_switch: false,
                    from_tray: false,
                });
            }
        }
    };

    let count_label = if is_en() {
        format!("{} item(s)", total_count)
    } else {
        format!("{} 项", total_count)
    };
    if compact {
        ui.column().w_fill().gap(8).children(|ui| {
            ui.row().w_fill().center().gap(8).children(|ui| {
                ui.text(tr("变量", "Variables"));
                ui.text(&count_label).muted();
                ui.spacer();
                render_mode_switch(app, ui);
            });
            ui.row().w_fill().items_center().gap(6).children(|ui| {
                render_action_buttons(app, ui);
            });
        });
    } else {
        ui.row().w_fill().center().gap(8).children(|ui| {
            ui.text(tr("变量", "Variables"));
            ui.text(&count_label).muted();
            ui.spacer();
            render_mode_switch(app, ui);
            render_action_buttons(app, ui);
        });
    }

    match app.editor_mode {
        EditorMode::Table => {
            if dirty {
                ui.row()
                    .w_fill()
                    .p(10)
                    .gap(8)
                    .rounded(6)
                    .border(1, theme.warning)
                    .center()
                    .children(|ui| {
                        ui.text(tr(
                            "文本模式有未保存的改动，保存或放弃后可继续编辑表格。",
                            "Unsaved changes in Text mode. Save or discard them before editing in Table mode.",
                        ));
                        ui.spacer();
                        if ui.button(tr("回到文本保存", "Back to Text")).small().clicked() {
                            app.editor_mode = EditorMode::Text;
                        }
                        if ui.button(tr("放弃改动", "Discard")).small().ghost().clicked() {
                            app.discard_selected_draft();
                        }
                    });
            }

            // Two-column Variable Table (Name | Value), auto-height with wrapping, collapse >140 chars & click to view/edit
            if total_count == 0 {
                ui.empty(tr("尚未配置变量", "No variables configured"))
                    .description(tr(
                        "点击右上角「新增变量」或切换到「文本」模式粘贴。",
                        "Click \"Add Variable\" above or switch to \"Text\" mode to paste.",
                    ));
            } else {
                let mut open_var_edit: Option<VarAction> = None;
                let mut open_var_detail: Option<(String, String)> = None;
                let mut open_path = false;

                let key_col_w = if very_narrow {
                    110.0
                } else if compact {
                    145.0
                } else {
                    210.0
                };

                ui.column()
                    .w_fill()
                    .rounded(6)
                    .border(1, theme.border)
                    .children(|ui| {
                        // Header row
                        ui.row()
                            .w_fill()
                            .px(10)
                            .py(7)
                            .gap(8)
                            .bg(theme.surface)
                            .children(|ui| {
                                ui.column().w(key_col_w).children(|ui| {
                                    ui.text(tr("变量名", "Name")).muted();
                                });
                                ui.column().w_fill().min_w(0).children(|ui| {
                                    ui.text(tr("值", "Value")).muted();
                                });
                                ui.column().w(68).children(|ui| {
                                    ui.text(tr("操作", "Action")).muted();
                                });
                            });

                        for (idx, act) in parsed_actions.iter().enumerate() {
                            ui.key(("var_row", idx), |ui| {
                                ui.row()
                                    .w_fill()
                                    .px(10)
                                    .py(8)
                                    .gap(8)
                                    .border(1, theme.border)
                                    .children(|ui| {
                                        ui.column().w(key_col_w).min_w(0).children(|ui| {
                                            ui.text(act.key())
                                                .mono()
                                                .truncate()
                                                .w_fill()
                                                .selectable();
                                        });
                                        ui.column().w_fill().min_w(0).gap(4).children(|ui| {
                                            match act {
                                                VarAction::Set { key, value } => {
                                                    let (preview, truncated) =
                                                        truncate_value_preview(value);
                                                    ui.text(&preview)
                                                        .mono()
                                                        .muted()
                                                        .truncate()
                                                        .w_fill()
                                                        .selectable();
                                                    if truncated {
                                                        if ui
                                                            .button(tr("查看全部", "View Full"))
                                                            .icon(IconName::FileText)
                                                            .small()
                                                            .ghost()
                                                            .clicked()
                                                        {
                                                            open_var_detail =
                                                                Some((key.clone(), value.clone()));
                                                        }
                                                    }
                                                }
                                                VarAction::Unset { .. } => {
                                                    ui.badge(tr("删除", "Unset")).danger();
                                                }
                                            }
                                        });
                                        ui.column().w(68).children(|ui| {
                                            if ui
                                                .button(tr("编辑", "Edit"))
                                                .icon(IconName::Edit)
                                                .small()
                                                .ghost()
                                                .disabled(dirty)
                                                .clicked()
                                            {
                                                open_var_edit = Some(act.clone());
                                            }
                                        });
                                    });
                            });
                        }

                        // PATH row when configured (matching prototype lines 1671-1704)
                        if has_path {
                            ui.row()
                                .w_fill()
                                .px(10)
                                .py(8)
                                .gap(8)
                                .border(1, theme.border)
                                .children(|ui| {
                                    ui.column().w(key_col_w).gap(4).children(|ui| {
                                        ui.row().gap(4).items_center().children(|ui| {
                                            ui.text("PATH").mono();
                                            if !very_narrow {
                                                ui.badge(tr("用户前置", "User Prepend")).warning();
                                            }
                                        });
                                    });
                                    ui.column().w_fill().min_w(0).gap(2).children(|ui| {
                                        for seg in profile.path_entries.iter().take(PATH_COLLAPSE_ITEMS)
                                        {
                                            ui.text(seg)
                                                .mono()
                                                .muted()
                                                .truncate()
                                                .w_fill()
                                                .selectable();
                                        }
                                        if profile.path_entries.len() > PATH_COLLAPSE_ITEMS {
                                            let more_lbl = if is_en() {
                                                format!(
                                                    "… {} total, click to view/edit",
                                                    profile.path_entries.len()
                                                )
                                            } else {
                                                format!(
                                                    "… 共 {} 项，点击查看/编辑",
                                                    profile.path_entries.len()
                                                )
                                            };
                                            if ui
                                                .button(more_lbl)
                                                .small()
                                                .ghost()
                                                .clicked()
                                            {
                                                open_path = true;
                                            }
                                        }
                                    });
                                    ui.column().w(68).children(|ui| {
                                        if ui
                                            .button(tr("编辑", "Edit"))
                                            .icon(IconName::Edit)
                                            .small()
                                            .ghost()
                                            .disabled(dirty)
                                            .clicked()
                                        {
                                            open_path = true;
                                        }
                                    });
                                });
                        }
                    });

                if open_path {
                    app.open_path_editor();
                } else if let Some((k, v)) = open_var_detail {
                    app.value_detail = Some(ValueDetailState {
                        key: k,
                        value: v,
                        origin: ValueDetailOrigin::ProfileVar,
                    });
                    app.open_value_detail_dialog = true;
                } else if let Some(act) = open_var_edit {
                    match act {
                        VarAction::Set { key, value } => {
                            app.var_form = VarFormState {
                                open: true,
                                editing_original_key: Some(key.clone()),
                                key,
                                op: VarOp::Set,
                                value,
                                error: None,
                                show_path_link: false,
                            };
                        }
                        VarAction::Unset { key } => {
                            app.var_form = VarFormState {
                                open: true,
                                editing_original_key: Some(key.clone()),
                                key,
                                op: VarOp::Unset,
                                value: String::new(),
                                error: None,
                                show_path_link: false,
                            };
                        }
                    }
                    app.open_var_form_dialog = true;
                }
            }
        }
        EditorMode::Text => {
            ui.text(tr(
                "每行输入 KEY=VALUE（兼容空格/冒号分隔、引号、export/set/$env: 前缀，空值 KEY= 自动转为 unset KEY）、unset KEY 或 PATH=目录1;目录2（前置到用户 Path），保存时自动格式化，# 开头为注释",
                "One entry per line: KEY=VALUE (supports space/colon separators, quotes, export/set/$env: prefixes; empty KEY= converts to unset KEY), unset KEY, or PATH=dir1;dir2 (prepended to user Path). Auto-formatted on save; # starts a comment.",
            ))
            .muted()
            .w_fill();
            let resp = ui
                .textarea(&mut app.text_draft)
                .multiline(10)
                .w_fill()
                .placeholder("API_BASE_URL=http://127.0.0.1:8080\nunset HTTPS_PROXY");
            if resp.changed() {
                app.record_text_edit(false);
            }
            if let Some(ref err) = app.text_error {
                ui.alert(err).danger();
            }
            let show_kbd = win_w >= 960.0 || (compact && !very_narrow);
            let render_edit_tools = |app: &mut SwitchEnvApp, ui: &mut Ui<'_>| {
                if ui
                    .button(tr("# 切换注释", "# Toggle Comment"))
                    .small()
                    .tooltip(tr("切换注释 (Ctrl+/)", "Toggle Comment (Ctrl+/)"))
                    .clicked()
                {
                    app.toggle_text_comments();
                }
                if show_kbd {
                    ui.kbd("Ctrl+/");
                }
                if ui
                    .button(tr("格式化", "Format"))
                    .small()
                    .tooltip(tr("格式化 (Shift+Alt+F)", "Format (Shift+Alt+F)"))
                    .disabled(app.text_draft.trim().is_empty())
                    .clicked()
                {
                    app.format_text_draft();
                }
                if show_kbd {
                    ui.kbd("Shift+Alt+F");
                }
                if ui
                    .button(tr("撤销", "Undo"))
                    .icon(IconName::Undo)
                    .icon_only()
                    .small()
                    .ghost()
                    .tooltip(tr("撤销 (Ctrl+Z)", "Undo (Ctrl+Z)"))
                    .disabled(!app.can_undo_text_draft())
                    .clicked()
                {
                    app.undo_text_draft();
                }
                if ui
                    .button(tr("重做", "Redo"))
                    .icon(IconName::Redo)
                    .icon_only()
                    .small()
                    .ghost()
                    .tooltip(tr("重做 (Ctrl+Y)", "Redo (Ctrl+Y)"))
                    .disabled(!app.can_redo_text_draft())
                    .clicked()
                {
                    app.redo_text_draft();
                }
            };
            let render_status_and_save = |app: &mut SwitchEnvApp, ui: &mut Ui<'_>| {
                let dirty_now = app.is_selected_dirty();
                if let Some(ref st) = app.text_status {
                    ui.text(st).muted();
                } else if dirty_now {
                    ui.text(tr("有未保存的改动", "Unsaved changes")).muted();
                }
                ui.spacer();
                if dirty_now {
                    if ui.button(tr("放弃改动", "Discard")).small().ghost().clicked() {
                        app.discard_selected_draft();
                    }
                }
                if ui
                    .button(tr("保存文本", "Save Text"))
                    .primary()
                    .small()
                    .disabled(!dirty_now)
                    .clicked()
                {
                    app.save_text_draft();
                }
            };
            if compact {
                ui.column().w_fill().gap(8).children(|ui| {
                    ui.row().w_fill().center().gap(8).children(|ui| {
                        render_edit_tools(app, ui);
                    });
                    ui.row().w_fill().center().gap(8).children(|ui| {
                        render_status_and_save(app, ui);
                    });
                });
            } else {
                ui.row().w_fill().center().gap(8).children(|ui| {
                    render_edit_tools(app, ui);
                    render_status_and_save(app, ui);
                });
            }
        }
    }

    // Dedicated Path Entry Card (matching prototype .se-path-card)
    ui.row()
        .w_fill()
        .p(12)
        .gap(10)
        .rounded(6)
        .border(1, theme.border)
        .bg(theme.surface)
        .center()
        .children(|ui| {
            ui.column().w_fill().min_w(0).gap(2).children(|ui| {
                ui.text(tr("用户 Path 前置目录", "User Path Prepend Entries"));
                let summary = if profile.path_entries.is_empty() {
                    tr(
                        "未配置前置目录（保持原有用户 Path）",
                        "No prepend directories configured (keeps existing user Path)",
                    )
                    .to_string()
                } else if is_en() {
                    format!(
                        "{} prepend dir(s): {}",
                        profile.path_entries.len(),
                        profile.path_entries.join(" ; ")
                    )
                } else {
                    format!(
                        "已配置 {} 项前置目录：{}",
                        profile.path_entries.len(),
                        profile.path_entries.join(" ; ")
                    )
                };
                ui.text(summary).muted().truncate().w_fill().selectable();
            });
            if ui
                .button(tr("编辑 Path", "Edit Path"))
                .icon(IconName::Folder)
                .disabled(dirty)
                .clicked()
            {
                app.open_path_editor();
            }
        });
}

// ============================================================================
// 2. Dedicated Path Editor Panel (PATH-DESIGN.md + prototype exact layout)
// ============================================================================

pub fn render_path_editor(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();
    let profile_name = app
        .selected_profile()
        .map(|p| p.name.clone())
        .unwrap_or_default();

    // Compute save-gate status upfront so top-right action buttons can use it
    let (mut blocked_total, length_error) = app
        .path_preview
        .as_ref()
        .map(|p| {
            let blocked = p
                .validations
                .iter()
                .filter(|v| matches!(v.status, PathEntryStatus::Blocked { .. }))
                .count();
            (blocked, p.length_error.clone())
        })
        .unwrap_or((0, None));
    if length_error.is_some() {
        blocked_total = blocked_total.max(1);
    }

    // Header: Title + concise priority hint on the left, Back / Save in top-right
    let mut go_back = false;
    let mut do_save = false;
    ui.row().w_fill().items_center().gap(8).children(|ui| {
        ui.column().w_fill().min_w(0).gap(2).children(|ui| {
            let heading_txt = if is_en() {
                format!("{} · Edit Path", profile_name)
            } else {
                format!("{} · 编辑 Path", profile_name)
            };
            ui.heading(heading_txt);
            ui.text(tr(
                "仅前置到用户 Path（生效顺序：系统 → 方案前置 → 用户）",
                "Prepends to user Path only (effective order: System -> Profile Prepend -> User)",
            ))
            .muted()
            .truncate()
            .w_fill();
        });
        if ui.button(tr("返回方案", "Back")).small().clicked() {
            go_back = true;
        }
        if ui
            .button(tr("保存 Path 配置", "Save Path"))
            .primary()
            .small()
            .disabled(blocked_total > 0)
            .clicked()
        {
            do_save = true;
        }
    });

    if go_back {
        app.view = WorkspaceView::ProfileEditor;
        return;
    }
    if do_save {
        app.save_path_draft();
        return;
    }

    if let Some(ref len_err) = length_error {
        ui.alert(len_err).danger();
    } else if blocked_total > 0 {
        let alert_txt = if is_en() {
            format!(
                "{} directory entry(s) failed validation. Fix them before saving.",
                blocked_total
            )
        } else {
            format!(
                "存在 {} 项目录校验未通过，修正后才能保存。",
                blocked_total
            )
        };
        ui.alert(alert_txt).danger();
    }

    // Handle folder picker result
    if let Some([folder]) = ui.file_dialog_result("pick_path_folder") {
        let dir_str = folder.to_string_lossy().to_string();
        app.path_draft.push(dir_str);
        app.path_text_draft = app.path_draft.join("\n");
        app.worker.send(WorkerCommand::EvaluatePathPreview {
            entries: app.path_draft.clone(),
        });
    }

    // Toolbar: Prepend directories count + [List] [Text] mode switch
    ui.row().w_fill().items_center().gap(8).children(|ui| {
        ui.text(tr("前置目录", "Prepend Directories"));
        let path_cnt = if is_en() {
            format!("{} item(s)", app.path_draft.len())
        } else {
            format!("{} 项", app.path_draft.len())
        };
        ui.text(path_cnt).muted();
        ui.spacer();
        ui.row()
            .p(2)
            .gap(2)
            .rounded(6)
            .border(1, theme.border)
            .bg(theme.surface)
            .children(|ui| {
                let list_btn = ui.button(tr("列表", "List")).small();
                let list_btn = if app.path_mode == PathEditMode::List {
                    list_btn.primary()
                } else {
                    list_btn.ghost()
                };
                if list_btn.clicked() {
                    if app.path_mode == PathEditMode::Text {
                        app.sync_path_text_to_list();
                    }
                    app.path_mode = PathEditMode::List;
                }

                let text_btn = ui.button(tr("文本", "Text")).small();
                let text_btn = if app.path_mode == PathEditMode::Text {
                    text_btn.primary()
                } else {
                    text_btn.ghost()
                };
                if text_btn.clicked() {
                    app.path_text_draft = app.path_draft.join("\n");
                    app.path_text_history.reset(app.path_text_draft.clone());
                    app.path_mode = PathEditMode::Text;
                }
            });
    });

    match app.path_mode {
        PathEditMode::List => {
            ui.row().w_fill().gap(8).children(|ui| {
                let inp = ui
                    .text_input(&mut app.path_input)
                    .placeholder(tr(
                        "输入本地目录路径，例如 D:\\Tools\\jdk-21\\bin",
                        "Enter local directory path, e.g., D:\\Tools\\jdk-21\\bin",
                    ))
                    .w_fill();
                let enter_add = inp.submitted();
                if ui
                    .button(tr("选择文件夹…", "Browse…"))
                    .icon(IconName::FolderOpen)
                    .clicked()
                {
                    ui.show_file_dialog(
                        "pick_path_folder",
                        FileDialog::open_folder().title(tr(
                            "选择要前置到用户 Path 的本地目录",
                            "Select Local Directory to Prepend to User Path",
                        )),
                    );
                }
                if ui.button(tr("添加", "Add")).icon(IconName::Plus).clicked() || enter_add {
                    let trimmed = app.path_input.trim().to_string();
                    if !trimmed.is_empty() {
                        app.path_draft.push(trimmed);
                        app.path_input.clear();
                        app.path_text_draft = app.path_draft.join("\n");
                        app.worker.send(WorkerCommand::EvaluatePathPreview {
                            entries: app.path_draft.clone(),
                        });
                    }
                }
            });

            let len = app.path_draft.len();
            if len == 0 {
                ui.row()
                    .w_fill()
                    .p(10)
                    .rounded(6)
                    .border(1, theme.border)
                    .children(|ui| {
                        ui.text(tr(
                            "尚未添加前置目录，可输入路径或点击「选择文件夹…」。",
                            "No prepend directories yet. Type a path or click \"Browse…\".",
                        ))
                        .muted();
                    });
            } else {
                let mut action_move: Option<(usize, isize)> = None;
                let mut action_remove: Option<usize> = None;

                for i in 0..len {
                    let entry = app.path_draft[i].clone();
                    let status = app
                        .path_preview
                        .as_ref()
                        .and_then(|p| p.validations.get(i))
                        .map(|v| v.status.clone());
                    let is_blocked = matches!(status, Some(PathEntryStatus::Blocked { .. }));
                    let is_dup = matches!(status, Some(PathEntryStatus::Duplicate { .. }));
                    let item_border = if is_blocked {
                        theme.danger
                    } else if is_dup {
                        theme.warning
                    } else {
                        theme.border
                    };

                    ui.key(("path_entry", i), |ui| {
                        ui.row()
                            .w_fill()
                            .px(10)
                            .py(6)
                            .gap(8)
                            .rounded(6)
                            .border(1, item_border)
                            .items_center()
                            .children(|ui| {
                                ui.column().w_fill().min_w(0).gap(2).children(|ui| {
                                    ui.row().w_fill().gap(6).items_center().children(|ui| {
                                        ui.text(&entry).mono().truncate().w_fill().selectable();
                                        match status {
                                            Some(PathEntryStatus::Valid { .. }) => {
                                                ui.badge(tr("通过", "Valid")).success();
                                            }
                                            Some(PathEntryStatus::Duplicate { .. }) => {
                                                ui.badge(tr("重复", "Duplicate")).warning();
                                            }
                                            Some(PathEntryStatus::Blocked { .. }) => {
                                                ui.badge(tr("阻止", "Blocked")).danger();
                                            }
                                            None => {
                                                ui.badge(tr("校验中…", "Checking…"));
                                            }
                                        }
                                    });
                                    match status {
                                        Some(PathEntryStatus::Duplicate { ref reason, .. }) => {
                                            ui.text(reason).muted().w_fill().selectable();
                                        }
                                        Some(PathEntryStatus::Blocked { ref reason }) => {
                                            ui.text(reason)
                                                .text_color(theme.danger)
                                                .w_fill()
                                                .selectable();
                                        }
                                        _ => {}
                                    }
                                });

                                if ui
                                    .button(tr("上移", "Move Up"))
                                    .icon(IconName::ArrowUp)
                                    .icon_only()
                                    .small()
                                    .ghost()
                                    .disabled(i == 0)
                                    .clicked()
                                {
                                    action_move = Some((i, -1));
                                }
                                if ui
                                    .button(tr("下移", "Move Down"))
                                    .icon(IconName::ArrowDown)
                                    .icon_only()
                                    .small()
                                    .ghost()
                                    .disabled(i + 1 >= len)
                                    .clicked()
                                {
                                    action_move = Some((i, 1));
                                }
                                if ui
                                    .button(tr("删除", "Remove"))
                                    .icon(IconName::Trash)
                                    .icon_only()
                                    .small()
                                    .ghost()
                                    .clicked()
                                {
                                    action_remove = Some(i);
                                }
                            });
                    });
                }

                let mut changed = false;
                if let Some((idx, delta)) = action_move {
                    let target = (idx as isize + delta) as usize;
                    app.path_draft.swap(idx, target);
                    changed = true;
                }
                if let Some(idx) = action_remove {
                    app.path_draft.remove(idx);
                    changed = true;
                }
                if changed {
                    app.path_text_draft = app.path_draft.join("\n");
                    app.worker.send(WorkerCommand::EvaluatePathPreview {
                        entries: app.path_draft.clone(),
                    });
                }
            }
        }
        PathEditMode::Text => {
            let resp = ui
                .textarea(&mut app.path_text_draft)
                .multiline(6)
                .w_fill()
                .placeholder(tr(
                    "每行一个本地目录，顺序即前置优先级，# 开头为注释",
                    "One local directory per line (order = prepend priority). Lines starting with # are comments.",
                ));
            if resp.changed() {
                app.record_path_text_edit(false);
            }

            let (blocked_count, warn_count) = app
                .path_preview
                .as_ref()
                .map(|p| {
                    let b = p
                        .validations
                        .iter()
                        .filter(|v| matches!(v.status, PathEntryStatus::Blocked { .. }))
                        .count();
                    let w = p
                        .validations
                        .iter()
                        .filter(|v| matches!(v.status, PathEntryStatus::Duplicate { .. }))
                        .count();
                    (b, w)
                })
                .unwrap_or((0, 0));

            ui.row().w_fill().items_center().gap(8).children(|ui| {
                if ui.button(tr("# 切换注释", "# Toggle Comment")).small().clicked() {
                    app.toggle_path_text_comments();
                }
                ui.kbd("Ctrl+/");
                if ui
                    .button(tr("撤销", "Undo"))
                    .icon(IconName::Undo)
                    .icon_only()
                    .small()
                    .ghost()
                    .tooltip(tr("撤销 (Ctrl+Z)", "Undo (Ctrl+Z)"))
                    .disabled(!app.can_undo_path_text())
                    .clicked()
                {
                    app.undo_path_text_draft();
                }
                if ui
                    .button(tr("重做", "Redo"))
                    .icon(IconName::Redo)
                    .icon_only()
                    .small()
                    .ghost()
                    .tooltip(tr("重做 (Ctrl+Y)", "Redo (Ctrl+Y)"))
                    .disabled(!app.can_redo_path_text())
                    .clicked()
                {
                    app.redo_path_text_draft();
                }
                let status_str = if app.path_draft.is_empty() {
                    tr("当前无前置目录", "No prepend directories").to_string()
                } else if blocked_count > 0 {
                    if is_en() {
                        format!("{} item(s) · {} blocked", app.path_draft.len(), blocked_count)
                    } else {
                        format!("{} 项 · {} 项被阻止", app.path_draft.len(), blocked_count)
                    }
                } else if warn_count > 0 {
                    if is_en() {
                        format!("{} item(s) · {} duplicate", app.path_draft.len(), warn_count)
                    } else {
                        format!("{} 项 · {} 项重复", app.path_draft.len(), warn_count)
                    }
                } else if is_en() {
                    format!("{} item(s) · Valid", app.path_draft.len())
                } else {
                    format!("{} 项 · 校验通过", app.path_draft.len())
                };
                ui.text(status_str).muted();
            });

            if let Some(ref preview) = app.path_preview {
                for v in &preview.validations {
                    match &v.status {
                        PathEntryStatus::Blocked { reason } => {
                            ui.column()
                                .w_fill()
                                .p(8)
                                .gap(2)
                                .rounded(6)
                                .border(1, theme.danger)
                                .children(|ui| {
                                    ui.row().gap(6).items_center().children(|ui| {
                                        ui.text(&v.raw).mono().truncate().w_fill().selectable();
                                        ui.badge(tr("阻止", "Blocked")).danger();
                                    });
                                    ui.text(reason).text_color(theme.danger).w_fill().selectable();
                                });
                        }
                        PathEntryStatus::Duplicate { reason, .. } => {
                            ui.column()
                                .w_fill()
                                .p(8)
                                .gap(2)
                                .rounded(6)
                                .border(1, theme.warning)
                                .children(|ui| {
                                    ui.row().gap(6).items_center().children(|ui| {
                                        ui.text(&v.raw).mono().truncate().w_fill().selectable();
                                        ui.badge(tr("重复", "Duplicate")).warning();
                                    });
                                    ui.text(reason).muted().w_fill().selectable();
                                });
                        }
                        PathEntryStatus::Valid { .. } => {}
                    }
                }
            }
        }
    }

    // Collapsible previews (collapsed by default so the editor stays concise)
    if let Some(ref preview) = app.path_preview {
        let changed_hits = preview
            .command_hits
            .iter()
            .filter(|h| h.changed || h.system_shadows_new)
            .count();

        let hit_title = if changed_hits > 0 {
            if is_en() {
                format!(
                    "Command Resolution Preview ({} changed / shadowed by System)",
                    changed_hits
                )
            } else {
                format!("常用命令命中预览（{} 项变化/受系统级遮蔽）", changed_hits)
            }
        } else if preview.command_hits.is_empty() {
            tr(
                "常用命令命中预览（未检测到常见命令）",
                "Command Resolution Preview (no common commands detected)",
            )
            .to_string()
        } else if is_en() {
            format!(
                "Command Resolution Preview ({} item(s) · unchanged)",
                preview.command_hits.len()
            )
        } else {
            format!("常用命令命中预览（{} 项 · 无变化）", preview.command_hits.len())
        };

        ui.collapsible(hit_title)
            .default_open(changed_hits > 0)
            .children(|ui| {
                ui.column().w_fill().gap(4).children(|ui| {
                    if preview.command_hits.is_empty() {
                        ui.text(tr(
                            "未在可解析 Path 中检测到常见开发命令。",
                            "No common developer commands found in resolvable Path directories.",
                        ))
                        .muted();
                    } else {
                        for hit in &preview.command_hits {
                            ui.row()
                                .w_fill()
                                .px(10)
                                .py(6)
                                .gap(8)
                                .rounded(5)
                                .border(1, theme.border)
                                .items_center()
                                .children(|ui| {
                                    ui.column().w(68).children(|ui| {
                                        ui.text(&hit.command).mono().truncate().selectable();
                                    });
                                    if hit.changed {
                                        ui.badge(tr("变化", "Changed")).primary();
                                    } else if hit.system_shadows_new {
                                        ui.badge(tr("系统级优先", "System First")).warning();
                                    } else {
                                        ui.badge(tr("无变化", "Unchanged"));
                                    }
                                    let not_found = tr("未命中", "Not found");
                                    let detail = if hit.changed {
                                        format!(
                                            "{} → {}",
                                            hit.before_hit.as_deref().unwrap_or(not_found),
                                            hit.after_hit.as_deref().unwrap_or(not_found)
                                        )
                                    } else {
                                        hit.after_hit
                                            .as_deref()
                                            .unwrap_or(not_found)
                                            .to_string()
                                    };
                                    ui.text(detail)
                                        .mono()
                                        .muted()
                                        .truncate()
                                        .w_fill()
                                        .selectable();
                                });
                        }
                    }
                });
            });

        let order_title = if is_en() {
            format!(
                "Effective Path Order Preview (System {} · Prepend {} · User {})",
                preview.system_entries.len(),
                preview.effective_prepend.len(),
                preview.user_entries.len()
            )
        } else {
            format!(
                "有效 Path 顺序预览（系统 {} · 前置 {} · 用户 {}）",
                preview.system_entries.len(),
                preview.effective_prepend.len(),
                preview.user_entries.len()
            )
        };
        let empty_entry_lbl = tr("（空条目）", "(empty entry)");
        ui.collapsible(order_title).children(|ui| {
            ui.column()
                .w_fill()
                .p(10)
                .gap(6)
                .rounded(6)
                .border(1, theme.border)
                .bg(theme.surface)
                .children(|ui| {
                    ui.text(tr("系统级 Path（只读）", "System Path (read-only)")).muted();
                    if preview.system_entries.is_empty() {
                        ui.text(tr("  无", "  None")).muted();
                    } else {
                        for e in preview.system_entries.iter().take(8) {
                            ui.text(format!(
                                "  • {}",
                                if e.is_empty() { empty_entry_lbl } else { e }
                            ))
                            .mono()
                            .muted()
                            .truncate()
                            .w_fill()
                            .selectable();
                        }
                        if preview.system_entries.len() > 8 {
                            let more = if is_en() {
                                format!("  … and {} more", preview.system_entries.len() - 8)
                            } else {
                                format!("  … 及其他 {} 项", preview.system_entries.len() - 8)
                            };
                            ui.text(more).muted();
                        }
                    }

                    ui.text(tr("方案前置（本次生效）", "Profile Prepend (applied)")).muted();
                    if preview.effective_prepend.is_empty() {
                        ui.text(tr("  无", "  None")).muted();
                    } else {
                        for e in &preview.effective_prepend {
                            ui.text(format!("  + {}", e))
                                .mono()
                                .text_color(theme.accent)
                                .truncate()
                                .w_fill()
                                .selectable();
                        }
                    }

                    ui.text(tr("原有用户级 Path（只读）", "Existing User Path (read-only)"))
                        .muted();
                    if preview.user_entries.is_empty() {
                        ui.text(tr("  无", "  None")).muted();
                    } else {
                        for e in preview.user_entries.iter().take(8) {
                            ui.text(format!(
                                "  • {}",
                                if e.is_empty() { empty_entry_lbl } else { e }
                            ))
                            .mono()
                            .muted()
                            .truncate()
                            .w_fill()
                            .selectable();
                        }
                        if preview.user_entries.len() > 8 {
                            let more = if is_en() {
                                format!("  … and {} more", preview.user_entries.len() - 8)
                            } else {
                                format!("  … 及其他 {} 项", preview.user_entries.len() - 8)
                            };
                            ui.text(more).muted();
                        }
                    }
                });
        });
    }
}

// ============================================================================
// 3. Grouped 3-Column Diff Review Panel (P0-04, matches prototype .se-diff-table)
// ============================================================================

pub fn render_diff_review(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let Some(pending) = app.pending_diff.as_ref() else {
        app.view = WorkspaceView::ProfileEditor;
        return;
    };
    let theme = ui.theme();

    // Summary parts matching prototype lines 2158-2164
    let add_n = pending
        .plan
        .diffs
        .iter()
        .filter(|d| d.category == DiffCategory::Add)
        .count();
    let upd_n = pending
        .plan
        .diffs
        .iter()
        .filter(|d| d.category == DiffCategory::Update)
        .count();
    let rem_n = pending
        .plan
        .diffs
        .iter()
        .filter(|d| d.category == DiffCategory::Remove)
        .count();
    let res_n = pending
        .plan
        .diffs
        .iter()
        .filter(|d| d.category == DiffCategory::Restore)
        .count();
    let path_changed = pending
        .plan
        .diffs
        .iter()
        .any(|d| matches!(d.category, DiffCategory::PathUpdate | DiffCategory::PathRestore));

    let mut summary_parts = Vec::new();
    if add_n > 0 {
        summary_parts.push(if is_en() {
            format!("Add {}", add_n)
        } else {
            format!("新增 {}", add_n)
        });
    }
    if upd_n > 0 {
        summary_parts.push(if is_en() {
            format!("Update {}", upd_n)
        } else {
            format!("更新 {}", upd_n)
        });
    }
    if rem_n > 0 {
        summary_parts.push(if is_en() {
            format!("Remove {}", rem_n)
        } else {
            format!("移除 {}", rem_n)
        });
    }
    if res_n > 0 {
        summary_parts.push(if is_en() {
            format!("Restore {}", res_n)
        } else {
            format!("恢复 {}", res_n)
        });
    }
    if path_changed {
        summary_parts.push(tr("Path 前置变更", "Path Prepend Changed").to_string());
    }
    let summary_text = if summary_parts.is_empty() {
        tr("无变量变更", "No variable changes").to_string()
    } else {
        summary_parts.join(" · ")
    };

    ui.row().w_fill().center().gap(8).children(|ui| {
        ui.heading(tr("差异审阅", "Diff Review"));
        ui.badge(tr("作用域：当前用户", "Scope: Current User"));
        ui.spacer();
        ui.text(summary_text).muted();
    });

    if !pending.plan.blocked_reasons.is_empty() {
        ui.alert(pending.plan.blocked_reasons.join("\n"))
            .title(tr("无法应用", "Cannot Apply"))
            .danger();
    }

    if pending.plan.diffs.is_empty() {
        ui.alert(tr(
            "当前方案与生效环境没有变量差异。确认后将更新已应用状态记录。",
            "No variable differences from the active environment. Confirm to update the applied state record.",
        ))
        .primary();
    } else {
        let added_path_set: HashSet<String> = pending
            .plan
            .path_preview
            .as_ref()
            .map(|p| {
                p.effective_prepend
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        // 3-column comparison table matching prototype .se-diff-table
        ui.column()
            .w_fill()
            .rounded(6)
            .border(1, theme.border)
            .children(|ui| {
                // Header row
                ui.row()
                    .w_fill()
                    .px(10)
                    .py(8)
                    .gap(10)
                    .bg(theme.surface)
                    .children(|ui| {
                        ui.column().w(200).children(|ui| {
                            ui.text(tr("变量名", "Name")).muted();
                        });
                        ui.column().w_fill().children(|ui| {
                            ui.text(tr("变更前（当前）", "Before (Current)")).muted();
                        });
                        ui.column().w_fill().children(|ui| {
                            ui.text(tr("变更后（应用）", "After (Applied)")).muted();
                        });
                    });

                let groups = [
                    (DiffCategory::Add, tr("新增用户值", "Add User Values")),
                    (DiffCategory::Update, tr("更新用户值", "Update User Values")),
                    (DiffCategory::Remove, tr("移除用户值", "Remove User Values")),
                    (
                        DiffCategory::Restore,
                        tr("退出接管并恢复原值", "Release & Restore Originals"),
                    ),
                    (
                        DiffCategory::PathUpdate,
                        tr("用户 Path 变更", "User Path Changes"),
                    ),
                    (
                        DiffCategory::PathRestore,
                        tr("恢复原有用户 Path", "Restore Original User Path"),
                    ),
                ];

                let unset_lbl = tr("（未设置）", "(unset)");
                let empty_lbl = tr("（空条目）", "(empty entry)");
                let not_found_lbl = tr("未命中", "Not found");

                for (cat, title) in groups {
                    let items: Vec<_> = pending
                        .plan
                        .diffs
                        .iter()
                        .filter(|d| d.category == cat)
                        .collect();
                    if items.is_empty() {
                        continue;
                    }

                    // Group subheader row
                    ui.row()
                        .w_fill()
                        .px(10)
                        .py(6)
                        .bg(theme.surface)
                        .border(1, theme.border)
                        .children(|ui| {
                            let group_hdr = if is_en() {
                                format!("{} ({})", title, items.len())
                            } else {
                                format!("{}（{}）", title, items.len())
                            };
                            ui.text(group_hdr).muted();
                        });

                    for item in items {
                        ui.row()
                            .w_fill()
                            .px(10)
                            .py(8)
                            .gap(10)
                            .border(1, theme.border)
                            .children(|ui| {
                                // Col 1: Key + tag + system note
                                ui.column().w(200).gap(4).children(|ui| {
                                    ui.row().gap(6).center().children(|ui| {
                                        ui.text(&item.key).mono().selectable();
                                        match cat {
                                            DiffCategory::Add => {
                                                if item.system_value.is_some() {
                                                    ui.badge(tr(
                                                        "新增用户同名值",
                                                        "Add User Override",
                                                    ))
                                                    .warning();
                                                } else {
                                                    ui.badge(tr("新增", "Add")).success();
                                                }
                                            }
                                            DiffCategory::Update => {
                                                ui.badge(tr("更新", "Update")).primary();
                                            }
                                            DiffCategory::Remove => {
                                                ui.badge(tr("移除用户值", "Remove User Value"))
                                                    .danger();
                                            }
                                            DiffCategory::Restore => {
                                                ui.badge(tr("恢复原值", "Restore"));
                                            }
                                            DiffCategory::PathUpdate => {
                                                ui.badge(tr("用户前置合并", "Prepend Merge"))
                                                    .warning();
                                            }
                                            DiffCategory::PathRestore => {
                                                ui.badge(tr("恢复原 Path", "Restore Path"));
                                            }
                                        }
                                    });
                                    if item.system_value.is_some() {
                                        ui.text(tr(
                                            "系统级原值保持不变",
                                            "System-level value remains unchanged",
                                        ))
                                        .muted();
                                    } else if matches!(cat, DiffCategory::PathUpdate) {
                                        ui.text(tr(
                                            "系统级 Path 保持优先",
                                            "System Path keeps higher priority",
                                        ))
                                        .muted();
                                    }
                                });

                                // Col 2: Before value
                                ui.column().w_fill().min_w(0).gap(2).children(|ui| {
                                    if item.normalized_key == "PATH" {
                                        let raw = match &item.before {
                                            crate::core::model::BaselineValue::Present(v) => {
                                                v.decode_string().unwrap_or_default()
                                            }
                                            crate::core::model::BaselineValue::Missing => {
                                                String::new()
                                            }
                                        };
                                        if raw.is_empty() {
                                            ui.text(unset_lbl).muted();
                                        } else {
                                            for seg in split_path_raw(&raw) {
                                                ui.text(if seg.is_empty() {
                                                    empty_lbl
                                                } else {
                                                    seg.as_str()
                                                })
                                                .mono()
                                                .muted()
                                                .w_fill()
                                                .selectable();
                                            }
                                        }
                                    } else {
                                        ui.text(item.before.display())
                                            .mono()
                                            .text_color(theme.danger)
                                            .w_fill()
                                            .selectable();
                                    }
                                });

                                // Col 3: After value (+ command hit notes for Path)
                                ui.column().w_fill().min_w(0).gap(2).children(|ui| {
                                    if item.normalized_key == "PATH" {
                                        let raw = match &item.after {
                                            crate::core::model::BaselineValue::Present(v) => {
                                                v.decode_string().unwrap_or_default()
                                            }
                                            crate::core::model::BaselineValue::Missing => {
                                                String::new()
                                            }
                                        };
                                        if raw.is_empty() {
                                            ui.text(unset_lbl).muted();
                                        } else {
                                            for seg in split_path_raw(&raw) {
                                                if added_path_set
                                                    .contains(&seg.to_ascii_lowercase())
                                                {
                                                    ui.text(format!("+ {}", seg))
                                                        .mono()
                                                        .text_color(theme.success)
                                                        .w_fill()
                                                        .selectable();
                                                } else {
                                                    ui.text(if seg.is_empty() {
                                                        empty_lbl
                                                    } else {
                                                        seg.as_str()
                                                    })
                                                    .mono()
                                                    .w_fill()
                                                    .selectable();
                                                }
                                            }
                                        }
                                        if let Some(ref preview) = pending.plan.path_preview {
                                            for h in preview
                                                .command_hits
                                                .iter()
                                                .filter(|h| h.changed || h.system_shadows_new)
                                            {
                                                let line = if h.changed {
                                                    if is_en() {
                                                        format!(
                                                            "Command {} hit changed: {} -> {}",
                                                            h.command,
                                                            h.before_hit
                                                                .as_deref()
                                                                .unwrap_or(not_found_lbl),
                                                            h.after_hit
                                                                .as_deref()
                                                                .unwrap_or(not_found_lbl)
                                                        )
                                                    } else {
                                                        format!(
                                                            "命令 {} 命中变化：{} → {}",
                                                            h.command,
                                                            h.before_hit
                                                                .as_deref()
                                                                .unwrap_or(not_found_lbl),
                                                            h.after_hit
                                                                .as_deref()
                                                                .unwrap_or(not_found_lbl)
                                                        )
                                                    }
                                                } else if is_en() {
                                                    format!(
                                                        "Command {} still resolved first by System Path: {}",
                                                        h.command,
                                                        h.after_hit
                                                            .as_deref()
                                                            .unwrap_or(not_found_lbl)
                                                    )
                                                } else {
                                                    format!(
                                                        "命令 {} 仍由系统级优先命中：{}",
                                                        h.command,
                                                        h.after_hit
                                                            .as_deref()
                                                            .unwrap_or(not_found_lbl)
                                                    )
                                                };
                                                ui.text(line).muted().w_fill();
                                            }
                                        }
                                    } else {
                                        ui.text(item.after.display())
                                            .mono()
                                            .text_color(theme.success)
                                            .w_fill()
                                            .selectable();
                                    }
                                });
                            });
                    }
                }
            });
    }

    let blocked = !pending.plan.blocked_reasons.is_empty();
    let mut do_cancel = false;
    let mut do_apply = false;

    ui.row().w_fill().gap(8).children(|ui| {
        ui.spacer();
        if ui.button(tr("返回编辑", "Back")).clicked() {
            do_cancel = true;
        }
        if ui
            .button(tr("应用变更", "Apply Changes"))
            .primary()
            .disabled(blocked)
            .clicked()
        {
            do_apply = true;
        }
    });

    if do_cancel {
        app.pending_diff = None;
        app.view = WorkspaceView::ProfileEditor;
    } else if do_apply {
        if let Some(p) = app.pending_diff.take() {
            app.worker.send(WorkerCommand::ExecutePlan {
                plan: Box::new(p.plan),
                kind: p.kind,
                summary: p.summary,
            });
        }
    }
}

// ============================================================================
// 4. External Conflict Resolution Panel (P0-07: conflicted + unaffected keys)
// ============================================================================

pub fn render_conflict_resolution(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    ui.column().gap(4).children(|ui| {
        ui.heading(tr("外部改动冲突", "External Modification Conflicts"));
        ui.text(tr(
            "受管变量已被外部修改，请核对后选择保留外部改动并停用，或取消操作",
            "Managed variables were modified externally. Review and deactivate while keeping external changes, or cancel.",
        ))
        .muted();
    });

    ui.alert(tr(
        "检测到已接管的用户变量被 Windows 设置或其他工具修改。为避免覆盖外部改动，自动切换已暂停。",
        "Managed user variables were modified by Windows Settings or another tool. Switching is paused to avoid overwriting external changes.",
    ))
    .danger();

    // Combine conflicted keys + unaffected managed keys (matching prototype lines 2003-2026)
    struct ConflictRowDisplay {
        key: String,
        actual: String,
        expected: String,
        resolution: String,
    }

    let mut rows = Vec::new();
    let mut conflicted_norms = HashSet::new();
    for c in &app.conflicts {
        conflicted_norms.insert(c.normalized_key.clone());
        rows.push(ConflictRowDisplay {
            key: c.key.clone(),
            actual: c.current.display(),
            expected: c.expected.display(),
            resolution: tr(
                "保留外部现值（放弃接管）",
                "Keep external value (release management)",
            )
            .to_string(),
        });
    }
    if let Some(ref applied) = app.applied {
        for (norm, managed) in &applied.managed_keys {
            if conflicted_norms.contains(norm) {
                continue;
            }
            let res = if is_en() {
                format!("Restore baseline: {}", managed.baseline.display())
            } else {
                format!("恢复基线：{}", managed.baseline.display())
            };
            rows.push(ConflictRowDisplay {
                key: managed.key.clone(),
                actual: managed.expected.display(),
                expected: managed.expected.display(),
                resolution: res,
            });
        }
    }

    if rows.is_empty() {
        ui.text(tr("当前无外部冲突。", "No external conflicts.")).muted();
    } else {
        let theme = ui.theme();
        ui.column()
            .w_fill()
            .rounded(6)
            .border(1, theme.border)
            .children(|ui| {
                ui.row()
                    .w_fill()
                    .px(10)
                    .py(7)
                    .gap(10)
                    .bg(theme.surface)
                    .children(|ui| {
                        ui.column().w(150).children(|ui| {
                            ui.text(tr("变量名", "Name")).muted();
                        });
                        ui.column().w_fill().min_w(0).children(|ui| {
                            ui.text(tr("当前现值（外部）", "Current (External)")).muted();
                        });
                        ui.column().w_fill().min_w(0).children(|ui| {
                            ui.text(tr("SwitchEnv 预期值", "SwitchEnv Expected")).muted();
                        });
                        ui.column().w(180).children(|ui| {
                            ui.text(tr("停用后处理", "Action on Deactivate")).muted();
                        });
                    });
                for r in &rows {
                    ui.row()
                        .w_fill()
                        .px(10)
                        .py(8)
                        .gap(10)
                        .border(1, theme.border)
                        .children(|ui| {
                            ui.column().w(150).min_w(0).children(|ui| {
                                ui.text(&r.key).mono().truncate().w_fill().selectable();
                            });
                            ui.column().w_fill().min_w(0).children(|ui| {
                                ui.text(&r.actual).mono().truncate().w_fill().selectable();
                            });
                            ui.column().w_fill().min_w(0).children(|ui| {
                                ui.text(&r.expected)
                                    .mono()
                                    .muted()
                                    .truncate()
                                    .w_fill()
                                    .selectable();
                            });
                            ui.column().w(180).min_w(0).children(|ui| {
                                ui.text(&r.resolution).w_fill();
                            });
                        });
                }
            });
    }

    ui.row().w_fill().gap(8).children(|ui| {
        ui.spacer();
        if ui.button(tr("取消", "Cancel")).clicked() {
            app.view = WorkspaceView::ProfileEditor;
        }
        if ui
            .button(tr("停用并保留外部改动", "Deactivate & Keep External"))
            .danger()
            .disabled(app.applied.is_none())
            .clicked()
        {
            app.worker
                .send(WorkerCommand::ResolveConflictsKeepExternal);
        }
    });
}

// ============================================================================
// 5. Current Applied Env Panel (P0-10 + Direct System/User Editing)
// ============================================================================

pub fn render_current_env(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();

    ui.column().gap(4).children(|ui| {
        ui.heading(tr("系统Env", "System Env"));
        ui.text(tr(
            "查看新进程生效环境；在「系统级」或「用户级」页可直接新增、修改或删除变量",
            "Inspect the effective environment for new processes; add, edit, or delete variables directly in System or User tabs.",
        ))
        .muted();
    });

    let (total_all, is_elevated) = app
        .env_views
        .as_ref()
        .map(|v| {
            let n = match app.env_tab {
                EnvTabMode::Effective => v.effective.len(),
                EnvTabMode::System => v.system.len(),
                EnvTabMode::User => v.user.len(),
            };
            (Some(n), v.is_elevated)
        })
        .unwrap_or((None, false));

    let editable_scope = match app.env_tab {
        EnvTabMode::Effective => None,
        EnvTabMode::System => Some(EnvScope::System),
        EnvTabMode::User => Some(EnvScope::User),
    };

    let win_w = ui.window_size().0;
    let compact = win_w < 780.0;
    let very_narrow = win_w < 600.0;

    let render_env_tabs = |app: &mut SwitchEnvApp, ui: &mut Ui<'_>| {
        ui.row()
            .p(2)
            .gap(2)
            .rounded(6)
            .border(1, theme.border)
            .bg(theme.surface)
            .children(|ui| {
                let tabs = [
                    (EnvTabMode::Effective, tr("当前生效项", "Effective")),
                    (EnvTabMode::System, tr("系统级", "System")),
                    (EnvTabMode::User, tr("用户级", "User")),
                ];
                for (mode, label) in tabs {
                    let btn = ui.button(label).small();
                    let btn = if app.env_tab == mode {
                        btn.primary()
                    } else {
                        btn.ghost()
                    };
                    if btn.clicked() {
                        app.env_tab = mode;
                        app.direct_env_form = DirectEnvFormState::default();
                    }
                }
            });
    };

    let render_env_actions = |app: &mut SwitchEnvApp, ui: &mut Ui<'_>| {
        if let Some(scope) = editable_scope {
            let add_label = match scope {
                EnvScope::System => tr("新增系统变量", "Add System Var"),
                EnvScope::User => tr("新增用户变量", "Add User Var"),
            };
            if ui.button(add_label).icon(IconName::Plus).small().clicked() {
                app.direct_env_form = DirectEnvFormState {
                    open: true,
                    scope,
                    original_key: None,
                    key: String::new(),
                    value: String::new(),
                    reg_type: RegType::Sz,
                    error: None,
                };
                app.open_direct_env_dialog = true;
            }
        }
        if ui
            .button(tr("导出", "Export"))
            .icon(IconName::Upload)
            .small()
            .ghost()
            .clicked()
        {
            if let Some(ref views) = app.env_views {
                let (title, rows) = match app.env_tab {
                    EnvTabMode::Effective => (
                        tr("当前生效环境", "Effective Environment"),
                        views.effective.clone(),
                    ),
                    EnvTabMode::System => (
                        tr("系统级环境变量", "System Environment"),
                        views.system.clone(),
                    ),
                    EnvTabMode::User => (
                        tr("用户级环境变量", "User Environment"),
                        views.user.clone(),
                    ),
                };
                app.open_export_for_env_rows(title, &rows);
            }
        }
        if ui
            .button(tr("刷新", "Refresh"))
            .icon(IconName::Refresh)
            .small()
            .ghost()
            .clicked()
        {
            app.worker.send(WorkerCommand::LoadCurrentEnv);
        }
    };

    if compact {
        ui.column().w_fill().gap(8).children(|ui| {
            ui.row().w_fill().items_center().children(|ui| {
                render_env_tabs(app, ui);
            });
            ui.row().w_fill().items_center().gap(6).children(|ui| {
                render_env_actions(app, ui);
            });
        });
    } else {
        ui.row().w_fill().items_center().gap(8).children(|ui| {
            render_env_tabs(app, ui);
            ui.spacer();
            render_env_actions(app, ui);
        });
    }

    // Elevation status bar on System tab
    if app.env_tab == EnvTabMode::System {
        let mut do_relaunch = false;
        if is_elevated {
            ui.row()
                .w_fill()
                .p(8)
                .gap(8)
                .rounded(6)
                .border(1, theme.border)
                .bg(theme.surface)
                .items_center()
                .children(|ui| {
                    ui.badge(tr("管理员模式", "Administrator")).success();
                    ui.text(tr(
                        "当前具备管理员权限，可直接修改系统级环境变量（HKLM）。",
                        "Running with administrator privileges. You can directly edit System environment variables (HKLM).",
                    ))
                    .muted()
                    .w_fill();
                });
        } else if compact {
            ui.column()
                .w_fill()
                .p(10)
                .gap(8)
                .rounded(6)
                .border(1, theme.warning)
                .children(|ui| {
                    ui.text(tr(
                        "修改系统级环境变量（HKLM）需要管理员权限。",
                        "Administrator privileges are required to edit System environment variables (HKLM).",
                    ))
                    .w_fill()
                    .selectable();
                    if ui
                        .button(tr("以管理员身份重启", "Restart as Admin"))
                        .primary()
                        .small()
                        .clicked()
                    {
                        do_relaunch = true;
                    }
                });
        } else {
            ui.row()
                .w_fill()
                .p(10)
                .gap(8)
                .rounded(6)
                .border(1, theme.warning)
                .center()
                .children(|ui| {
                    ui.text(tr(
                        "修改系统级环境变量（HKLM）需要管理员权限。",
                        "Administrator privileges are required to edit System environment variables (HKLM).",
                    ))
                    .w_fill()
                    .selectable();
                    if ui
                        .button(tr("以管理员身份重启", "Restart as Admin"))
                        .primary()
                        .small()
                        .clicked()
                    {
                        do_relaunch = true;
                    }
                });
        }
        if do_relaunch {
            app.trigger_relaunch_as_admin(ui);
        }
    }

    let Some(ref views) = app.env_views else {
        ui.text(tr("正在读取环境变量…", "Loading environment variables…"))
            .muted();
        return;
    };

    let source_rows = match app.env_tab {
        EnvTabMode::Effective => &views.effective,
        EnvTabMode::System => &views.system,
        EnvTabMode::User => &views.user,
    };

    let q = app.env_search.trim().to_ascii_lowercase();
    let filtered: Vec<_> = source_rows
        .iter()
        .filter(|r| {
            q.is_empty()
                || r.key.to_ascii_lowercase().contains(&q)
                || r.value.to_ascii_lowercase().contains(&q)
        })
        .cloned()
        .collect();

    ui.row().w_fill().center().gap(8).children(|ui| {
        let search = ui
            .text_input(&mut app.env_search)
            .icon(IconName::Search)
            .placeholder(tr("筛选变量名或值...", "Filter by name or value..."))
            .small();
        if compact {
            search.w_fill();
        } else {
            search.w(280);
            ui.spacer();
        }
        let count_text = if q.is_empty() {
            if is_en() {
                format!("{} item(s)", total_all.unwrap_or(0))
            } else {
                format!("{} 项", total_all.unwrap_or(0))
            }
        } else if is_en() {
            format!("{} / {} item(s)", filtered.len(), total_all.unwrap_or(0))
        } else {
            format!("{} / {} 项", filtered.len(), total_all.unwrap_or(0))
        };
        ui.text(count_text).muted();
    });

    if filtered.is_empty() {
        ui.empty(tr(
            "没有匹配的环境变量。",
            "No matching environment variables.",
        ));
        return;
    }

    let mut edit_target: Option<(EnvScope, String, String, RegType)> = None;
    let mut detail_target: Option<ValueDetailState> = None;
    let env_key_w = if very_narrow { 120.0 } else { 220.0 };
    let env_act_w = if editable_scope.is_some() { 112.0 } else { 52.0 };
    let empty_entry_lbl = tr("（空条目）", "(empty entry)");

    ui.column()
        .w_fill()
        .rounded(6)
        .border(1, theme.border)
        .children(|ui| {
            if !compact {
                ui.row()
                    .w_fill()
                    .px(10)
                    .py(7)
                    .gap(8)
                    .bg(theme.surface)
                    .children(|ui| {
                        ui.column().w(env_key_w).children(|ui| {
                            ui.text(tr("变量名", "Name")).muted();
                        });
                        ui.column().w_fill().min_w(0).children(|ui| {
                            ui.text(tr("值", "Value")).muted();
                        });
                        ui.column().w(env_act_w).children(|ui| {
                            ui.text(tr("操作", "Action")).muted();
                        });
                    });
            }

            for item in &filtered {
                let origin = match editable_scope {
                    Some(scope) => ValueDetailOrigin::DirectEnv {
                        scope,
                        reg_type: item.reg_type.unwrap_or(RegType::Sz),
                    },
                    None => ValueDetailOrigin::EffectiveReadOnly,
                };

                if compact {
                    ui.column()
                        .w_fill()
                        .min_w(0)
                        .px(10)
                        .py(8)
                        .gap(4)
                        .border(1, theme.border)
                        .children(|ui| {
                            ui.row().w_fill().items_center().gap(6).children(|ui| {
                                ui.text(&item.key).mono().truncate().w_fill().selectable();
                                if ui
                                    .button(tr("查看", "View"))
                                    .icon(IconName::FileText)
                                    .icon_only()
                                    .small()
                                    .ghost()
                                    .clicked()
                                {
                                    detail_target = Some(ValueDetailState {
                                        key: item.key.clone(),
                                        value: item.value.clone(),
                                        origin: origin.clone(),
                                    });
                                }
                                if let Some(scope) = editable_scope {
                                    if ui
                                        .button(tr("编辑", "Edit"))
                                        .icon(IconName::Edit)
                                        .icon_only()
                                        .small()
                                        .ghost()
                                        .clicked()
                                    {
                                        let edit_val = if item.key.eq_ignore_ascii_case("PATH") {
                                            split_path_raw(&item.value).join("\n")
                                        } else {
                                            item.value.clone()
                                        };
                                        edit_target = Some((
                                            scope,
                                            item.key.clone(),
                                            edit_val,
                                            item.reg_type.unwrap_or(RegType::Sz),
                                        ));
                                    }
                                }
                            });
                            if item.key.eq_ignore_ascii_case("PATH") {
                                let segs = split_path_raw(&item.value);
                                for seg in segs.iter().take(PATH_COLLAPSE_ITEMS) {
                                    ui.text(if seg.is_empty() {
                                        empty_entry_lbl
                                    } else {
                                        seg.as_str()
                                    })
                                    .mono()
                                    .muted()
                                    .truncate()
                                    .w_fill()
                                    .selectable();
                                }
                                if segs.len() > PATH_COLLAPSE_ITEMS {
                                    let more = if is_en() {
                                        format!("… {} total, click to view all", segs.len())
                                    } else {
                                        format!("… 共 {} 项，点击查看全部", segs.len())
                                    };
                                    if ui.button(more).small().ghost().clicked() {
                                        detail_target = Some(ValueDetailState {
                                            key: item.key.clone(),
                                            value: item.value.clone(),
                                            origin: origin.clone(),
                                        });
                                    }
                                }
                            } else {
                                let (preview, truncated) = truncate_value_preview(&item.value);
                                ui.text(&preview)
                                    .mono()
                                    .muted()
                                    .truncate()
                                    .w_fill()
                                    .selectable();
                                if truncated {
                                    if ui
                                        .button(tr("查看全部", "View Full"))
                                        .icon(IconName::FileText)
                                        .small()
                                        .ghost()
                                        .clicked()
                                    {
                                        detail_target = Some(ValueDetailState {
                                            key: item.key.clone(),
                                            value: item.value.clone(),
                                            origin: origin.clone(),
                                        });
                                    }
                                }
                            }
                        });
                } else {
                    ui.row()
                        .w_fill()
                        .px(10)
                        .py(7)
                        .gap(8)
                        .border(1, theme.border)
                        .items_center()
                        .children(|ui| {
                            ui.column().w(env_key_w).min_w(0).children(|ui| {
                                ui.text(&item.key).mono().truncate().w_fill().selectable();
                            });
                            ui.column().w_fill().min_w(0).gap(2).children(|ui| {
                                if item.key.eq_ignore_ascii_case("PATH") {
                                    let segs = split_path_raw(&item.value);
                                    for seg in segs.iter().take(PATH_COLLAPSE_ITEMS) {
                                        ui.text(if seg.is_empty() {
                                            empty_entry_lbl
                                        } else {
                                            seg.as_str()
                                        })
                                        .mono()
                                        .muted()
                                        .truncate()
                                        .w_fill()
                                        .selectable();
                                    }
                                    if segs.len() > PATH_COLLAPSE_ITEMS {
                                        let more = if is_en() {
                                            format!("… {} total, click to view all", segs.len())
                                        } else {
                                            format!("… 共 {} 项，点击查看全部", segs.len())
                                        };
                                        if ui.button(more).small().ghost().clicked() {
                                            detail_target = Some(ValueDetailState {
                                                key: item.key.clone(),
                                                value: item.value.clone(),
                                                origin: origin.clone(),
                                            });
                                        }
                                    }
                                } else {
                                    let (preview, truncated) = truncate_value_preview(&item.value);
                                    ui.text(&preview)
                                        .mono()
                                        .muted()
                                        .truncate()
                                        .w_fill()
                                        .selectable();
                                    if truncated {
                                        if ui
                                            .button(tr("查看全部", "View Full"))
                                            .icon(IconName::FileText)
                                            .small()
                                            .ghost()
                                            .clicked()
                                        {
                                            detail_target = Some(ValueDetailState {
                                                key: item.key.clone(),
                                                value: item.value.clone(),
                                                origin: origin.clone(),
                                            });
                                        }
                                    }
                                }
                            });
                            ui.row().w(env_act_w).gap(4).items_center().children(|ui| {
                                if ui
                                    .button(tr("查看", "View"))
                                    .icon(IconName::FileText)
                                    .icon_only()
                                    .small()
                                    .ghost()
                                    .clicked()
                                {
                                    detail_target = Some(ValueDetailState {
                                        key: item.key.clone(),
                                        value: item.value.clone(),
                                        origin: origin.clone(),
                                    });
                                }
                                if let Some(scope) = editable_scope {
                                    if ui
                                        .button(tr("编辑", "Edit"))
                                        .icon(IconName::Edit)
                                        .small()
                                        .ghost()
                                        .clicked()
                                    {
                                        let edit_val = if item.key.eq_ignore_ascii_case("PATH") {
                                            split_path_raw(&item.value).join("\n")
                                        } else {
                                            item.value.clone()
                                        };
                                        edit_target = Some((
                                            scope,
                                            item.key.clone(),
                                            edit_val,
                                            item.reg_type.unwrap_or(RegType::Sz),
                                        ));
                                    }
                                }
                            });
                        });
                }
            }
        });

    if let Some(detail) = detail_target {
        app.value_detail = Some(detail);
        app.open_value_detail_dialog = true;
    } else if let Some((scope, key, value, reg_type)) = edit_target {
        app.direct_env_form = DirectEnvFormState {
            open: true,
            scope,
            original_key: Some(key.clone()),
            key,
            value,
            reg_type: if reg_type.is_supported() {
                reg_type
            } else {
                RegType::Sz
            },
            error: None,
        };
        app.open_direct_env_dialog = true;
    }
}

// ============================================================================
// 5b. Env Read Audit Panel (Live Kernel ETW + Registry SACL 4663 + In-App Hook)
// ============================================================================

pub fn render_env_audit(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();
    let win_w = ui.window_size().0;
    let compact = win_w < 820.0;

    // Header + action buttons
    ui.row().w_fill().center().gap(8).children(|ui| {
        ui.column().w_fill().min_w(0).gap(3).children(|ui| {
            ui.heading(tr("Env被读审计", "Env Read Audit"));
            ui.text(tr(
                "双引擎审计外部进程与本程序（GUI / CLI / 验证终端）对系统级（HKLM）和用户级（HKCU）环境变量的读取行为 · 绝不保存任何变量值",
                "Dual-engine read audit for external processes and SwitchEnv (GUI / CLI / Verify Terminal) on System (HKLM) & User (HKCU) env · Never stores values",
            ))
            .muted();
        });
    });

    // Action bar: Pause/Resume, Refresh (with offline 4663 sync), Clear
    ui.row().w_fill().center().gap(6).children(|ui| {
        let total_summary = if is_en() {
            format!(
                "External: {} · SwitchEnv: {}",
                app.env_audit_external_total, app.env_audit_self_total
            )
        } else {
            format!(
                "外部进程 {} 条 · 本程序 {} 条",
                app.env_audit_external_total, app.env_audit_self_total
            )
        };
        ui.text(total_summary).muted();
        ui.spacer();

        if app.settings.env_audit_enabled {
            let is_paused = app.env_audit_status.paused;
            let pause_lbl = if is_paused {
                tr("恢复捕获", "Resume Capture")
            } else {
                tr("暂停捕获", "Pause Capture")
            };
            let pause_btn = ui.button(pause_lbl).small();
            let pause_btn = if is_paused {
                pause_btn.primary()
            } else {
                pause_btn.ghost()
            };
            if pause_btn.clicked() {
                app.worker
                    .send(WorkerCommand::SetEnvAuditPaused { paused: !is_paused });
            }
        }

        if ui
            .button(tr("刷新", "Refresh"))
            .icon(IconName::Refresh)
            .small()
            .ghost()
            .clicked()
        {
            app.worker.send(WorkerCommand::LoadEnvAuditLogs {
                force_offline_sync: true,
            });
        }

        if !app.env_audit_logs.is_empty()
            && ui
                .button(tr("清空记录", "Clear Logs"))
                .small()
                .danger()
                .ghost()
                .clicked()
        {
            app.worker.send(WorkerCommand::ClearEnvAuditLogs);
        }
    });

    // Engine & Elevation Status Banner
    if !app.settings.env_audit_enabled {
        let mut enable_now = false;
        ui.row()
            .w_fill()
            .p(10)
            .gap(10)
            .rounded(6)
            .border(1, theme.warning)
            .items_center()
            .children(|ui| {
                ui.badge(tr("已关闭", "Disabled")).warning();
                ui.text(tr(
                    "Env 被读审计当前已在设置中关闭，不会记录新的环境变量读取事件。",
                    "Env Read Audit is currently disabled in Settings. New read events are not being recorded.",
                ))
                .w_fill();
                if ui
                    .button(tr("立即开启", "Enable Now"))
                    .primary()
                    .small()
                    .clicked()
                {
                    enable_now = true;
                }
            });
        if enable_now {
            app.settings.env_audit_enabled = true;
            app.worker.send(WorkerCommand::SaveSettings {
                settings: app.settings.clone(),
            });
        }
    } else if !app.env_audit_status.is_elevated {
        let mut do_relaunch = false;
        if compact {
            ui.column()
                .w_fill()
                .p(10)
                .gap(8)
                .rounded(6)
                .border(1, theme.warning)
                .children(|ui| {
                    ui.row().gap(6).center().children(|ui| {
                        ui.badge(tr("普通权限模式", "Standard User")).warning();
                        ui.text(tr(
                            "当前仅能记录 SwitchEnv 桌面端与 CLI 自身读取",
                            "Currently recording SwitchEnv GUI & CLI self-reads only",
                        ));
                    });
                    ui.text(tr(
                        "监控外部进程（PowerShell、Python、reg、IDE、第三方程序等）实时读取与离线安全审计（4663）需要管理员权限。",
                        "Monitoring external process reads (PowerShell, Python, reg, IDEs, 3rd-party apps) via Kernel ETW and offline Security Event 4663 requires Administrator privileges.",
                    ))
                    .text_sm()
                    .muted()
                    .w_fill();
                    if ui
                        .button(tr(
                            "以管理员身份重启并开启全局监控",
                            "Restart as Admin for System-Wide Audit",
                        ))
                        .primary()
                        .small()
                        .clicked()
                    {
                        do_relaunch = true;
                    }
                });
        } else {
            ui.row()
                .w_fill()
                .p(10)
                .gap(10)
                .rounded(6)
                .border(1, theme.warning)
                .items_center()
                .children(|ui| {
                    ui.column().w_fill().min_w(0).gap(3).children(|ui| {
                        ui.row().gap(6).center().children(|ui| {
                            ui.badge(tr("普通权限模式", "Standard User")).warning();
                            ui.text(tr(
                                "当前仅能记录 SwitchEnv 桌面端与 CLI 自身读取",
                                "Currently recording SwitchEnv GUI & CLI self-reads only",
                            ));
                        });
                        ui.text(tr(
                            "监控所有外部进程实时读取（内核 ETW）及离线注册表安全审计（Event 4663）需要管理员权限。",
                            "Monitoring external processes via Kernel ETW and offline Registry SACL (Event 4663) requires Administrator privileges.",
                        ))
                        .text_sm()
                        .muted();
                    });
                    if ui
                        .button(tr(
                            "以管理员身份重启并开启全局监控",
                            "Restart as Admin",
                        ))
                        .primary()
                        .small()
                        .clicked()
                    {
                        do_relaunch = true;
                    }
                });
        }
        if do_relaunch {
            app.trigger_relaunch_as_admin(ui);
        }
    } else {
        let st = &app.env_audit_status;
        ui.column()
            .w_fill()
            .p(9)
            .gap(4)
            .rounded(6)
            .border(1, theme.border)
            .bg(theme.surface)
            .children(|ui| {
                ui.row().w_fill().gap(8).center().children(|ui| {
                    if st.paused {
                        ui.badge(tr("已暂停捕获", "Paused")).warning();
                    } else if st.etw_running {
                        ui.badge(tr("全局监控运行中", "System-Wide Active"))
                            .success();
                    } else {
                        ui.badge(tr("管理员模式", "Elevated")).primary();
                    }

                    let etw_desc = if st.etw_running {
                        tr("实时内核 ETW：已就绪（精确到变量名 Key）", "Live Kernel ETW: Active (key-level)")
                    } else {
                        tr("实时内核 ETW：未运行", "Live Kernel ETW: Inactive")
                    };
                    let sacl_desc = if !app.settings.env_audit_sacl_offline {
                        tr("离线 SACL 审计：已在设置关闭", "Offline SACL 4663: Disabled")
                    } else if st.sacl_active {
                        tr("离线 SACL 审计：已激活（退出期间自动兜底）", "Offline SACL 4663: Active")
                    } else {
                        tr("离线 SACL 审计：待就绪", "Offline SACL 4663: Pending")
                    };
                    ui.text(format!("{}  ·  {}", etw_desc, sacl_desc))
                        .text_sm()
                        .muted()
                        .w_fill();
                });

                if let Some(ref err) = st.etw_error {
                    ui.text(format!("ETW: {}", err))
                        .text_sm()
                        .text_color(theme.danger);
                }
                if let Some(ref err) = st.sacl_error {
                    ui.text(format!("SACL: {}", err))
                        .text_sm()
                        .text_color(theme.warning);
                }
            });
    }

    // Watch Range & Key Match Rules Panel (always visible summary + expandable rule editor)
    render_env_audit_watch_rules_panel(app, ui, compact);

    // Filter controls: Origin tabs + Scope tabs + Search input
    let render_origin_tabs = |app: &mut SwitchEnvApp, ui: &mut Ui<'_>| {
        ui.row()
            .p(2)
            .gap(2)
            .rounded(6)
            .border(1, theme.border)
            .bg(theme.surface)
            .children(|ui| {
                let items = [
                    (EnvAuditOriginFilter::All, tr("全部来源", "All Sources")),
                    (
                        EnvAuditOriginFilter::ExternalOnly,
                        tr("仅外部进程", "External Only"),
                    ),
                    (
                        EnvAuditOriginFilter::SelfOnly,
                        tr("仅本程序", "SwitchEnv Only"),
                    ),
                ];
                for (f, lbl) in items {
                    let b = ui.button(lbl).small();
                    let b = if app.env_audit_origin_filter == f {
                        b.primary()
                    } else {
                        b.ghost()
                    };
                    if b.clicked() {
                        app.env_audit_origin_filter = f;
                    }
                }
            });
    };

    let render_scope_tabs = |app: &mut SwitchEnvApp, ui: &mut Ui<'_>| {
        ui.row()
            .p(2)
            .gap(2)
            .rounded(6)
            .border(1, theme.border)
            .bg(theme.surface)
            .children(|ui| {
                let items = [
                    (EnvAuditScopeFilter::All, tr("全部作用域", "All Scopes")),
                    (
                        EnvAuditScopeFilter::SystemOnly,
                        tr("系统级 (HKLM)", "System (HKLM)"),
                    ),
                    (
                        EnvAuditScopeFilter::UserOnly,
                        tr("用户级 (HKCU)", "User (HKCU)"),
                    ),
                ];
                for (f, lbl) in items {
                    let b = ui.button(lbl).small();
                    let b = if app.env_audit_scope_filter == f {
                        b.primary()
                    } else {
                        b.ghost()
                    };
                    if b.clicked() {
                        app.env_audit_scope_filter = f;
                    }
                }
            });
    };

    if compact {
        ui.column().w_fill().gap(6).children(|ui| {
            render_origin_tabs(app, ui);
            render_scope_tabs(app, ui);
            ui.text_input(&mut app.env_audit_search)
                .icon(IconName::Search)
                .placeholder(tr(
                    "搜索进程名 / PID / 变量名 Key / 路径…",
                    "Filter by process, PID, key name, or path…",
                ))
                .small()
                .w_fill();
        });
    } else {
        ui.row().w_fill().center().gap(8).children(|ui| {
            render_origin_tabs(app, ui);
            render_scope_tabs(app, ui);
            ui.text_input(&mut app.env_audit_search)
                .icon(IconName::Search)
                .placeholder(tr(
                    "搜索进程名 / PID / 变量名 Key / 路径…",
                    "Filter by process, PID, key name, or path…",
                ))
                .small()
                .w_fill();
        });
    }

    let q = app.env_audit_search.trim().to_ascii_lowercase();
    let filtered: Vec<_> = app
        .env_audit_logs
        .iter()
        .filter(|e| {
            match app.env_audit_origin_filter {
                EnvAuditOriginFilter::All => {}
                EnvAuditOriginFilter::ExternalOnly => {
                    if e.origin != EnvAccessOrigin::External {
                        return false;
                    }
                }
                EnvAuditOriginFilter::SelfOnly => {
                    if !e.origin.is_self() {
                        return false;
                    }
                }
            }
            match app.env_audit_scope_filter {
                EnvAuditScopeFilter::All => {}
                EnvAuditScopeFilter::SystemOnly => {
                    if e.scope != EnvScope::System {
                        return false;
                    }
                }
                EnvAuditScopeFilter::UserOnly => {
                    if e.scope != EnvScope::User {
                        return false;
                    }
                }
            }
            if !q.is_empty() {
                let pid_s = e.process_id.to_string();
                let matched = e.process_name.to_ascii_lowercase().contains(&q)
                    || pid_s.contains(&q)
                    || e.target_key.to_ascii_lowercase().contains(&q)
                    || e.process_path.to_ascii_lowercase().contains(&q)
                    || e.detail.to_ascii_lowercase().contains(&q);
                if !matched {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();

    if filtered.is_empty() {
        let desc = if app.settings.env_audit_filter_enabled {
            tr(
                "当前已开启「仅监控匹配 Key」：仅当外部程序或本程序读取符合上方匹配规则或已启用环境方案的变量名时才会记录，常规系统噪音变量已自动过滤。",
                "\"Monitor Matching Keys Only\" is active: only reads matching your watch rules or active profile keys are recorded; unrelated OS noise is filtered out.",
            )
        } else {
            tr(
                "当外部程序或本程序读取系统级（HKLM）或用户级（HKCU）Environment 注册表键时将自动记录在此处。",
                "Reads against System (HKLM) or User (HKCU) Environment registry keys will appear here automatically.",
            )
        };
        ui.empty(tr(
            "暂无匹配的环境变量读取审计记录",
            "No matching environment read audit entries",
        ))
        .description(desc);
        return;
    }

    // Selected entry detail card at top of table for quick inspection of full executable path & parent PID
    let selected_entry = app
        .env_audit_selected_id
        .as_deref()
        .and_then(|id| filtered.iter().find(|e| e.id == id))
        .or_else(|| filtered.first())
        .cloned();

    if let Some(ref sel) = selected_entry {
        let full_ts = sel
            .timestamp
            .with_timezone(&chrono::Local)
            .format("%Y/%m/%d %H:%M:%S%.3f")
            .to_string();
        let parent_desc = match (sel.parent_pid, sel.parent_name.as_deref()) {
            (Some(ppid), Some(pname)) if !pname.is_empty() => format!("{} (PID {})", pname, ppid),
            (Some(ppid), _) => format!("PID {}", ppid),
            _ => tr("未知 / 已退出", "Unknown / Exited").to_string(),
        };
        let hit_desc = if sel.hit {
            tr("命中 / 成功", "Hit / Success")
        } else {
            tr("未设置 / 不存在", "Unset / Not Found")
        };

        ui.column()
            .w_fill()
            .p(10)
            .gap(4)
            .rounded(6)
            .border(1, theme.border)
            .bg(theme.surface)
            .children(|ui| {
                ui.row().w_fill().center().gap(8).children(|ui| {
                    ui.text(tr("选中记录详情", "Selected Audit Detail"));
                    ui.badge(sel.channel.label());
                    ui.spacer();
                    ui.text(full_ts).text_sm().muted().selectable();
                });

                let line1 = if is_en() {
                    format!(
                        "Process: {} (PID {})   ·   Parent: {}   ·   Scope: {}   ·   Result: {}",
                        sel.process_name,
                        sel.process_id,
                        parent_desc,
                        sel.scope.label(),
                        hit_desc
                    )
                } else {
                    format!(
                        "读取进程：{} (PID {})   ·   父进程：{}   ·   作用域：{}   ·   结果：{}",
                        sel.process_name,
                        sel.process_id,
                        parent_desc,
                        sel.scope.label(),
                        hit_desc
                    )
                };
                ui.text(line1).text_sm().selectable();

                let path_line = if is_en() {
                    format!("Executable Path: {}", sel.process_path)
                } else {
                    format!("可执行文件路径：{}", sel.process_path)
                };
                ui.text(path_line).text_sm().muted().selectable();

                let target_line = if is_en() {
                    format!(
                        "Target Key / Mode: {} ({}, count={})   ·   Context: {}",
                        sel.target_key,
                        sel.access_kind.label(),
                        sel.item_count,
                        sel.detail
                    )
                } else {
                    format!(
                        "目标变量 / 方式：{}（{}，计数 {}）   ·   说明：{}",
                        sel.target_key,
                        sel.access_kind.label(),
                        sel.item_count,
                        sel.detail
                    )
                };
                ui.text(target_line).text_sm().muted().selectable();
            });
    }

    let mut next_selected: Option<String> = None;

    ui.column()
        .w_fill()
        .rounded(6)
        .border(1, theme.border)
        .children(|ui| {
            if !compact {
                ui.row()
                    .w_fill()
                    .px(10)
                    .py(7)
                    .gap(8)
                    .bg(theme.surface)
                    .children(|ui| {
                        ui.column().w(102).children(|ui| {
                            ui.text(tr("时间", "Time")).muted();
                        });
                        ui.column().w(165).children(|ui| {
                            ui.text(tr("读取进程", "Process")).muted();
                        });
                        ui.column().w(88).children(|ui| {
                            ui.text(tr("来源", "Origin")).muted();
                        });
                        ui.column().w(68).children(|ui| {
                            ui.text(tr("作用域", "Scope")).muted();
                        });
                        ui.column().w_fill().min_w(0).children(|ui| {
                            ui.text(tr("目标变量 / 读取方式", "Target Key / Mode")).muted();
                        });
                        ui.column().w(64).children(|ui| {
                            ui.text(tr("详情", "Inspect")).muted();
                        });
                    });
            }

            for entry in &filtered {
                let is_sel = selected_entry
                    .as_ref()
                    .is_some_and(|s| s.id == entry.id);
                let short_ts = entry
                    .timestamp
                    .with_timezone(&chrono::Local)
                    .format("%H:%M:%S%.3f")
                    .to_string();
                let proc_disp = format!("{} #{}", entry.process_name, entry.process_id);
                let mode_summary = match entry.access_kind {
                    EnvAccessKind::Enumerate if entry.item_count > 1 => {
                        if entry.channel == EnvAccessCaptureChannel::KernelEtw {
                            if is_en() {
                                format!(
                                    "{} · {} ({} calls)",
                                    entry.target_key,
                                    entry.access_kind.label(),
                                    entry.item_count
                                )
                            } else {
                                format!(
                                    "{} · {}（聚合 {} 次）",
                                    entry.target_key,
                                    entry.access_kind.label(),
                                    entry.item_count
                                )
                            }
                        } else if is_en() {
                            format!(
                                "{} · {} ({} keys)",
                                entry.target_key,
                                entry.access_kind.label(),
                                entry.item_count
                            )
                        } else {
                            format!(
                                "{} · {}（{} 键）",
                                entry.target_key,
                                entry.access_kind.label(),
                                entry.item_count
                            )
                        }
                    }
                    _ if entry.item_count > 1 => {
                        if is_en() {
                            format!(
                                "{} · {} ({} keys)",
                                entry.target_key,
                                entry.access_kind.label(),
                                entry.item_count
                            )
                        } else {
                            format!(
                                "{} · {}（{} 键）",
                                entry.target_key,
                                entry.access_kind.label(),
                                entry.item_count
                            )
                        }
                    }
                    _ => {
                        let status_tag = if entry.hit {
                            ""
                        } else if is_en() {
                            " [unset]"
                        } else {
                            " [未设置]"
                        };
                        format!(
                            "{} · {}{}",
                            entry.target_key,
                            entry.access_kind.label(),
                            status_tag
                        )
                    }
                };

                ui.key(&entry.id, |ui| {
                    if compact {
                        let card = ui
                            .column()
                            .w_fill()
                            .px(10)
                            .py(8)
                            .gap(5)
                            .border(1, theme.border);
                        let card = if is_sel { card.bg(theme.surface) } else { card };
                        card.children(|ui| {
                            ui.row().w_fill().center().gap(6).children(|ui| {
                                ui.text(&proc_disp);
                                if entry.origin == EnvAccessOrigin::External {
                                    ui.badge(entry.origin.label()).warning();
                                } else {
                                    ui.badge(entry.origin.label());
                                }
                                if entry.scope == EnvScope::System {
                                    ui.badge(entry.scope.label()).primary();
                                } else {
                                    ui.badge(entry.scope.label());
                                }
                                ui.spacer();
                                ui.text(&short_ts).text_sm().muted();
                            });
                            ui.row().w_fill().center().gap(6).children(|ui| {
                                ui.text(&mode_summary).text_sm().muted().w_fill();
                                let btn = ui.button(tr("详情", "Inspect")).small();
                                let btn = if is_sel { btn.primary() } else { btn.ghost() };
                                if btn.clicked() {
                                    next_selected = Some(entry.id.clone());
                                }
                            });
                        });
                    } else {
                        let row = ui
                            .row()
                            .w_fill()
                            .px(10)
                            .py(6)
                            .gap(8)
                            .center()
                            .border(1, theme.border);
                        let row = if is_sel { row.bg(theme.surface) } else { row };
                        row.children(|ui| {
                            ui.column().w(102).children(|ui| {
                                ui.text(&short_ts).text_sm().muted();
                            });
                            ui.column().w(165).min_w(0).children(|ui| {
                                ui.text(&proc_disp).text_sm();
                            });
                            ui.column().w(88).children(|ui| {
                                if entry.origin == EnvAccessOrigin::External {
                                    ui.badge(entry.origin.label()).warning();
                                } else {
                                    ui.badge(entry.origin.label());
                                }
                            });
                            ui.column().w(68).children(|ui| {
                                if entry.scope == EnvScope::System {
                                    ui.badge(tr("系统级", "System")).primary();
                                } else {
                                    ui.badge(tr("用户级", "User"));
                                }
                            });
                            ui.column().w_fill().min_w(0).children(|ui| {
                                ui.text(&mode_summary).text_sm();
                            });
                            ui.column().w(64).children(|ui| {
                                let btn = ui
                                    .button(if is_sel {
                                        tr("已选中", "Active")
                                    } else {
                                        tr("详情", "View")
                                    })
                                    .small();
                                let btn = if is_sel { btn.primary() } else { btn.ghost() };
                                if btn.clicked() {
                                    next_selected = Some(entry.id.clone());
                                }
                            });
                        });
                    }
                });
            }
        });

    if let Some(sel_id) = next_selected {
        app.env_audit_selected_id = Some(sel_id);
    }
}

fn render_env_audit_watch_rules_panel(app: &mut SwitchEnvApp, ui: &mut Ui<'_>, compact: bool) {
    let theme = ui.theme();
    let mut settings_changed = false;
    let enabled_rule_count = app
        .settings
        .env_audit_rules
        .iter()
        .filter(|r| r.enabled)
        .count();

    let active_profile_info: Option<(String, Vec<String>)> = app.applied.as_ref().map(|a| {
        let keys: Vec<String> = a.managed_keys.values().map(|m| m.key.clone()).collect();
        (a.profile_name.clone(), keys)
    });

    ui.column()
        .w_fill()
        .rounded(6)
        .border(1, theme.border)
        .bg(theme.surface)
        .children(|ui| {
            // 1. Always-visible summary bar
            let toggle_lbl = if app.env_audit_rules_expanded {
                tr("收起规则设置", "Hide Watch Rules").to_string()
            } else if is_en() {
                format!("Watch Rules ({})", enabled_rule_count)
            } else {
                format!("配置监控规则 ({})", enabled_rule_count)
            };

            if compact {
                ui.column().w_fill().p(9).gap(6).children(|ui| {
                    ui.row().w_fill().center().gap(6).children(|ui| {
                        ui.text(tr("监控范围：", "Watch Scope:")).text_sm().muted();
                        if app.settings.env_audit_filter_enabled {
                            ui.badge(tr("仅监控匹配 Key", "Filtered Keys")).primary();
                        } else {
                            ui.badge(tr("监控全部 Key", "All Keys")).warning();
                        }
                        ui.spacer();
                        let tbtn = ui.button(&toggle_lbl).small();
                        let tbtn = if app.env_audit_rules_expanded {
                            tbtn.primary()
                        } else {
                            tbtn.ghost()
                        };
                        if tbtn.clicked() {
                            app.env_audit_rules_expanded = !app.env_audit_rules_expanded;
                            app.env_audit_rule_error = None;
                        }
                    });

                    if app.settings.env_audit_filter_enabled {
                        ui.row().w_fill().center().gap(6).children(|ui| {
                            if ui
                                .switch(
                                    &mut app.settings.env_audit_watch_active_profile,
                                    tr("环境方案启用的都监控", "Watch Active Profile Keys"),
                                )
                                .changed()
                            {
                                settings_changed = true;
                            }
                            render_active_profile_watch_badge(
                                ui,
                                app.settings.env_audit_watch_active_profile,
                                active_profile_info.as_ref(),
                            );
                        });
                    } else {
                        ui.text(tr(
                            "当前无过滤记录全部系统级与用户级环境变量读取",
                            "Recording all System & User variable reads without filtering",
                        ))
                        .text_sm()
                        .muted();
                    }
                });
            } else {
                ui.row().w_fill().px(10).py(8).center().gap(8).children(|ui| {
                    ui.text(tr("监控范围：", "Watch Scope:")).text_sm().muted();
                    if app.settings.env_audit_filter_enabled {
                        ui.badge(tr("仅监控匹配 Key", "Filtered Keys")).primary();
                        if ui
                            .switch(
                                &mut app.settings.env_audit_watch_active_profile,
                                tr("环境方案启用的都监控", "Watch Active Profile Keys"),
                            )
                            .changed()
                        {
                            settings_changed = true;
                        }
                        render_active_profile_watch_badge(
                            ui,
                            app.settings.env_audit_watch_active_profile,
                            active_profile_info.as_ref(),
                        );

                        if !app.env_audit_rules_expanded {
                            for r in app
                                .settings
                                .env_audit_rules
                                .iter()
                                .filter(|r| r.enabled)
                                .take(3)
                            {
                                let chip = format!("{} \"{}\"", r.mode.label(), r.pattern);
                                ui.badge(chip);
                            }
                            if enabled_rule_count > 3 {
                                ui.text(format!("+{}", enabled_rule_count - 3))
                                    .text_sm()
                                    .muted();
                            }
                        }
                    } else {
                        ui.badge(tr("监控全部 Key", "All Keys")).warning();
                        ui.text(tr(
                            "无过滤记录所有系统级与用户级变量读取",
                            "Recording all System & User variable reads",
                        ))
                        .text_sm()
                        .muted();
                    }

                    ui.spacer();

                    let tbtn = ui.button(&toggle_lbl).small();
                    let tbtn = if app.env_audit_rules_expanded {
                        tbtn.primary()
                    } else {
                        tbtn.ghost()
                    };
                    if tbtn.clicked() {
                        app.env_audit_rules_expanded = !app.env_audit_rules_expanded;
                        app.env_audit_rule_error = None;
                    }
                });
            }

            // 2. Expanded watch rule editor
            if app.env_audit_rules_expanded {
                ui.separator();
                ui.column()
                    .w_fill()
                    .p(10)
                    .gap(8)
                    .bg(theme.background)
                    .children(|ui| {
                        if ui
                            .switch(
                                &mut app.settings.env_audit_filter_enabled,
                                tr(
                                    "仅监控符合匹配规则的 Key（开启后在采集侧直接过滤 TEMP / SystemRoot 等无关噪音；关闭则记录全部变量读取）",
                                    "Monitor matching keys only (filters out unrelated OS noise at capture time; turn off to record all keys)",
                                ),
                            )
                            .changed()
                        {
                            settings_changed = true;
                        }

                        if !app.settings.env_audit_filter_enabled {
                            ui.text(tr(
                                "当前已关闭规则过滤：将无条件记录所有系统级（HKLM）与用户级（HKCU）环境变量的读取行为。",
                                "Rule filtering is turned off: all System (HKLM) and User (HKCU) environment variable reads will be recorded.",
                            ))
                            .text_sm()
                            .muted()
                            .w_fill();
                        } else {
                            if ui
                                .switch(
                                    &mut app.settings.env_audit_watch_active_profile,
                                    tr(
                                        "环境方案启用的都监控（默认开，自动纳入当前生效方案的所有变量 Key）",
                                        "Watch all keys from the active environment profile (default ON)",
                                    ),
                                )
                                .changed()
                            {
                                settings_changed = true;
                            }

                            // Active profile watched keys preview (names only, never values)
                            let prof_hint = if !app.settings.env_audit_watch_active_profile {
                                tr(
                                    "环境方案联动已关闭：当前仅按下方自定义匹配规则判定。",
                                    "Active profile watch is disabled: matching uses custom rules below only.",
                                )
                                .to_string()
                            } else if let Some((ref pname, ref pkeys)) = active_profile_info {
                                if pkeys.is_empty() {
                                    if is_en() {
                                        format!("Active profile \"{}\" currently manages 0 keys.", pname)
                                    } else {
                                        format!("当前启用方案「{}」暂无接管变量。", pname)
                                    }
                                } else if is_en() {
                                    format!(
                                        "Active profile \"{}\" auto-monitored keys ({}): {}",
                                        pname,
                                        pkeys.len(),
                                        pkeys.join(", ")
                                    )
                                } else {
                                    format!(
                                        "当前启用方案「{}」自动纳入监控（{} 项 Key）：{}",
                                        pname,
                                        pkeys.len(),
                                        pkeys.join(", ")
                                    )
                                }
                            } else {
                                tr(
                                    "当前未启用任何环境方案；启用任一方案后其接管的所有变量 Key 将自动纳入监控。",
                                    "No active profile right now; once any profile is applied, all its managed keys are monitored automatically.",
                                )
                                .to_string()
                            };
                            ui.text(prof_hint).text_sm().muted().w_fill().selectable();
                        }

                        if app.settings.env_audit_filter_enabled {
                            ui.separator();

                            ui.row().w_fill().center().gap(8).children(|ui| {
                                ui.text(tr(
                                    "自定义 Key 匹配规则（大小写不敏感，命中任一启用规则即记录）",
                                    "Custom Key Match Rules (case-insensitive; records if any enabled rule matches)",
                                ))
                                .text_sm();
                                ui.spacer();
                                if ui
                                    .button(tr(
                                        "恢复默认规则 (key / aliyun)",
                                        "Restore Defaults (key / aliyun)",
                                    ))
                                    .small()
                                    .ghost()
                                    .clicked()
                                {
                                    app.settings.env_audit_rules = default_env_audit_watch_rules();
                                    app.settings.env_audit_filter_enabled = true;
                                    app.settings.env_audit_watch_active_profile = true;
                                    app.env_audit_rule_error = None;
                                    settings_changed = true;
                                }
                            });

                            let scope_opts = [
                                (EnvRuleScope::Both, EnvRuleScope::Both.label()),
                                (EnvRuleScope::System, EnvRuleScope::System.label()),
                                (EnvRuleScope::User, EnvRuleScope::User.label()),
                            ];
                            let mode_opts = [
                                (EnvKeyMatchMode::Contains, EnvKeyMatchMode::Contains.label()),
                                (
                                    EnvKeyMatchMode::StartsWith,
                                    EnvKeyMatchMode::StartsWith.label(),
                                ),
                                (EnvKeyMatchMode::EndsWith, EnvKeyMatchMode::EndsWith.label()),
                                (EnvKeyMatchMode::Exact, EnvKeyMatchMode::Exact.label()),
                            ];

                            let mut do_add_rule = false;
                            if compact {
                                ui.column().w_fill().gap(6).children(|ui| {
                                    ui.row().w_fill().gap(6).children(|ui| {
                                        ui.select(&mut app.env_audit_new_rule_scope, &scope_opts)
                                            .small()
                                            .w_fill();
                                        ui.select(&mut app.env_audit_new_rule_mode, &mode_opts)
                                            .small()
                                            .w_fill();
                                    });
                                    ui.row().w_fill().gap(6).center().children(|ui| {
                                        let inp = ui
                                            .text_input(&mut app.env_audit_new_rule_pattern)
                                            .placeholder(tr(
                                                "输入匹配词，如 AWS_、_TOKEN、SECRET…",
                                                "Pattern, e.g. AWS_, _TOKEN, SECRET…",
                                            ))
                                            .small()
                                            .w_fill();
                                        if inp.submitted() {
                                            do_add_rule = true;
                                        }
                                        if ui
                                            .button(tr("添加规则", "Add Rule"))
                                            .icon(IconName::Plus)
                                            .primary()
                                            .small()
                                            .clicked()
                                        {
                                            do_add_rule = true;
                                        }
                                    });
                                });
                            } else {
                                ui.row().w_fill().center().gap(6).children(|ui| {
                                    ui.select(&mut app.env_audit_new_rule_scope, &scope_opts)
                                        .small()
                                        .w(150);
                                    ui.select(&mut app.env_audit_new_rule_mode, &mode_opts)
                                        .small()
                                        .w(120);
                                    let inp = ui
                                        .text_input(&mut app.env_audit_new_rule_pattern)
                                        .placeholder(tr(
                                            "输入匹配词，例如：AWS_、_TOKEN、SECRET…",
                                            "Enter key pattern, e.g. AWS_, _TOKEN, SECRET…",
                                        ))
                                        .small()
                                        .w_fill();
                                    if inp.submitted() {
                                        do_add_rule = true;
                                    }
                                    if ui
                                        .button(tr("添加规则", "Add Rule"))
                                        .icon(IconName::Plus)
                                        .primary()
                                        .small()
                                        .clicked()
                                    {
                                        do_add_rule = true;
                                    }
                                });
                            }

                            if do_add_rule {
                                let pat = app.env_audit_new_rule_pattern.trim().to_string();
                                if pat.is_empty() {
                                    app.env_audit_rule_error = Some(
                                        tr(
                                            "请输入要匹配的变量名关键词或前/后缀",
                                            "Please enter a key pattern to match",
                                        )
                                        .to_string(),
                                    );
                                } else {
                                    let scope = app.env_audit_new_rule_scope;
                                    let mode = app.env_audit_new_rule_mode;
                                    if let Some(existing) =
                                        app.settings.env_audit_rules.iter_mut().find(|r| {
                                            r.scope == scope
                                                && r.mode == mode
                                                && r.pattern.trim().to_lowercase()
                                                    == pat.to_lowercase()
                                        })
                                    {
                                        if !existing.enabled {
                                            existing.enabled = true;
                                            app.env_audit_new_rule_pattern.clear();
                                            app.env_audit_rule_error = None;
                                            settings_changed = true;
                                        } else {
                                            app.env_audit_rule_error = Some(
                                                tr(
                                                    "已存在相同的监控匹配规则",
                                                    "An identical watch rule already exists",
                                                )
                                                .to_string(),
                                            );
                                        }
                                    } else {
                                        app.settings.env_audit_rules.push(EnvAuditWatchRule::new(
                                            uuid::Uuid::new_v4().to_string(),
                                            scope,
                                            mode,
                                            pat,
                                        ));
                                        app.env_audit_new_rule_pattern.clear();
                                        app.env_audit_rule_error = None;
                                        settings_changed = true;
                                    }
                                }
                            }

                            if let Some(ref err) = app.env_audit_rule_error {
                                ui.text(err).text_sm().text_color(theme.danger);
                            }

                            // Existing rules table/list
                            let mut delete_rule_id: Option<String> = None;
                            if app.settings.env_audit_rules.is_empty() {
                                ui.row()
                                    .w_fill()
                                    .p(8)
                                    .rounded(6)
                                    .border(1, theme.border)
                                    .bg(theme.surface)
                                    .children(|ui| {
                                        ui.text(tr(
                                            "暂无自定义匹配规则（当前仅按「环境方案启用的都监控」开关判定）",
                                            "No custom watch rules configured (matching active profile keys only)",
                                        ))
                                        .text_sm()
                                        .muted();
                                    });
                            } else {
                                ui.column()
                                    .w_fill()
                                    .rounded(6)
                                    .border(1, theme.border)
                                    .bg(theme.surface)
                                    .children(|ui| {
                                        for rule in &mut app.settings.env_audit_rules {
                                            let rid = rule.id.clone();
                                            ui.key(&rid, |ui| {
                                                ui.row()
                                                    .w_fill()
                                                    .px(10)
                                                    .py(6)
                                                    .gap(8)
                                                    .center()
                                                    .border(1, theme.border)
                                                    .children(|ui| {
                                                        if ui
                                                            .checkbox(&mut rule.enabled, "")
                                                            .changed()
                                                        {
                                                            settings_changed = true;
                                                        }
                                                        if rule.scope == EnvRuleScope::System {
                                                            ui.badge(rule.scope.short_label())
                                                                .primary();
                                                        } else {
                                                            ui.badge(rule.scope.short_label());
                                                        }
                                                        ui.badge(rule.mode.label());
                                                        if rule.enabled {
                                                            ui.text(&rule.pattern)
                                                                .mono()
                                                                .selectable();
                                                        } else {
                                                            ui.text(&rule.pattern)
                                                                .mono()
                                                                .muted()
                                                                .selectable();
                                                        }
                                                        ui.spacer();
                                                        if ui
                                                            .button(tr("删除", "Delete"))
                                                            .small()
                                                            .danger()
                                                            .ghost()
                                                            .clicked()
                                                        {
                                                            delete_rule_id = Some(rid.clone());
                                                        }
                                                    });
                                            });
                                        }
                                    });
                            }

                            if let Some(del_id) = delete_rule_id {
                                app.settings.env_audit_rules.retain(|r| r.id != del_id);
                                app.env_audit_rule_error = None;
                                settings_changed = true;
                            }
                        }
                    });
            }
        });

    if settings_changed {
        app.worker.send(WorkerCommand::SaveSettings {
            settings: app.settings.clone(),
        });
    }
}

fn render_active_profile_watch_badge(
    ui: &mut Ui<'_>,
    watch_enabled: bool,
    active_info: Option<&(String, Vec<String>)>,
) {
    if !watch_enabled {
        ui.badge(tr("未联动", "Off"));
    } else if let Some((pname, keys)) = active_info {
        let lbl = if is_en() {
            format!("{} ({})", pname, keys.len())
        } else {
            format!("{} ({} 项)", pname, keys.len())
        };
        ui.badge(lbl).success();
    } else {
        ui.badge(tr("未启用方案", "No Active Profile"));
    }
}

// ============================================================================
// 6. History & Backup Panel (P0-12, 3-column table matching prototype)
// ============================================================================

pub fn render_history(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();

    ui.column().gap(4).children(|ui| {
        ui.heading(tr("历史与备份", "History & Backups"));
        ui.text(tr(
            "后量子加密存储（NIST FIPS 203 ML-KEM-1024 + AES-256-GCM）· 记录方案修改、应用、停用、恢复与手动备份",
            "Post-quantum encrypted storage (NIST FIPS 203 ML-KEM-1024 + AES-256-GCM) · Tracks edits, switches, deactivations, restores, and manual backups",
        ))
        .muted();
    });

    ui.row().w_fill().center().gap(8).children(|ui| {
        ui.text(tr("操作记录", "Activity Log"));
        ui.spacer();
        if ui
            .button(tr("备份系统变量", "Backup System Env"))
            .icon(IconName::Plus)
            .small()
            .ghost()
            .clicked()
        {
            app.worker.send(WorkerCommand::CreateManualSystemBackup);
        }
        if ui
            .button(tr("创建备份", "Create Backup"))
            .icon(IconName::Plus)
            .small()
            .clicked()
        {
            app.worker.send(WorkerCommand::CreateManualBackup);
        }
    });

    if app.history.is_empty() {
        ui.empty(tr("暂无操作记录", "No history yet")).description(tr(
            "修改方案、修改系统/用户变量或点击右上角「创建备份」后将显示在此处。",
            "Profile edits, environment changes, and manual backups will appear here.",
        ));
        return;
    }

    let entries = app.history.clone();
    let existing_profile_ids: HashSet<String> =
        app.profiles.iter().map(|p| p.id.clone()).collect();
    let compact_history = ui.window_size().0 < 760.0;

    ui.column()
        .w_fill()
        .rounded(6)
        .border(1, theme.border)
        .children(|ui| {
            if !compact_history {
                ui.row()
                    .w_fill()
                    .px(10)
                    .py(7)
                    .gap(10)
                    .bg(theme.surface)
                    .children(|ui| {
                        ui.column().w(145).children(|ui| {
                            ui.text(tr("时间", "Time")).muted();
                        });
                        ui.column().w_fill().min_w(0).children(|ui| {
                            ui.text(tr("操作", "Action")).muted();
                        });
                        ui.column().w(196).children(|ui| {
                            ui.text(tr("备份", "Backup")).muted();
                        });
                    });
            }

            for entry in &entries {
                let local_ts = entry
                    .timestamp
                    .with_timezone(&chrono::Local)
                    .format("%Y/%m/%d %H:%M:%S")
                    .to_string();
                let is_manual = entry.kind == HistoryActionKind::ManualBackup;
                let missing_profile = entry.backup_kind
                    == Some(crate::core::model::BackupKind::ProfileContent)
                    && entry
                        .profile_id
                        .as_ref()
                        .is_some_and(|pid| !existing_profile_ids.contains(pid));

                ui.key(&entry.id, |ui| {
                    if compact_history {
                        ui.column()
                            .w_fill()
                            .px(10)
                            .py(8)
                            .gap(6)
                            .border(1, theme.border)
                            .children(|ui| {
                                ui.row().w_fill().gap(6).center().children(|ui| {
                                    ui.text(entry.kind.label());
                                    if entry.backup_kind
                                        == Some(crate::core::model::BackupKind::SystemEnvSnapshot)
                                    {
                                        ui.badge(tr("系统级", "System")).warning();
                                    }
                                    ui.spacer();
                                    ui.text(&local_ts).muted();
                                });
                                ui.text(&entry.summary).muted().w_fill().selectable();
                                if let Some(ref bid) = entry.backup_id {
                                    ui.row().w_fill().gap(6).children(|ui| {
                                        if ui
                                            .button(tr("查看内容", "Inspect"))
                                            .icon(IconName::FileText)
                                            .small()
                                            .ghost()
                                            .clicked()
                                        {
                                            app.worker.send(WorkerCommand::InspectBackup {
                                                backup_id: bid.clone(),
                                                title: format!("{} · {}", local_ts, entry.summary),
                                            });
                                        }
                                        let btn_label = if missing_profile {
                                            tr("方案已删", "Deleted")
                                        } else if is_manual {
                                            tr("恢复备份", "Restore")
                                        } else {
                                            tr("恢复前状态", "Rollback")
                                        };
                                        if ui
                                            .button(btn_label)
                                            .icon(IconName::RotateCcw)
                                            .small()
                                            .disabled(missing_profile)
                                            .clicked()
                                        {
                                            app.worker.send(WorkerCommand::PreviewRestoreBackup {
                                                backup_id: bid.clone(),
                                            });
                                        }
                                    });
                                }
                            });
                    } else {
                        ui.row()
                            .w_fill()
                            .px(10)
                            .py(8)
                            .gap(10)
                            .border(1, theme.border)
                            .center()
                            .children(|ui| {
                                ui.column().w(145).children(|ui| {
                                    ui.text(&local_ts).muted();
                                });
                                ui.column().w_fill().min_w(0).gap(2).children(|ui| {
                                    ui.row().gap(6).center().children(|ui| {
                                        ui.text(entry.kind.label());
                                        if entry.backup_kind
                                            == Some(
                                                crate::core::model::BackupKind::SystemEnvSnapshot,
                                            )
                                        {
                                            ui.badge(tr("系统级", "System")).warning();
                                        }
                                    });
                                    ui.text(&entry.summary).muted().w_fill().selectable();
                                });
                                ui.row().w(196).gap(6).children(|ui| {
                                    if let Some(ref bid) = entry.backup_id {
                                        if ui
                                            .button(tr("查看内容", "Inspect"))
                                            .icon(IconName::FileText)
                                            .small()
                                            .ghost()
                                            .clicked()
                                        {
                                            app.worker.send(WorkerCommand::InspectBackup {
                                                backup_id: bid.clone(),
                                                title: format!("{} · {}", local_ts, entry.summary),
                                            });
                                        }
                                        let btn_label = if missing_profile {
                                            tr("方案已删", "Deleted")
                                        } else if is_manual {
                                            tr("恢复备份", "Restore")
                                        } else {
                                            tr("恢复前状态", "Rollback")
                                        };
                                        if ui
                                            .button(btn_label)
                                            .icon(IconName::RotateCcw)
                                            .small()
                                            .disabled(missing_profile)
                                            .clicked()
                                        {
                                            app.worker.send(WorkerCommand::PreviewRestoreBackup {
                                                backup_id: bid.clone(),
                                            });
                                        }
                                    }
                                });
                            });
                    }
                });
            }
        });
}

// ============================================================================
// 7. Dialogs (Notes, Settings, Restore Backup with 2-col compare / 3-col diff)
// ============================================================================

pub fn render_notes_dialog(ui: &mut Ui<'_>) {
    let w = dialog_width(ui, 480.0);
    ui.dialog("notes_dialog")
        .title(tr("注意事项", "Important Notes"))
        .children(|ui| {
            ui.column().w(w).gap(10).children(|ui| {
                ui.text(tr("应用范围与系统变量", "Scope & System Variables"));
                ui.text(tr(
                    "方案默认写入当前用户（HKCU\\Environment），停用时恢复首次接管前的值。在「系统Env → 系统级」中可直接新增、修改或删除系统级变量（需管理员权限，可一键提权重启）。",
                    "Profiles write to the current user registry (HKCU\\Environment) by default and restore original values when deactivated. In System Env -> System, you can edit system-level variables (requires admin elevation).",
                ))
                .muted()
                .w_fill()
                .selectable();

                ui.text(tr("本地数据与备份加密", "Local Storage & Backup Encryption"));
                ui.text(tr(
                    "方案、已应用状态与全部历史备份均采用 NIST FIPS 203 ML-KEM-1024 + HKDF-SHA3-256 + AES-256-GCM 后量子信封加密，主密钥由当前用户 Windows DPAPI 保护。",
                    "All profiles, applied states, settings, and backups are encrypted with NIST FIPS 203 ML-KEM-1024 + HKDF-SHA3-256 + AES-256-GCM post-quantum envelopes; the master key is protected by Windows DPAPI.",
                ))
                .muted()
                .w_fill()
                .selectable();

                ui.text(tr("同名优先级", "Duplicate Key Precedence"));
                ui.text(tr(
                    "普通同名变量通常以用户级为准。方案文本中，最后一条未注释的同名定义生效。",
                    "User-level variables generally override same-name system variables. Within profile text, the last uncommented definition for a key takes effect.",
                ))
                .muted()
                .w_fill()
                .selectable();

                ui.text(tr("Path 变更", "Path Changes"));
                ui.text(tr(
                    "系统 Path 在前，用户 Path 在后。Path 使用专用流程检查目录和命令命中变化，确认后随方案应用。",
                    "System Path always precedes User Path. Path entries go through a dedicated safety check and command resolution preview before applying.",
                ))
                .muted()
                .w_fill()
                .selectable();

                ui.text(tr("生效时间", "When Changes Take Effect"));
                ui.text(tr(
                    "用新开的验证终端核对。已打开的终端和 IDE 可能仍使用原环境。",
                    "Use the Verify Terminal button to inspect newly spawned environments. Already-running terminals and IDEs keep their initial environment until restarted.",
                ))
                .muted()
                .w_fill()
                .selectable();

                ui.row().w_fill().children(|ui| {
                    ui.spacer();
                    if ui.button(tr("关闭", "Close")).primary().clicked() {
                        ui.close_dialog("notes_dialog");
                    }
                });
            });
        });
}

#[derive(Clone, Copy)]
enum SettingsSecurityAction {
    OpenMasterPassword,
    OpenUsbWizard,
    OpenKeyExport,
    OpenKeyImport,
    SwitchToDpapi,
}

pub fn render_settings_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();
    let mut changed = false;
    let mut lang_changed = false;
    let mut do_relaunch_admin = false;
    let mut jump_to_audit_rules = false;
    let mut sec_action: Option<SettingsSecurityAction> = None;
    let is_elevated = crate::platform::windows::is_process_elevated();
    let w = dialog_width(ui, 470.0);
    let scroll_h = (ui.window_size().1 - 190.0).clamp(260.0, 500.0);
    let mut selected_lang = app.settings.resolved_language();

    ui.dialog("settings_dialog")
        .title(tr("设置", "Settings"))
        .children(|ui| {
            ui.column().w(w).gap(10).children(|ui| {
                ui.scroll().w_fill().h(scroll_h).p(2).children(|ui| {
                    ui.column().w_fill().gap(10).children(|ui| {
                        // Top row: Language & Appearance side by side
                        ui.row().w_fill().gap(10).children(|ui| {
                            ui.column().w_fill().gap(4).children(|ui| {
                                ui.text(tr("语言 / Language", "Language / 语言"));
                                if ui
                                    .select(
                                        &mut selected_lang,
                                        &[(Language::ZhCn, "简体中文"), (Language::En, "English")],
                                    )
                                    .w_fill()
                                    .changed()
                                {
                                    app.settings.language = Some(selected_lang);
                                    set_language(selected_lang);
                                    changed = true;
                                    lang_changed = true;
                                }
                            });

                            ui.column().w_fill().gap(4).children(|ui| {
                                ui.text(tr("外观", "Appearance"));
                                if ui
                                    .select(
                                        &mut app.settings.appearance,
                                        &[
                                            (
                                                AppearanceSetting::Auto,
                                                tr("跟随 Windows", "Follow Windows"),
                                            ),
                                            (AppearanceSetting::Light, tr("浅色", "Light")),
                                            (AppearanceSetting::Dark, tr("深色", "Dark")),
                                        ],
                                    )
                                    .w_fill()
                                    .changed()
                                {
                                    changed = true;
                                }
                            });
                        });

                        ui.column().w_fill().gap(4).children(|ui| {
                            ui.text(tr("点击关闭按钮时", "When Closing Window"));
                            if ui
                                .select(
                                    &mut app.settings.close_behavior,
                                    &[
                                        (
                                            CloseBehavior::Tray,
                                            tr(
                                                "收起到系统托盘（推荐）",
                                                "Minimize to System Tray (Recommended)",
                                            ),
                                        ),
                                        (
                                            CloseBehavior::Exit,
                                            tr(
                                                "退出 SwitchEnv（已应用环境变量保持不变）",
                                                "Exit SwitchEnv (applied env vars remain active)",
                                            ),
                                        ),
                                    ],
                                )
                                .w_fill()
                                .changed()
                            {
                                changed = true;
                            }
                        });

                        ui.column().w_fill().gap(6).children(|ui| {
                            ui.text(tr("启动选项", "Startup Options"));
                            ui.row().w_fill().center().gap(8).children(|ui| {
                                if ui
                                    .switch(
                                        &mut app.settings.run_as_admin,
                                        tr("以管理员身份启动", "Run as Administrator"),
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                                ui.spacer();
                                if is_elevated {
                                    ui.badge(tr("已提权", "Elevated")).success();
                                }
                            });
                            if app.settings.run_as_admin && !is_elevated {
                                ui.row().w_fill().center().gap(8).children(|ui| {
                                    ui.text(tr(
                                        "下次启动将自动请求管理员权限",
                                        "Will request admin elevation on next launch",
                                    ))
                                    .text_sm()
                                    .muted()
                                    .w_fill();
                                    if ui
                                        .button(tr("立即提权重启", "Restart as Admin"))
                                        .small()
                                        .clicked()
                                    {
                                        do_relaunch_admin = true;
                                    }
                                });
                            }

                            if ui
                                .switch(
                                    &mut app.settings.launch_at_startup,
                                    tr("开机自动启动", "Launch at Windows Startup"),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                        });

                        ui.column().w_fill().gap(4).children(|ui| {
                            ui.text(tr("命令行工具 (CLI)", "Command-Line Tool (CLI)"));
                            if ui
                                .switch(
                                    &mut app.settings.cli_enabled,
                                    tr(
                                        "启用命令行工具（switchenv-cli）",
                                        "Enable Command-Line Tool (switchenv-cli)",
                                    ),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                            if app.settings.cli_enabled {
                                ui.text(tr(
                                    "已启用：可在终端使用 switchenv-cli list / status / use / off 查询与切换方案（仅显示变量名，不输出变量值）",
                                    "Enabled: use switchenv-cli list / status / use / off in terminal (displays key names only, never prints values)",
                                ))
                                .text_sm()
                                .muted()
                                .w_fill();
                            } else {
                                ui.text(tr(
                                    "未启用：命令行工具将拒绝查询与切换操作",
                                    "Disabled: CLI commands will be rejected until enabled",
                                ))
                                .text_sm()
                                .muted()
                                .w_fill();
                            }
                        });

                        ui.separator();

                        ui.column().w_fill().gap(6).children(|ui| {
                            ui.text(tr("Env被读审计", "Env Read Audit"));
                            if ui
                                .switch(
                                    &mut app.settings.env_audit_enabled,
                                    tr(
                                        "启用系统级与用户级 Env 被读日志记录",
                                        "Enable System & User Env Read Audit Logging",
                                    ),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                            if app.settings.env_audit_enabled {
                                if ui
                                    .switch(
                                        &mut app.settings.env_audit_sacl_offline,
                                        tr(
                                            "启用注册表 SACL 离线审计（退出期间由安全事件 4663 记录，关闭时自动还原）",
                                            "Enable Registry SACL Offline Audit (Security Event 4663 while exited; auto-restores on disable)",
                                        ),
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                                if ui
                                    .switch(
                                        &mut app.settings.env_audit_fold_self_check,
                                        tr(
                                            "折叠本程序常规后台冲突自检记录",
                                            "Hide SwitchEnv routine background conflict checks",
                                        ),
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                                if ui
                                    .switch(
                                        &mut app.settings.env_audit_filter_enabled,
                                        tr(
                                            "仅监控符合匹配规则的 Key（推荐，过滤常规系统噪音）",
                                            "Monitor matching keys only (recommended; filters OS noise)",
                                        ),
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                                if app.settings.env_audit_filter_enabled {
                                    if ui
                                        .switch(
                                            &mut app.settings.env_audit_watch_active_profile,
                                            tr(
                                                "环境方案启用的都监控（自动纳入当前生效方案的所有变量 Key）",
                                                "Monitor all keys from the active environment profile",
                                            ),
                                        )
                                        .changed()
                                    {
                                        changed = true;
                                    }
                                    let active_rules_n = app
                                        .settings
                                        .env_audit_rules
                                        .iter()
                                        .filter(|r| r.enabled)
                                        .count();
                                    ui.row().w_fill().center().gap(8).children(|ui| {
                                        let rule_summary = if is_en() {
                                            format!(
                                                "Enabled custom key match rules: {}",
                                                active_rules_n
                                            )
                                        } else {
                                            format!(
                                                "当前已启用自定义 Key 匹配规则：{} 条",
                                                active_rules_n
                                            )
                                        };
                                        ui.text(rule_summary).text_sm().muted().w_fill();
                                        if ui
                                            .button(tr("配置匹配规则…", "Edit Watch Rules…"))
                                            .small()
                                            .clicked()
                                        {
                                            jump_to_audit_rules = true;
                                            ui.close_dialog("settings_dialog");
                                        }
                                    });
                                }
                                ui.row().w_fill().center().gap(8).children(|ui| {
                                    ui.text(tr(
                                        "最大保留记录条数",
                                        "Max Retained Audit Entries",
                                    ))
                                    .text_sm()
                                    .muted()
                                    .w_fill();
                                    if ui
                                        .select(
                                            &mut app.settings.env_audit_max_entries,
                                            &[
                                                (2000usize, tr("2,000 条", "2,000 entries")),
                                                (5000usize, tr("5,000 条", "5,000 entries")),
                                                (10000usize, tr("10,000 条", "10,000 entries")),
                                                (20000usize, tr("20,000 条", "20,000 entries")),
                                            ],
                                        )
                                        .w(150)
                                        .changed()
                                    {
                                        changed = true;
                                    }
                                });
                            }
                        });

                        ui.separator();

                        // Security section: Data Encryption & Unlock Mode (1 / 2 / 3 parallel cards)
                        ui.column().w_fill().gap(2).children(|ui| {
                            ui.text(tr("数据加密与解锁方式", "Data Encryption & Unlock Mode"));
                            ui.text(tr(
                                "三种模式可随时无损切换，无需重加密本地数据库",
                                "Switch between 3 modes anytime without re-encrypting the database",
                            ))
                            .text_sm()
                            .muted()
                            .w_fill();
                        });

                        let is_dpapi = app.key_protection_mode.is_dpapi();
                        let is_master_password = app.key_protection_mode.is_master_password();
                        let is_usb_hidden_volume = app.key_protection_mode.is_usb_hidden_volume();

                        ui.column().w_fill().gap(8).children(|ui| {
                            // Card 1: 1. System Default (DPAPI)
                            let (c1_border, c1_bg) = if is_dpapi {
                                (theme.accent, theme.surface)
                            } else {
                                (theme.border, theme.background)
                            };
                            ui.column()
                                .w_fill()
                                .p(10)
                                .gap(4)
                                .rounded(6)
                                .border(1, c1_border)
                                .bg(c1_bg)
                                .children(|ui| {
                                    ui.row().w_fill().items_center().gap(6).children(|ui| {
                                        ui.text(tr(
                                            "1. 系统默认保护（DPAPI）",
                                            "1. System Default (DPAPI)",
                                        ));
                                        if is_dpapi {
                                            ui.badge(tr("当前启用", "Active")).primary();
                                        }
                                        ui.spacer();
                                        if !is_dpapi && !app.confirm_switch_dpapi {
                                            if ui
                                                .button(tr("切换至此", "Use Default"))
                                                .small()
                                                .clicked()
                                            {
                                                app.confirm_switch_dpapi = true;
                                            }
                                        }
                                    });

                                    ui.text(tr(
                                        "绑定当前 Windows 账户凭据保护主密钥，登录系统后无感自动解锁。",
                                        "Binds master key to current Windows user credentials; unlocks automatically.",
                                    ))
                                    .text_sm()
                                    .muted()
                                    .w_fill();

                                    if !is_dpapi && app.confirm_switch_dpapi {
                                        ui.column()
                                            .w_fill()
                                            .p(8)
                                            .gap(6)
                                            .rounded(6)
                                            .border(1, theme.warning)
                                            .bg(theme.surface)
                                            .children(|ui| {
                                                ui.text(tr(
                                                    "确认切回系统默认 DPAPI 模式？切换后在当前 Windows 账号下不再要求验证主密码或插入 U 盘。",
                                                    "Switch back to default Windows DPAPI mode? Master password or USB key will no longer be required under this account.",
                                                ))
                                                .text_sm()
                                                .w_fill();
                                                ui.row()
                                                    .w_fill()
                                                    .items_center()
                                                    .gap(6)
                                                    .children(|ui| {
                                                        ui.spacer();
                                                        if ui
                                                            .button(tr("取消", "Cancel"))
                                                            .small()
                                                            .ghost()
                                                            .clicked()
                                                        {
                                                            app.confirm_switch_dpapi = false;
                                                        }
                                                        if ui
                                                            .button(tr("确认切换", "Confirm Switch"))
                                                            .small()
                                                            .primary()
                                                            .clicked()
                                                        {
                                                            sec_action = Some(
                                                                SettingsSecurityAction::SwitchToDpapi,
                                                            );
                                                        }
                                                    });
                                            });
                                    }
                                });

                            // Card 2: 2. Master Password
                            let (c2_border, c2_bg) = if is_master_password {
                                (theme.accent, theme.surface)
                            } else {
                                (theme.border, theme.background)
                            };
                            ui.column()
                                .w_fill()
                                .p(10)
                                .gap(4)
                                .rounded(6)
                                .border(1, c2_border)
                                .bg(c2_bg)
                                .children(|ui| {
                                    ui.row().w_fill().items_center().gap(6).children(|ui| {
                                        ui.text(tr("2. 主密码加密", "2. Master Password"));
                                        if is_master_password {
                                            ui.badge(tr("当前启用", "Active"))
                                                .primary()
                                                .icon(IconName::ShieldCheck);
                                        }
                                        ui.spacer();
                                        let mp_lbl = if is_master_password {
                                            tr("修改密码…", "Change…")
                                        } else {
                                            tr("启用主密码…", "Enable…")
                                        };
                                        if ui
                                            .button(mp_lbl)
                                            .icon(IconName::LockKeyhole)
                                            .small()
                                            .clicked()
                                        {
                                            sec_action =
                                                Some(SettingsSecurityAction::OpenMasterPassword);
                                            ui.close_dialog("settings_dialog");
                                        }
                                    });

                                    ui.text(tr(
                                        "Argon2id + 本机 DPAPI 双重保护；电脑锁屏（Win+L）、睡眠、切换用户或注销重启后需重新验证主密码。",
                                        "Argon2id + local DPAPI protection; requires password after screen lock (Win+L), sleep, user switch, or sign-out/reboot.",
                                    ))
                                    .text_sm()
                                    .muted()
                                    .w_fill();

                                    if let KeyProtectionMode::MasterPassword { hint: Some(h) } =
                                        &app.key_protection_mode
                                    {
                                        if !h.is_empty() {
                                            let hint_txt = if is_en() {
                                                format!("Password hint: {}", h)
                                            } else {
                                                format!("密码提示：{}", h)
                                            };
                                            ui.text(hint_txt).text_sm().muted().w_fill();
                                        }
                                    }
                                });

                            // Card 3: 3. USB Hidden Partition
                            let (c3_border, c3_bg) = if is_usb_hidden_volume {
                                (theme.accent, theme.surface)
                            } else {
                                (theme.border, theme.background)
                            };
                            ui.column()
                                .w_fill()
                                .p(10)
                                .gap(4)
                                .rounded(6)
                                .border(1, c3_border)
                                .bg(c3_bg)
                                .children(|ui| {
                                    ui.row().w_fill().items_center().gap(6).children(|ui| {
                                        ui.text(tr(
                                            "3. U 盘隐藏分区加密",
                                            "3. USB Hidden Partition",
                                        ));
                                        if is_usb_hidden_volume {
                                            ui.badge(tr("当前启用", "Active"))
                                                .success()
                                                .icon(IconName::Usb);
                                            if app.usb_connected_volume.is_some() {
                                                ui.badge(tr("已连接", "Connected")).success();
                                            } else {
                                                ui.badge(tr("未连接", "Unplugged")).warning();
                                            }
                                        }
                                        ui.spacer();
                                        let usb_lbl = if is_usb_hidden_volume {
                                            tr("更换 U 盘…", "Change USB…")
                                        } else {
                                            tr("写入 U 盘…", "Provision USB…")
                                        };
                                        if ui
                                            .button(usb_lbl)
                                            .icon(IconName::Usb)
                                            .small()
                                            .clicked()
                                        {
                                            sec_action =
                                                Some(SettingsSecurityAction::OpenUsbWizard);
                                            ui.close_dialog("settings_dialog");
                                        }
                                    });

                                    ui.text(tr(
                                        "类 1Password 双因子：密钥写入 U 盘无盘符隐藏卷，插入可读、拔出即锁。",
                                        "1Password-style 2SKD: key stored on hidden USB volume; plug to read, unplug to lock.",
                                    ))
                                    .text_sm()
                                    .muted()
                                    .w_fill();

                                    if let KeyProtectionMode::UsbHiddenVolume {
                                        key_id,
                                        device_label,
                                    } = &app.key_protection_mode
                                    {
                                        let fid = format_usb_key_id(key_id);
                                        let dev_info = match device_label.as_deref() {
                                            Some(lbl) if !lbl.is_empty() => {
                                                format!("Key ID: {} · {}", fid, lbl)
                                            }
                                            _ => format!("Key ID: {}", fid),
                                        };
                                        ui.text(dev_info)
                                            .mono()
                                            .text_sm()
                                            .muted()
                                            .selectable()
                                            .w_fill();
                                    }
                                });

                            // Separate Cross-PC Key & Profile Sync card
                            ui.column()
                                .w_fill()
                                .p(10)
                                .gap(6)
                                .rounded(6)
                                .border(1, theme.border)
                                .bg(theme.surface)
                                .children(|ui| {
                                    ui.column().w_fill().gap(2).children(|ui| {
                                        ui.text(tr(
                                            "跨电脑密钥与方案同步",
                                            "Cross-PC Key & Profile Sync",
                                        ));
                                        ui.text(tr(
                                            "导出加密密钥包（.swenvkey 或写入 U 盘隐藏卷）到其他电脑配对使用",
                                            "Export encrypted key bundle (.swenvkey or USB hidden volume) to pair another PC",
                                        ))
                                        .text_sm()
                                        .muted()
                                        .w_fill();
                                    });

                                    ui.row().w_fill().gap(8).children(|ui| {
                                        if ui
                                            .button(tr(
                                                "导出密钥到其他电脑…",
                                                "Export Key to Another PC…",
                                            ))
                                            .icon(IconName::Upload)
                                            .small()
                                            .clicked()
                                        {
                                            sec_action =
                                                Some(SettingsSecurityAction::OpenKeyExport);
                                            ui.close_dialog("settings_dialog");
                                        }
                                        if ui
                                            .button(tr(
                                                "导入其他电脑密钥…",
                                                "Import Key from Another PC…",
                                            ))
                                            .icon(IconName::Download)
                                            .small()
                                            .clicked()
                                        {
                                            sec_action =
                                                Some(SettingsSecurityAction::OpenKeyImport);
                                            ui.close_dialog("settings_dialog");
                                        }
                                    });
                                });
                        });
                    });
                });

                // Fixed footer outside scroll area so Close button is never clipped
                ui.separator();
                ui.row().w_fill().children(|ui| {
                    ui.spacer();
                    if ui.button(tr("关闭", "Close")).primary().clicked() {
                        app.confirm_switch_dpapi = false;
                        ui.close_dialog("settings_dialog");
                    }
                });
            });
        });

    if let Some(action) = sec_action {
        app.confirm_switch_dpapi = false;
        match action {
            SettingsSecurityAction::OpenMasterPassword => {
                app.begin_master_password_dialog();
                ui.request_repaint();
            }
            SettingsSecurityAction::OpenUsbWizard => {
                app.begin_usb_wizard();
                ui.request_repaint();
            }
            SettingsSecurityAction::OpenKeyExport => {
                app.begin_key_transfer(KeyTransferTab::Export);
                ui.request_repaint();
            }
            SettingsSecurityAction::OpenKeyImport => {
                app.begin_key_transfer(KeyTransferTab::Import);
                ui.request_repaint();
            }
            SettingsSecurityAction::SwitchToDpapi => {
                app.worker.send(WorkerCommand::SwitchToDpapiMode);
            }
        }
    }

    if lang_changed {
        app.sync_tray();
    }
    if changed {
        app.worker.send(WorkerCommand::SaveSettings {
            settings: app.settings.clone(),
        });
    }
    if jump_to_audit_rules {
        app.confirm_switch_dpapi = false;
        app.view = WorkspaceView::EnvAudit;
        app.env_audit_rules_expanded = true;
        app.env_audit_rule_error = None;
        app.worker.send(WorkerCommand::LoadEnvAuditLogs {
            force_offline_sync: false,
        });
        ui.request_repaint();
    }
    if do_relaunch_admin {
        app.trigger_relaunch_as_admin(ui);
    }
}

pub fn render_restore_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();
    let mut confirm_action: Option<WorkerCommand> = None;
    let mut close_it = false;

    let w = dialog_width(ui, 580.0);
    ui.dialog("restore_dialog")
        .title(tr("恢复备份", "Restore Backup"))
        .children(|ui| {
            ui.column().w(w).gap(10).children(|ui| {
                match app.restore_preview.as_ref() {
                    Some(RestorePreviewData::ProfileContent {
                        profile_id,
                        profile_name,
                        backup_revision,
                        backup_text,
                        backup_path_entries,
                        current_text,
                        current_path_entries,
                    }) => {
                        let subtitle = if is_en() {
                            format!(
                                "Restore previous content of \"{}\" (v{}; updates draft only, active environment unchanged)",
                                profile_name, backup_revision
                            )
                        } else {
                            format!(
                                "恢复「{}」修改前的内容（v{}，仅修改编辑态，当前生效环境不变）",
                                profile_name, backup_revision
                            )
                        };
                        ui.text(subtitle).muted();

                        let identical = backup_text == current_text
                            && backup_path_entries == current_path_entries;

                        let empty_lbl = tr("（空）", "(empty)");
                        // Side-by-side 2-column comparison matching prototype .se-compare-grid
                        ui.row().w_fill().gap(10).children(|ui| {
                            ui.column()
                                .w_fill()
                                .p(10)
                                .gap(6)
                                .rounded(6)
                                .border(1, theme.border)
                                .bg(theme.surface)
                                .children(|ui| {
                                    ui.text(tr("当前内容", "Current Content")).muted();
                                    let cur_disp = if current_text.is_empty() {
                                        empty_lbl.to_string()
                                    } else {
                                        current_text.clone()
                                    };
                                    ui.text(cur_disp).mono().w_fill().selectable();
                                });
                            ui.column()
                                .w_fill()
                                .p(10)
                                .gap(6)
                                .rounded(6)
                                .border(1, theme.border)
                                .bg(theme.surface)
                                .children(|ui| {
                                    ui.text(tr("将恢复的备份内容", "Backup Content to Restore"))
                                        .muted();
                                    let bak_disp = if backup_text.is_empty() {
                                        empty_lbl.to_string()
                                    } else {
                                        backup_text.clone()
                                    };
                                    ui.text(bak_disp).mono().w_fill().selectable();
                                });
                        });

                        ui.row().w_fill().gap(8).children(|ui| {
                            ui.spacer();
                            if ui.button(tr("取消", "Cancel")).clicked() {
                                close_it = true;
                            }
                            if ui
                                .button(tr("确认恢复", "Confirm Restore"))
                                .primary()
                                .disabled(identical)
                                .clicked()
                            {
                                confirm_action = Some(WorkerCommand::ExecuteRestoreProfile {
                                    profile_id: profile_id.clone(),
                                    raw_text: backup_text.clone(),
                                    path_entries: backup_path_entries.clone(),
                                    from_revision: *backup_revision,
                                });
                                close_it = true;
                            }
                        });
                    }
                    Some(RestorePreviewData::EnvSnapshot { description, plan }) => {
                        let subtitle = if is_en() {
                            format!(
                                "Restore \"{}\" · {}",
                                description,
                                if plan.diffs.is_empty() {
                                    "No changes".to_string()
                                } else {
                                    format!("{} user change(s)", plan.diffs.len())
                                }
                            )
                        } else {
                            format!(
                                "恢复「{}」· {}",
                                description,
                                if plan.diffs.is_empty() {
                                    "变量值无变化".to_string()
                                } else {
                                    format!("{} 项用户级变更", plan.diffs.len())
                                }
                            )
                        };
                        ui.text(subtitle).muted();

                        if plan.diffs.is_empty() {
                            ui.text(tr(
                                "当前用户级环境变量与该备份完全一致。",
                                "Current user environment variables already match this backup.",
                            ))
                            .muted();
                        } else {
                            // 3-column diff table matching prototype lines 2492-2522
                            ui.column()
                                .w_fill()
                                .rounded(6)
                                .border(1, theme.border)
                                .children(|ui| {
                                    ui.row()
                                        .w_fill()
                                        .px(8)
                                        .py(6)
                                        .gap(8)
                                        .bg(theme.surface)
                                        .children(|ui| {
                                            ui.column().w(140).children(|ui| {
                                                ui.text(tr("变量名", "Name")).muted();
                                            });
                                            ui.column().w_fill().children(|ui| {
                                                ui.text(tr("当前值", "Current")).muted();
                                            });
                                            ui.column().w_fill().children(|ui| {
                                                ui.text(tr("恢复后", "After Restore")).muted();
                                            });
                                        });
                                    for d in &plan.diffs {
                                        ui.row()
                                            .w_fill()
                                            .px(8)
                                            .py(6)
                                            .gap(8)
                                            .border(1, theme.border)
                                            .children(|ui| {
                                                ui.column().w(140).min_w(0).children(|ui| {
                                                    ui.text(&d.key).mono().w_fill().selectable();
                                                });
                                                ui.column().w_fill().min_w(0).children(|ui| {
                                                    ui.text(d.before.display())
                                                        .mono()
                                                        .text_color(theme.danger)
                                                        .w_fill()
                                                        .selectable();
                                                });
                                                ui.column().w_fill().min_w(0).children(|ui| {
                                                    ui.text(d.after.display())
                                                        .mono()
                                                        .text_color(theme.success)
                                                        .w_fill()
                                                        .selectable();
                                                });
                                            });
                                    }
                                });
                        }
                        ui.row().w_fill().gap(8).children(|ui| {
                            ui.spacer();
                            if ui.button(tr("取消", "Cancel")).clicked() {
                                close_it = true;
                            }
                            if ui
                                .button(tr("确认恢复", "Confirm Restore"))
                                .primary()
                                .disabled(!plan.blocked_reasons.is_empty() || plan.diffs.is_empty())
                                .clicked()
                            {
                                let summary = if is_en() {
                                    format!("Restore environment from backup: {}", description)
                                } else {
                                    format!("从备份恢复环境：{}", description)
                                };
                                confirm_action = Some(WorkerCommand::ExecutePlan {
                                    plan: plan.clone(),
                                    kind: HistoryActionKind::EnvRestore,
                                    summary,
                                });
                                close_it = true;
                            }
                        });
                    }
                    Some(RestorePreviewData::SystemSnapshot {
                        description,
                        diffs,
                        values,
                    }) => {
                        let subtitle = if is_en() {
                            format!(
                                "Restore system backup \"{}\" · {} (requires Administrator)",
                                description,
                                if diffs.is_empty() {
                                    "No changes".to_string()
                                } else {
                                    format!("{} system change(s)", diffs.len())
                                }
                            )
                        } else {
                            format!(
                                "恢复系统级备份「{}」· {}（需管理员权限）",
                                description,
                                if diffs.is_empty() {
                                    "变量值无变化".to_string()
                                } else {
                                    format!("{} 项系统级变更", diffs.len())
                                }
                            )
                        };
                        ui.text(subtitle).muted();

                        if diffs.is_empty() {
                            ui.text(tr(
                                "当前系统级环境变量与该备份完全一致。",
                                "Current system environment variables already match this backup.",
                            ))
                            .muted();
                        } else {
                            ui.scroll()
                                .w_fill()
                                .h(260)
                                .rounded(6)
                                .border(1, theme.border)
                                .children(|ui| {
                                    ui.column().w_fill().children(|ui| {
                                        ui.row()
                                            .w_fill()
                                            .px(8)
                                            .py(6)
                                            .gap(8)
                                            .bg(theme.surface)
                                            .children(|ui| {
                                                ui.column().w(140).children(|ui| {
                                                    ui.text(tr("变量名", "Name")).muted();
                                                });
                                                ui.column().w_fill().min_w(0).children(|ui| {
                                                    ui.text(tr("当前系统值", "Current System"))
                                                        .muted();
                                                });
                                                ui.column().w_fill().min_w(0).children(|ui| {
                                                    ui.text(tr("恢复后", "After Restore")).muted();
                                                });
                                            });
                                        for d in diffs {
                                            ui.row()
                                                .w_fill()
                                                .px(8)
                                                .py(6)
                                                .gap(8)
                                                .border(1, theme.border)
                                                .children(|ui| {
                                                    ui.column().w(140).min_w(0).children(|ui| {
                                                        ui.text(&d.key).mono().w_fill().selectable();
                                                    });
                                                    ui.column().w_fill().min_w(0).children(|ui| {
                                                        ui.text(d.before.display())
                                                            .mono()
                                                            .text_color(theme.danger)
                                                            .w_fill()
                                                            .selectable();
                                                    });
                                                    ui.column().w_fill().min_w(0).children(|ui| {
                                                        ui.text(d.after.display())
                                                            .mono()
                                                            .text_color(theme.success)
                                                            .w_fill()
                                                            .selectable();
                                                    });
                                                });
                                        }
                                    });
                                });
                        }
                        ui.row().w_fill().gap(8).children(|ui| {
                            ui.spacer();
                            if ui.button(tr("取消", "Cancel")).clicked() {
                                close_it = true;
                            }
                            if ui
                                .button(tr("确认恢复系统变量", "Confirm System Restore"))
                                .primary()
                                .disabled(diffs.is_empty())
                                .clicked()
                            {
                                confirm_action =
                                    Some(WorkerCommand::ExecuteRestoreSystemSnapshot {
                                        description: description.clone(),
                                        values: values.clone(),
                                    });
                                close_it = true;
                            }
                        });
                    }
                    None => {
                        ui.text(tr("无可恢复的备份数据。", "No restorable backup data."))
                            .muted();
                    }
                }
            });
            if close_it {
                ui.close_dialog("restore_dialog");
            }
        });

    if let Some(cmd) = confirm_action {
        app.restore_preview = None;
        app.worker.send(cmd);
    } else if close_it {
        app.restore_preview = None;
    }
}

// ============================================================================
// 8. Export & Import Dialogs (Selectable Keys)
// ============================================================================

pub fn render_export_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();
    let mut trigger_save_dialog = false;

    let w = dialog_width(ui, 540.0);
    ui.dialog("export_dialog")
        .title(tr("导出环境配置（可选择 Key）", "Export Environment Config"))
        .children(|ui| {
            let total = app.export_state.items.len()
                + usize::from(!app.export_state.path_entries.is_empty());
            let selected_count = app.export_state.items.iter().filter(|i| i.selected).count()
                + usize::from(
                    !app.export_state.path_entries.is_empty() && app.export_state.include_path,
                );

            ui.column().w(w).gap(10).children(|ui| {
                let src_line = if is_en() {
                    format!(
                        "Source: {} · Select variable keys to export",
                        app.export_state.source_name
                    )
                } else {
                    format!(
                        "来源：{} · 请勾选要导出的环境变量 Key",
                        app.export_state.source_name
                    )
                };
                ui.text(src_line).muted();

                ui.row().w_fill().center().gap(8).children(|ui| {
                    ui.text(tr("导出格式", "Format")).muted();
                    ui.select(
                        &mut app.export_state.format,
                        &[
                            (ExportFormat::Env, tr(".env 文本格式", ".env Text Format")),
                            (
                                ExportFormat::Json,
                                tr(".json 结构化格式", ".json Structured Format"),
                            ),
                        ],
                    )
                    .w(180)
                    .small();
                    ui.spacer();
                    if ui.button(tr("全选", "All")).small().ghost().clicked() {
                        for item in &mut app.export_state.items {
                            item.selected = true;
                        }
                        if !app.export_state.path_entries.is_empty() {
                            app.export_state.include_path = true;
                        }
                    }
                    if ui.button(tr("全不选", "None")).small().ghost().clicked() {
                        for item in &mut app.export_state.items {
                            item.selected = false;
                        }
                        app.export_state.include_path = false;
                    }
                    let sel_txt = if is_en() {
                        format!("Selected {} / {}", selected_count, total)
                    } else {
                        format!("已选 {} / {} 项", selected_count, total)
                    };
                    ui.text(sel_txt).muted();
                });

                // Scrollable checkbox list of keys
                ui.scroll()
                    .w_fill()
                    .h(260)
                    .rounded(6)
                    .border(1, theme.border)
                    .bg(theme.surface)
                    .children(|ui| {
                        ui.column().w_fill().p(8).gap(6).children(|ui| {
                            for (idx, item) in app.export_state.items.iter_mut().enumerate() {
                                let label = match &item.action {
                                    VarAction::Set { key, value } => {
                                        let preview = if value.chars().count() > 50 {
                                            format!("{}…", value.chars().take(50).collect::<String>())
                                        } else {
                                            value.clone()
                                        };
                                        format!("{} = {}", key, preview)
                                    }
                                    VarAction::Unset { key } => {
                                        if is_en() {
                                            format!("{} (unset user value)", key)
                                        } else {
                                            format!("{} （移除用户值）", key)
                                        }
                                    }
                                };
                                ui.key(("exp_item", idx), |ui| {
                                    ui.checkbox(&mut item.selected, label);
                                });
                            }
                            if !app.export_state.path_entries.is_empty() {
                                let p_label = if is_en() {
                                    format!(
                                        "PATH ({} prepend dir(s))",
                                        app.export_state.path_entries.len()
                                    )
                                } else {
                                    format!(
                                        "PATH（前置 {} 个目录）",
                                        app.export_state.path_entries.len()
                                    )
                                };
                                ui.checkbox(&mut app.export_state.include_path, p_label);
                            }
                        });
                    });

                ui.row().w_fill().gap(8).children(|ui| {
                    ui.spacer();
                    if ui.button(tr("取消", "Cancel")).clicked() {
                        ui.close_dialog("export_dialog");
                    }
                    if ui
                        .button(tr("导出到文件…", "Export to File…"))
                        .icon(IconName::Upload)
                        .primary()
                        .disabled(selected_count == 0)
                        .clicked()
                    {
                        trigger_save_dialog = true;
                        ui.close_dialog("export_dialog");
                    }
                });
            });
        });

    if trigger_save_dialog {
        let (ext, filter_name) = match app.export_state.format {
            ExportFormat::Env => ("env", tr("Env 配置文件", "Env Config File")),
            ExportFormat::Json => ("json", tr("JSON 配置文件", "JSON Config File")),
        };
        let default_name = format!("{}.{}", app.export_state.source_name, ext);
        ui.show_file_dialog(
            "export_config_file",
            FileDialog::save_file()
                .title(tr("保存导出的环境配置", "Save Exported Environment Config"))
                .file_name(default_name)
                .filter(filter_name, &[ext]),
        );
    }
}

pub fn render_import_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();
    let existing_keys: HashSet<String> = app
        .selected_profile()
        .and_then(|p| parse_profile_text_with_path(&p.raw_text).ok())
        .map(|parsed| {
            parsed
                .actions
                .into_iter()
                .map(|a| normalize_key(a.key()))
                .collect()
        })
        .unwrap_or_default();

    let mut do_commit = false;

    let w = dialog_width(ui, 560.0);
    ui.dialog("import_dialog")
        .title(tr("导入环境配置（可选择 Key）", "Import Environment Config"))
        .children(|ui| {
            let total = app.import_state.items.len()
                + usize::from(!app.import_state.path_entries.is_empty());
            let selected_count = app.import_state.items.iter().filter(|i| i.selected).count()
                + usize::from(
                    !app.import_state.path_entries.is_empty() && app.import_state.include_path,
                );

            ui.column().w(w).gap(10).children(|ui| {
                let file_line = if is_en() {
                    format!(
                        "File: {} · Select variable keys to import",
                        app.import_state.file_label
                    )
                } else {
                    format!(
                        "文件：{} · 勾选要导入的环境变量 Key",
                        app.import_state.file_label
                    )
                };
                ui.text(file_line).muted();

                ui.row().w_fill().center().gap(8).children(|ui| {
                    ui.text(tr("导入方式", "Import Mode")).muted();
                    ui.select(
                        &mut app.import_state.target_mode,
                        &[
                            (
                                ImportTargetMode::MergeCurrent,
                                tr("合并到当前方案", "Merge into Current Profile"),
                            ),
                            (
                                ImportTargetMode::CreateNew,
                                tr("作为新方案导入", "Import as New Profile"),
                            ),
                        ],
                    )
                    .w(170)
                    .small();
                    if app.import_state.target_mode == ImportTargetMode::CreateNew {
                        ui.text_input(&mut app.import_state.new_profile_name)
                            .placeholder(tr("新方案名称", "New profile name"))
                            .w_fill()
                            .small();
                    }
                });

                ui.row().w_fill().center().gap(8).children(|ui| {
                    if ui.button(tr("全选", "All")).small().ghost().clicked() {
                        for item in &mut app.import_state.items {
                            item.selected = true;
                        }
                        if !app.import_state.path_entries.is_empty() {
                            app.import_state.include_path = true;
                        }
                    }
                    if ui.button(tr("全不选", "None")).small().ghost().clicked() {
                        for item in &mut app.import_state.items {
                            item.selected = false;
                        }
                        app.import_state.include_path = false;
                    }
                    ui.spacer();
                    let sel_txt = if is_en() {
                        format!("Selected {} / {}", selected_count, total)
                    } else {
                        format!("已选 {} / {} 项", selected_count, total)
                    };
                    ui.text(sel_txt).muted();
                });

                ui.scroll()
                    .w_fill()
                    .h(250)
                    .rounded(6)
                    .border(1, theme.border)
                    .bg(theme.surface)
                    .children(|ui| {
                        ui.column().w_fill().p(8).gap(6).children(|ui| {
                            let is_merge =
                                app.import_state.target_mode == ImportTargetMode::MergeCurrent;
                            for (idx, item) in app.import_state.items.iter_mut().enumerate() {
                                let exists = is_merge
                                    && existing_keys.contains(&normalize_key(item.action.key()));
                                let label = match &item.action {
                                    VarAction::Set { key, value } => {
                                        let preview = if value.chars().count() > 44 {
                                            format!("{}…", value.chars().take(44).collect::<String>())
                                        } else {
                                            value.clone()
                                        };
                                        format!("{} = {}", key, preview)
                                    }
                                    VarAction::Unset { key } => {
                                        if is_en() {
                                            format!("{} (unset user value)", key)
                                        } else {
                                            format!("{} （移除用户值）", key)
                                        }
                                    }
                                };
                                ui.key(("imp_item", idx), |ui| {
                                    ui.row().w_fill().center().gap(6).children(|ui| {
                                        ui.checkbox(&mut item.selected, label);
                                        ui.spacer();
                                        if exists {
                                            ui.badge(tr("覆盖已有", "Overwrite")).warning();
                                        } else {
                                            ui.badge(tr("新增", "Add")).success();
                                        }
                                    });
                                });
                            }
                            if !app.import_state.path_entries.is_empty() {
                                let p_label = if is_en() {
                                    format!(
                                        "PATH ({} dir(s))",
                                        app.import_state.path_entries.len()
                                    )
                                } else {
                                    format!(
                                        "PATH（{} 个目录）",
                                        app.import_state.path_entries.len()
                                    )
                                };
                                ui.checkbox(&mut app.import_state.include_path, p_label);
                            }
                        });
                    });

                if let Some(ref err) = app.import_state.error {
                    ui.text(err).text_color(theme.danger);
                }

                ui.row().w_fill().gap(8).children(|ui| {
                    ui.spacer();
                    if ui.button(tr("取消", "Cancel")).clicked() {
                        ui.close_dialog("import_dialog");
                    }
                    if ui
                        .button(tr("确认导入", "Confirm Import"))
                        .icon(IconName::Download)
                        .primary()
                        .disabled(selected_count == 0)
                        .clicked()
                    {
                        do_commit = true;
                    }
                });
            });
            if do_commit && app.commit_import() {
                ui.close_dialog("import_dialog");
            }
        });
}

// ============================================================================
// 9. Full Value Detail / Quick-Edit Dialog & Raw History Backup Content Dialog
// ============================================================================

pub fn render_value_detail_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();
    let mut trigger_edit: Option<ValueDetailState> = None;

    let w = dialog_width(ui, 580.0);
    ui.dialog("value_detail_dialog")
        .title(tr("变量完整值", "Full Variable Value"))
        .children(|ui| {
            let Some(detail) = app.value_detail.clone() else {
                ui.text(tr("无内容", "Empty")).muted();
                return;
            };
            let can_edit = !matches!(detail.origin, ValueDetailOrigin::EffectiveReadOnly);

            ui.column().w(w).gap(10).children(|ui| {
                ui.row().w_fill().items_center().gap(8).children(|ui| {
                    ui.text(&detail.key).mono().truncate().selectable();
                    match detail.origin {
                        ValueDetailOrigin::EffectiveReadOnly => {
                            ui.badge(tr("当前生效 · 只读", "Effective · Read-Only"));
                        }
                        ValueDetailOrigin::DirectEnv { scope, .. } => {
                            if scope == EnvScope::System {
                                ui.badge(tr("系统级", "System")).warning();
                            } else {
                                ui.badge(tr("用户级", "User")).primary();
                            }
                        }
                        ValueDetailOrigin::ProfileVar => {
                            ui.badge(tr("方案变量", "Profile Variable")).primary();
                        }
                    }
                    ui.spacer();
                    let char_cnt = if is_en() {
                        format!("{} chars", detail.value.chars().count())
                    } else {
                        format!("{} 字符", detail.value.chars().count())
                    };
                    ui.text(char_cnt).muted();
                });

                let empty_entry = tr("（空条目）", "(empty entry)");
                ui.scroll()
                    .w_fill()
                    .h(300)
                    .rounded(6)
                    .border(1, theme.border)
                    .bg(theme.surface)
                    .children(|ui| {
                        ui.column().w_fill().min_w(0).p(10).gap(4).children(|ui| {
                            if detail.key.eq_ignore_ascii_case("PATH") {
                                for (i, seg) in split_path_raw(&detail.value).iter().enumerate() {
                                    ui.text(format!(
                                        "{}. {}",
                                        i + 1,
                                        if seg.is_empty() {
                                            empty_entry
                                        } else {
                                            seg.as_str()
                                        }
                                    ))
                                    .mono()
                                    .w_fill()
                                    .selectable();
                                }
                            } else {
                                ui.text(&detail.value).mono().w_fill().selectable();
                            }
                        });
                    });

                ui.row().w_fill().gap(8).children(|ui| {
                    ui.spacer();
                    if can_edit {
                        if ui
                            .button(tr("编辑此变量", "Edit Variable"))
                            .icon(IconName::Edit)
                            .clicked()
                        {
                            trigger_edit = Some(detail.clone());
                            ui.close_dialog("value_detail_dialog");
                        }
                    }
                    if ui.button(tr("关闭", "Close")).primary().clicked() {
                        ui.close_dialog("value_detail_dialog");
                    }
                });
            });
        });

    if let Some(detail) = trigger_edit {
        match detail.origin {
            ValueDetailOrigin::DirectEnv { scope, reg_type } => {
                let edit_val = if detail.key.eq_ignore_ascii_case("PATH") {
                    split_path_raw(&detail.value).join("\n")
                } else {
                    detail.value
                };
                app.direct_env_form = DirectEnvFormState {
                    open: true,
                    scope,
                    original_key: Some(detail.key.clone()),
                    key: detail.key,
                    value: edit_val,
                    reg_type: if reg_type.is_supported() {
                        reg_type
                    } else {
                        RegType::Sz
                    },
                    error: None,
                };
                app.open_direct_env_dialog = true;
            }
            ValueDetailOrigin::ProfileVar => {
                app.var_form = VarFormState {
                    open: true,
                    editing_original_key: Some(detail.key.clone()),
                    key: detail.key,
                    op: VarOp::Set,
                    value: detail.value,
                    error: None,
                    show_path_link: false,
                };
                app.open_var_form_dialog = true;
            }
            ValueDetailOrigin::EffectiveReadOnly => {}
        }
    }
}

pub fn render_backup_view_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();

    let w = dialog_width(ui, 620.0);
    ui.dialog("backup_view_dialog")
        .title(tr(
            "历史备份原始内容（已后量子解密）",
            "Backup Snapshot Contents (PQC Decrypted)",
        ))
        .children(|ui| {
            let Some(inspect) = app.backup_inspect.clone() else {
                ui.text(tr("无备份内容", "No backup content")).muted();
                return;
            };

            ui.column().w(w).gap(10).children(|ui| {
                ui.text(&inspect.title).muted().w_fill();

                ui.scroll()
                    .w_fill()
                    .h(360)
                    .rounded(6)
                    .border(1, theme.border)
                    .bg(theme.surface)
                    .children(|ui| {
                        ui.column().w_fill().min_w(0).p(10).gap(8).children(|ui| {
                            match &inspect.payload {
                                BackupPayload::ProfileContent {
                                    profile_name,
                                    revision,
                                    raw_text,
                                    path_entries,
                                    ..
                                } => {
                                    ui.row().gap(6).center().children(|ui| {
                                        ui.badge(tr("方案内容备份", "Profile Content Backup"))
                                            .primary();
                                        ui.text(format!("{} · v{}", profile_name, revision));
                                    });
                                    ui.text(if raw_text.is_empty() {
                                        tr("（空文本）", "(empty)")
                                    } else {
                                        raw_text.as_str()
                                    })
                                    .mono()
                                    .w_fill()
                                    .selectable();
                                    if !path_entries.is_empty() {
                                        ui.text(tr("Path 前置目录：", "Path Prepend Entries:"))
                                            .muted();
                                        for seg in path_entries {
                                            ui.text(seg).mono().w_fill().selectable();
                                        }
                                    }
                                }
                                BackupPayload::UserEnvSnapshot {
                                    description,
                                    values,
                                    ..
                                } => {
                                    ui.row().gap(6).center().children(|ui| {
                                        ui.badge(tr(
                                            "用户级环境快照 (HKCU)",
                                            "User Env Snapshot (HKCU)",
                                        ))
                                        .primary();
                                        let total_txt = if is_en() {
                                            format!("{} item(s)", values.len())
                                        } else {
                                            format!("共 {} 项", values.len())
                                        };
                                        ui.text(total_txt).muted();
                                    });
                                    ui.text(description).muted().w_fill();
                                    render_backup_kv_list(ui, values, theme.border);
                                }
                                BackupPayload::SystemEnvSnapshot {
                                    description,
                                    values,
                                } => {
                                    ui.row().gap(6).center().children(|ui| {
                                        ui.badge(tr(
                                            "系统级环境快照 (HKLM)",
                                            "System Env Snapshot (HKLM)",
                                        ))
                                        .warning();
                                        let total_txt = if is_en() {
                                            format!("{} item(s)", values.len())
                                        } else {
                                            format!("共 {} 项", values.len())
                                        };
                                        ui.text(total_txt).muted();
                                    });
                                    ui.text(description).muted().w_fill();
                                    render_backup_kv_list(ui, values, theme.border);
                                }
                            }
                        });
                    });

                ui.row().w_fill().children(|ui| {
                    ui.spacer();
                    if ui.button(tr("关闭", "Close")).primary().clicked() {
                        ui.close_dialog("backup_view_dialog");
                    }
                });
            });
        });
}

fn render_backup_kv_list(
    ui: &mut Ui<'_>,
    values: &std::collections::BTreeMap<String, BaselineValue>,
    border_col: cpui::Color,
) {
    if values.is_empty() {
        ui.text(tr("（快照中无变量记录）", "(No variables in snapshot)"))
            .muted();
        return;
    }
    let empty_entry = tr("（空条目）", "(empty entry)");
    for (norm, val) in values {
        let (key_name, missing, raw_str) = match val {
            BaselineValue::Present(v) => (
                v.name.clone(),
                false,
                v.decode_string().unwrap_or_else(|| v.display_value()),
            ),
            BaselineValue::Missing => (
                norm.clone(),
                true,
                tr("（原不存在）", "(previously unset)").to_string(),
            ),
        };
        ui.column()
            .w_fill()
            .min_w(0)
            .p(8)
            .gap(4)
            .rounded(5)
            .border(1, border_col)
            .children(|ui| {
                ui.row().w_fill().gap(6).items_center().children(|ui| {
                    ui.text(&key_name).mono().truncate().selectable();
                    if missing {
                        ui.badge(tr("未设置", "Unset"));
                    }
                });
                if key_name.eq_ignore_ascii_case("PATH") && !matches!(val, BaselineValue::Missing)
                {
                    for seg in split_path_raw(&raw_str) {
                        ui.text(if seg.is_empty() {
                            empty_entry
                        } else {
                            seg.as_str()
                        })
                        .mono()
                        .muted()
                        .w_fill()
                        .selectable();
                    }
                } else {
                    ui.text(&raw_str).mono().muted().w_fill().selectable();
                }
            });
    }
}

pub fn render_var_form_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();
    let is_edit = app.var_form.editing_original_key.is_some();
    let title = if is_edit {
        tr("编辑变量", "Edit Variable")
    } else {
        tr("新增变量", "Add Variable")
    };
    let w = dialog_width(ui, 480.0);

    ui.dialog("var_form_dialog")
        .title(title)
        .children(|ui| {
            let mut do_save = false;
            let mut do_delete = false;
            let mut do_cancel = false;
            let mut open_path = false;

            ui.column().w(w).gap(10).children(|ui| {
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text(tr("变量名", "Variable Name")).muted();
                    ui.text_input(&mut app.var_form.key)
                        .placeholder("APP_MODE")
                        .w_fill();
                });
                let val_len = app.var_form.value.chars().count();
                let over_limit = val_len > crate::core::path::MAX_ENV_VALUE_LEN;
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.row().w_fill().items_center().children(|ui| {
                        ui.text(tr("变量值", "Value")).muted();
                        ui.spacer();
                        let counter = ui.text(format!("{} / 8,191", val_len)).text_sm();
                        if over_limit {
                            counter.text_color(theme.danger);
                        } else {
                            counter.muted();
                        }
                    });
                    ui.textarea(&mut app.var_form.value)
                        .multiline(4)
                        .placeholder("development")
                        .w_fill()
                        .disabled(app.var_form.op == VarOp::Unset);
                });

                if let Some(err) = app.var_form.error.clone() {
                    let show_path_link = app.var_form.show_path_link;
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text(&err).text_color(theme.danger).w_fill();
                        if show_path_link {
                            if ui
                                .button(tr("打开 Path 编辑器", "Open Path Editor"))
                                .small()
                                .clicked()
                            {
                                open_path = true;
                            }
                        }
                    });
                }

                ui.row().w_fill().gap(8).children(|ui| {
                    if is_edit {
                        if ui
                            .button(tr("删除变量", "Delete"))
                            .danger()
                            .small()
                            .clicked()
                        {
                            do_delete = true;
                        }
                    }
                    ui.spacer();
                    if ui.button(tr("取消", "Cancel")).small().clicked() {
                        do_cancel = true;
                    }
                    if ui
                        .button(tr("保存变量", "Save Variable"))
                        .primary()
                        .small()
                        .disabled(over_limit)
                        .clicked()
                    {
                        do_save = true;
                    }
                });
            });

            if open_path {
                app.var_form = VarFormState::default();
                ui.close_dialog("var_form_dialog");
                app.open_path_editor();
            } else if do_cancel {
                app.var_form = VarFormState::default();
                ui.close_dialog("var_form_dialog");
            } else if do_delete {
                app.apply_var_form_delete();
                ui.close_dialog("var_form_dialog");
            } else if do_save {
                app.apply_var_form_save();
                if !app.var_form.open {
                    ui.close_dialog("var_form_dialog");
                }
            }
        });
}

pub fn render_direct_env_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();
    let is_edit = app.direct_env_form.original_key.is_some();
    let scope_label = app.direct_env_form.scope.label();
    let title = if is_en() {
        format!(
            "{} {} Variable",
            if is_edit { "Edit" } else { "Add" },
            scope_label
        )
    } else {
        format!(
            "{}{}变量",
            if is_edit { "编辑" } else { "新增" },
            scope_label
        )
    };
    let w = dialog_width(ui, 520.0);

    ui.dialog("direct_env_dialog")
        .title(title)
        .children(|ui| {
            let is_path = app.direct_env_form.key.trim().eq_ignore_ascii_case("PATH");
            let mut do_save = false;
            let mut do_delete = false;
            let mut do_cancel = false;

            ui.column().w(w).gap(10).children(|ui| {
                ui.row().w_fill().items_center().gap(6).children(|ui| {
                    if app.direct_env_form.scope == EnvScope::System {
                        ui.badge(tr("系统级 (HKLM)", "System (HKLM)")).warning();
                    } else {
                        ui.badge(tr("用户级 (HKCU)", "User (HKCU)")).primary();
                    }
                });

                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text(tr("变量名", "Variable Name")).muted();
                    ui.text_input(&mut app.direct_env_form.key)
                        .placeholder(tr("例如：JAVA_HOME", "e.g., JAVA_HOME"))
                        .w_fill();
                });

                let effective_len = if is_path && app.direct_env_form.value.contains('\n') {
                    app.direct_env_form
                        .value
                        .lines()
                        .map(|l| l.trim())
                        .filter(|l| !l.is_empty())
                        .collect::<Vec<_>>()
                        .join(";")
                        .chars()
                        .count()
                } else {
                    app.direct_env_form.value.chars().count()
                };
                let over_limit = effective_len > crate::core::path::MAX_ENV_VALUE_LEN;

                ui.column().w_fill().gap(4).children(|ui| {
                    ui.row().w_fill().items_center().children(|ui| {
                        if is_path {
                            ui.text(tr(
                                "变量值（每行一个目录，保存时以分号合并）",
                                "Value (one directory per line; joined with `;` on save)",
                            ))
                            .muted();
                        } else {
                            ui.text(tr("变量值", "Value")).muted();
                        }
                        ui.spacer();
                        let counter = ui.text(format!("{} / 8,191", effective_len)).text_sm();
                        if over_limit {
                            counter.text_color(theme.danger);
                        } else {
                            counter.muted();
                        }
                    });
                    if is_path {
                        ui.textarea(&mut app.direct_env_form.value)
                            .multiline(8)
                            .w_fill();
                    } else {
                        ui.textarea(&mut app.direct_env_form.value)
                            .multiline(4)
                            .placeholder(tr("输入变量值", "Enter value"))
                            .w_fill();
                    }
                });

                if let Some(ref err) = app.direct_env_form.error {
                    ui.text(err).text_color(theme.danger).w_fill();
                }

                ui.row().w_fill().gap(8).children(|ui| {
                    if is_edit {
                        if ui
                            .button(tr("删除变量", "Delete"))
                            .icon(IconName::Trash)
                            .danger()
                            .small()
                            .clicked()
                        {
                            do_delete = true;
                        }
                    }
                    ui.spacer();
                    if ui.button(tr("取消", "Cancel")).small().clicked() {
                        do_cancel = true;
                    }
                    let save_lbl = if is_en() {
                        format!("Save to {}", scope_label)
                    } else {
                        format!("保存并写入{}", scope_label)
                    };
                    if ui
                        .button(save_lbl)
                        .primary()
                        .small()
                        .disabled(over_limit)
                        .clicked()
                    {
                        do_save = true;
                    }
                });
            });

            if do_cancel {
                app.direct_env_form = DirectEnvFormState::default();
                ui.close_dialog("direct_env_dialog");
            } else if do_delete {
                app.apply_direct_env_delete();
                ui.close_dialog("direct_env_dialog");
            } else if do_save {
                app.apply_direct_env_save();
                if !app.direct_env_form.open {
                    ui.close_dialog("direct_env_dialog");
                }
            }
        });
}

fn parse_semver(tag: &str) -> Option<(u64, u64, u64)> {
    let clean = tag.trim().trim_start_matches(['v', 'V']);
    let core = clean.split('-').next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

pub fn render_about_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    const REPO: &str = "gooddayday009/switchenv";
    const RELEASES_URL: &str = "https://github.com/gooddayday009/switchenv/releases";
    let current_ver = format!("v{}", env!("CARGO_PKG_VERSION"));
    let theme = ui.theme();
    let w = dialog_width(ui, 460.0);

    ui.dialog("about_dialog")
        .title(tr("关于 SwitchEnv", "About SwitchEnv"))
        .children(|ui| {
            let mut do_recheck = false;
            let mut open_target: Option<String> = None;
            let mut do_close = false;

            let is_checking = matches!(app.update_state, crate::ui::UpdateCheckState::Checking);

            ui.column().w(w).gap(12).children(|ui| {
                // Version summary card
                ui.column()
                    .w_fill()
                    .p(12)
                    .gap(8)
                    .rounded(8)
                    .border(1, theme.border)
                    .bg(theme.surface)
                    .children(|ui| {
                        ui.row().w_fill().items_center().gap(8).children(|ui| {
                            ui.text(tr("当前版本", "Current Version")).muted();
                            ui.text(&current_ver).mono();
                            if ui
                                .button(if is_checking {
                                    tr("检查中…", "Checking…")
                                } else {
                                    tr("重新检查", "Check Again")
                                })
                                .small()
                                .ghost()
                                .disabled(is_checking)
                                .clicked()
                            {
                                do_recheck = true;
                            }
                        });
                        ui.row().w_fill().items_center().gap(8).children(|ui| {
                            ui.text(tr("最新稳定版本", "Latest Release")).muted();
                            let latest_text = match &app.update_state {
                                crate::ui::UpdateCheckState::Idle => "--".to_string(),
                                crate::ui::UpdateCheckState::Checking => {
                                    tr("检查中…", "Checking…").to_string()
                                }
                                crate::ui::UpdateCheckState::Loaded(info) => info.tag_name.clone(),
                                crate::ui::UpdateCheckState::Failed(_) => {
                                    tr("获取失败", "Failed").to_string()
                                }
                            };
                            ui.text(latest_text).mono();
                        });
                    });

                // GitHub Releases page link
                let release_page = match &app.update_state {
                    crate::ui::UpdateCheckState::Loaded(info) => info.html_url.clone(),
                    _ => RELEASES_URL.to_string(),
                };
                let gh_btn = if is_en() {
                    format!("GitHub Releases · {}", REPO)
                } else {
                    format!("GitHub 发布页面 · {}", REPO)
                };
                ui.row().w_fill().items_center().children(|ui| {
                    if ui
                        .button(gh_btn)
                        .icon(IconName::ExternalLink)
                        .ghost()
                        .clicked()
                    {
                        open_target = Some(release_page.clone());
                    }
                });

                // Update status description
                match &app.update_state {
                    crate::ui::UpdateCheckState::Idle => {
                        ui.text(tr(
                            "点击「重新检查」获取最新稳定版本信息。",
                            "Click \"Check Again\" to check for the latest release.",
                        ))
                        .muted();
                    }
                    crate::ui::UpdateCheckState::Checking => {
                        ui.text(tr(
                            "正在检查 GitHub 最新稳定版本…",
                            "Checking GitHub for the latest release…",
                        ))
                        .muted();
                    }
                    crate::ui::UpdateCheckState::Loaded(info) => {
                        let has_newer = match (
                            parse_semver(&current_ver),
                            parse_semver(&info.tag_name),
                        ) {
                            (Some(cur), Some(lat)) => lat > cur,
                            _ => info.tag_name != current_ver,
                        };
                        if has_newer {
                            let newer_txt = if is_en() {
                                format!(
                                    "New version {} available. Click below to download.",
                                    info.tag_name
                                )
                            } else {
                                format!(
                                    "发现新版本 {}，可点击下方按钮下载更新",
                                    info.tag_name
                                )
                            };
                            ui.text(newer_txt).text_color(theme.accent);
                        } else {
                            ui.text(tr(
                                "当前已是最新版本，可重新下载安装包",
                                "You are up to date. You can also re-download the installer below.",
                            ));
                        }
                    }
                    crate::ui::UpdateCheckState::Failed(err) => {
                        ui.text(err).text_color(theme.danger).w_fill();
                    }
                }

                // Download buttons
                let (installer_url, portable_url) = match &app.update_state {
                    crate::ui::UpdateCheckState::Loaded(info) => (
                        info.installer_url
                            .clone()
                            .unwrap_or_else(|| info.html_url.clone()),
                        info.portable_zip_url
                            .clone()
                            .unwrap_or_else(|| info.html_url.clone()),
                    ),
                    _ => (RELEASES_URL.to_string(), RELEASES_URL.to_string()),
                };

                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if ui.button(tr("下载安装包", "Download Installer")).clicked() {
                        open_target = Some(installer_url);
                    }
                    if ui
                        .button(tr("下载便携 ZIP", "Download Portable ZIP"))
                        .clicked()
                    {
                        open_target = Some(portable_url);
                    }
                });

                // Footer close button
                ui.row().w_fill().children(|ui| {
                    ui.spacer();
                    if ui.button(tr("关闭", "Close")).clicked() {
                        do_close = true;
                    }
                });
            });

            if do_recheck {
                app.update_state = crate::ui::UpdateCheckState::Checking;
                app.worker.send(WorkerCommand::CheckForUpdates);
            }
            if let Some(url) = open_target {
                crate::platform::windows::open_url(&url);
            }
            if do_close {
                ui.close_dialog("about_dialog");
            }
        });
}

// ============================================================================
// 10. Locked Main View & Multi-Mode Security / USB Wizard / Cross-PC Dialogs
// ============================================================================

pub fn render_locked_screen(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();
    let (win_w, win_h) = ui.window_size();
    let card_w = 480.0_f32.min((win_w - 32.0).max(260.0));
    let top_pad = ((win_h - 420.0) * 0.35).clamp(20.0, 96.0) as u32;

    ui.column()
        .w_fill()
        .items_center()
        .pt(top_pad)
        .pb(24)
        .px(16)
        .children(|ui| {
            ui.column()
                .w(card_w)
                .p(24)
                .gap(14)
                .rounded(10)
                .border(1, theme.border)
                .bg(theme.surface)
                .children(|ui| match app.key_protection_mode.clone() {
                    KeyProtectionMode::MasterPassword { hint } => {
                        ui.row().w_fill().items_center().gap(10).children(|ui| {
                            ui.icon(IconName::LockKeyhole)
                                .size(24)
                                .text_color(theme.accent);
                            ui.heading(tr("需要验证主密码", "Master Password Required"));
                        });

                        ui.text(tr(
                            "电脑锁屏（Win+L）、睡眠、切换用户或注销重启后需重新验证主密码以解锁加密方案库。锁定期间已写入注册表的环境变量保持不变。",
                            "Master password verification is required after screen lock (Win+L), sleep, user switch, sign-out/reboot, or manual lock to decrypt your profile database. Already-applied registry variables remain active.",
                        ))
                        .muted()
                        .w_fill();

                        if let Some(h) = hint.as_deref().filter(|s| !s.is_empty()) {
                            ui.row()
                                .w_fill()
                                .px(10)
                                .py(8)
                                .gap(8)
                                .rounded(6)
                                .border(1, theme.border)
                                .bg(theme.background)
                                .items_center()
                                .children(|ui| {
                                    ui.icon(IconName::Lightbulb).text_color(theme.warning);
                                    let txt = if is_en() {
                                        format!("Password Hint: {}", h)
                                    } else {
                                        format!("密码提示：{}", h)
                                    };
                                    ui.text(txt).text_sm().w_fill().selectable();
                                });
                        }

                        let mut trigger_unlock = false;
                        ui.column().w_fill().gap(6).children(|ui| {
                            ui.text(tr("主密码", "Master Password")).muted();
                            let inp = ui
                                .text_input(&mut app.lock_password_input)
                                .password()
                                .revealable()
                                .autofocus()
                                .placeholder(tr("请输入主密码…", "Enter master password…"))
                                .w_fill();
                            if inp.submitted()
                                && !app.lock_password_input.is_empty()
                                && !app.lock_busy
                            {
                                trigger_unlock = true;
                            }
                        });

                        if let Some(ref err) = app.lock_error {
                            ui.alert(err).danger();
                        }

                        ui.row().w_fill().items_center().gap(8).children(|ui| {
                            if app.lock_busy {
                                ui.spinner().size(16);
                                ui.text(tr("正在验证并派生密钥…", "Verifying & deriving key…"))
                                    .text_sm()
                                    .muted();
                            }
                            ui.spacer();
                            if ui
                                .button(tr("解锁", "Unlock"))
                                .icon(IconName::Unlock)
                                .primary()
                                .disabled(app.lock_password_input.is_empty() || app.lock_busy)
                                .clicked()
                            {
                                trigger_unlock = true;
                            }
                        });

                        if trigger_unlock {
                            let pwd = app.lock_password_input.clone();
                            app.lock_busy = true;
                            app.lock_error = None;
                            app.worker
                                .send(WorkerCommand::UnlockWithMasterPassword { password: pwd });
                        }

                        ui.separator();

                        ui.row().w_fill().items_center().children(|ui| {
                            if ui
                                .button(tr(
                                    "从其他电脑密钥包导入…",
                                    "Import Key Bundle from Another PC…",
                                ))
                                .icon(IconName::Download)
                                .small()
                                .ghost()
                                .clicked()
                            {
                                app.begin_key_transfer(KeyTransferTab::Import);
                            }
                        });
                    }
                    KeyProtectionMode::UsbHiddenVolume {
                        key_id,
                        device_label,
                    } => {
                        ui.row().w_fill().items_center().gap(10).children(|ui| {
                            ui.icon(IconName::Usb).size(24).text_color(theme.accent);
                            ui.heading(tr(
                                "U 盘硬件钥匙保护已启用 · 请插入钥匙 U 盘",
                                "USB Hardware Key Enabled · Insert Key USB Drive",
                            ));
                        });

                        let fid = format_usb_key_id(&key_id);
                        ui.column()
                            .w_fill()
                            .p(10)
                            .gap(4)
                            .rounded(6)
                            .border(1, theme.border)
                            .bg(theme.background)
                            .children(|ui| {
                                ui.row().w_fill().items_center().gap(8).children(|ui| {
                                    ui.badge(format!("Key ID: {}", fid)).primary();
                                    if let Some(lbl) =
                                        device_label.as_deref().filter(|s| !s.is_empty())
                                    {
                                        ui.text(lbl).text_sm().muted().truncate();
                                    }
                                });
                            });

                        ui.text(tr(
                            "锁定期间已写入注册表的环境变量保持不变。插入绑定的钥匙 U 盘后将自动识别无盘符隐藏卷并立即解锁。",
                            "Environment variables already written to the registry remain unchanged while locked. Insert the bound USB drive to automatically detect its drive-letterless hidden volume and unlock.",
                        ))
                        .muted()
                        .w_fill();

                        if let Some(ref err) = app.lock_error {
                            ui.alert(err).danger();
                        }

                        ui.column().w_fill().gap(8).children(|ui| {
                            if ui
                                .button(tr("重新扫描 U 盘", "Rescan USB Drives"))
                                .icon(IconName::Refresh)
                                .primary()
                                .w_fill()
                                .clicked()
                            {
                                app.lock_error = None;
                                app.worker.send(WorkerCommand::PollHardwareDeviceChange);
                            }

                            if ui
                                .button(tr(
                                    "使用应急恢复码解锁…",
                                    "Unlock with Emergency Recovery Code…",
                                ))
                                .icon(IconName::Key)
                                .w_fill()
                                .clicked()
                            {
                                app.begin_usb_recovery_dialog();
                            }

                            if ui
                                .button(tr(
                                    "配对其他电脑导出的 U 盘钥匙…",
                                    "Pair USB Key Exported from Another PC…",
                                ))
                                .icon(IconName::Laptop)
                                .ghost()
                                .w_fill()
                                .clicked()
                            {
                                app.begin_key_transfer(KeyTransferTab::Import);
                            }
                        });
                    }
                    KeyProtectionMode::Dpapi => {
                        ui.row().w_fill().items_center().gap(10).children(|ui| {
                            ui.icon(IconName::Lock).size(24).text_color(theme.warning);
                            ui.heading(tr("主密钥尚未解锁", "Master Key Locked"));
                        });
                        ui.text(tr(
                            "无法通过当前 Windows DPAPI 凭据自动解密主密钥文件。如果是从其他电脑复制的数据库，请导入对应的密钥迁移包。",
                            "Could not decrypt the master key file via current Windows DPAPI credentials. If copied from another PC, import the matching key transfer bundle.",
                        ))
                        .muted()
                        .w_fill();
                        if let Some(ref err) = app.lock_error {
                            ui.alert(err).danger();
                        }
                        ui.row().w_fill().gap(8).children(|ui| {
                            if ui
                                .button(tr(
                                    "从其他电脑密钥包导入…",
                                    "Import Key Bundle from Another PC…",
                                ))
                                .icon(IconName::Download)
                                .primary()
                                .clicked()
                            {
                                app.begin_key_transfer(KeyTransferTab::Import);
                            }
                        });
                    }
                });
        });
}

pub fn render_master_password_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let is_change = app.key_protection_mode.is_master_password();
    let title = if is_change {
        tr("修改主密码", "Change Master Password")
    } else {
        tr("启用主密码加密", "Enable Master Password Protection")
    };
    let w = dialog_width(ui, 460.0);

    ui.dialog("master_password_dialog")
        .title(title)
        .children(|ui| {
            let mut do_submit = false;
            let mut do_cancel = false;

            ui.column().w(w).gap(10).children(|ui| {
                ui.text(tr(
                    "使用 Argon2id (64 MiB) + 本机 DPAPI 双重派生保护后量子主密钥（无需重新加密数据库）。电脑锁屏（Win+L）、睡眠、切换用户或注销重启后需重新验证主密码，也可随时手动点击「立即锁定」。",
                    "Protects the post-quantum master key via Argon2id (64 MiB) + local DPAPI without re-encrypting the database. Re-verification is required after screen lock (Win+L), sleep, user switch, sign-out/reboot, or manual lock.",
                ))
                .text_sm()
                .muted()
                .w_fill();

                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text(tr("主密码（至少 6 位）", "Master Password (at least 6 characters)"))
                        .muted();
                    ui.text_input(&mut app.master_pwd_state.password)
                        .password()
                        .revealable()
                        .autofocus()
                        .placeholder(tr("输入主密码…", "Enter master password…"))
                        .w_fill();
                });

                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text(tr("确认主密码", "Confirm Master Password")).muted();
                    let confirm_inp = ui
                        .text_input(&mut app.master_pwd_state.confirm_password)
                        .password()
                        .revealable()
                        .placeholder(tr("再次输入主密码…", "Re-enter master password…"))
                        .w_fill();
                    if confirm_inp.submitted() && !app.master_pwd_state.busy {
                        do_submit = true;
                    }
                });

                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text(tr(
                        "密码提示词（可选，锁定界面可见，切勿填入密码本身）",
                        "Password Hint (optional, visible on lock screen)",
                    ))
                    .muted();
                    ui.text_input(&mut app.master_pwd_state.hint)
                        .placeholder(tr("例如：常用开发机短语缩写", "e.g., Workstation passphrase hint"))
                        .w_fill();
                });

                if let Some(ref err) = app.master_pwd_state.error {
                    ui.alert(err).danger();
                }

                ui.row().w_fill().items_center().gap(8).children(|ui| {
                    if app.master_pwd_state.busy {
                        ui.spinner().size(16);
                        ui.text(tr("正在派生密钥并更新信封…", "Deriving key & updating envelope…"))
                            .text_sm()
                            .muted();
                    }
                    ui.spacer();
                    if ui
                        .button(tr("取消", "Cancel"))
                        .disabled(app.master_pwd_state.busy)
                        .clicked()
                    {
                        do_cancel = true;
                    }
                    if ui
                        .button(tr("保存并启用", "Save & Enable"))
                        .icon(IconName::ShieldCheck)
                        .primary()
                        .disabled(app.master_pwd_state.busy)
                        .clicked()
                    {
                        do_submit = true;
                    }
                });
            });

            if do_cancel {
                app.master_pwd_state.clear_secrets();
                app.master_pwd_state.error = None;
                ui.close_dialog("master_password_dialog");
            } else if do_submit {
                let pwd_len = app.master_pwd_state.password.chars().count();
                if pwd_len < MIN_MASTER_PASSWORD_CHARS {
                    app.master_pwd_state.error = Some(
                        tr(
                            "主密码长度至少需要 6 个字符。",
                            "Master password must be at least 6 characters.",
                        )
                        .to_string(),
                    );
                } else if app.master_pwd_state.password != app.master_pwd_state.confirm_password {
                    app.master_pwd_state.error = Some(
                        tr(
                            "两次输入的主密码不一致，请重新核对。",
                            "Passwords do not match. Please check again.",
                        )
                        .to_string(),
                    );
                } else if !app.master_pwd_state.hint.trim().is_empty()
                    && app.master_pwd_state.hint.trim() == app.master_pwd_state.password.trim()
                {
                    app.master_pwd_state.error = Some(
                        tr(
                            "密码提示词不能与主密码相同。",
                            "Password hint cannot be identical to the master password.",
                        )
                        .to_string(),
                    );
                } else {
                    let password = app.master_pwd_state.password.clone();
                    let hint_trim = app.master_pwd_state.hint.trim().to_string();
                    let hint = if hint_trim.is_empty() {
                        None
                    } else {
                        Some(hint_trim)
                    };
                    app.master_pwd_state.busy = true;
                    app.master_pwd_state.error = None;
                    app.worker.send(WorkerCommand::SwitchToMasterPasswordMode {
                        password,
                        hint,
                    });
                }
            }
        });
}

pub fn render_usb_wizard_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();
    let w = dialog_width(ui, 490.0);

    ui.dialog("usb_wizard_dialog")
        .title(tr(
            "写入并绑定 U 盘无盘符隐藏分区钥匙",
            "Provision & Bind USB Hidden Volume Hardware Key",
        ))
        .children(|ui| {
            let mut close_wizard = false;

            ui.column().w(w).gap(12).children(|ui| {
                // Step indicator bar
                let step = app.usb_wizard_state.step;
                ui.row().w_fill().items_center().gap(6).children(|ui| {
                    if step == 1 {
                        ui.badge(tr("1. 选择 USB 磁盘", "1. Select USB Disk")).primary();
                    } else {
                        ui.badge(tr("1. 选择 USB 磁盘", "1. Select USB Disk"));
                    }
                    ui.text("→").muted();
                    if step == 2 {
                        ui.badge(tr("2. 写入隐藏分区", "2. Provision Volume")).primary();
                    } else {
                        ui.badge(tr("2. 写入隐藏分区", "2. Provision Volume"));
                    }
                    ui.text("→").muted();
                    if step == 3 {
                        ui.badge(tr("3. 保存应急恢复码", "3. Save Recovery Code"))
                            .success();
                    } else {
                        ui.badge(tr("3. 保存应急恢复码", "3. Save Recovery Code"));
                    }
                });

                match step {
                    1 => {
                        ui.row().w_fill().items_center().gap(8).children(|ui| {
                            ui.text(tr(
                                "请选择用于存放硬件密钥的非系统 U 盘：",
                                "Select a non-system USB drive to store the hardware key:",
                            ))
                            .muted()
                            .w_fill();
                            if ui
                                .button(tr("重新扫描", "Rescan"))
                                .icon(IconName::Refresh)
                                .small()
                                .disabled(app.usb_wizard_state.loading_disks)
                                .clicked()
                            {
                                app.usb_wizard_state.loading_disks = true;
                                app.usb_wizard_state.error = None;
                                app.worker.send(WorkerCommand::ScanUsbDisks);
                            }
                        });

                        if app.usb_wizard_state.loading_disks {
                            ui.row()
                                .w_fill()
                                .p(18)
                                .gap(10)
                                .rounded(8)
                                .border(1, theme.border)
                                .bg(theme.surface)
                                .center()
                                .children(|ui| {
                                    ui.spinner().size(18);
                                    ui.text(tr(
                                        "正在扫描 USB 磁盘与分区策略…",
                                        "Scanning USB disks and evaluating partition strategies…",
                                    ))
                                    .muted();
                                });
                        } else if app.usb_wizard_state.disks.is_empty() {
                            ui.column()
                                .w_fill()
                                .p(16)
                                .gap(6)
                                .rounded(8)
                                .border(1, theme.border)
                                .bg(theme.surface)
                                .children(|ui| {
                                    ui.text(tr(
                                        "未检测到可用的非系统 USB 磁盘",
                                        "No eligible non-system USB disk detected",
                                    ));
                                    ui.text(tr(
                                        "请插入容量 >= 64 MB 的可写 U 盘后点击「重新扫描」（系统盘、启动盘与只读介质已被自动安全排除）。",
                                        "Insert a writable USB flash drive (>= 64 MB) and click \"Rescan\" (system, boot, and read-only disks are safely excluded).",
                                    ))
                                    .text_sm()
                                    .muted()
                                    .w_fill();
                                });
                        } else {
                            let disks_snapshot = app.usb_wizard_state.disks.clone();
                            ui.scroll()
                                .w_fill()
                                .h(230)
                                .rounded(8)
                                .border(1, theme.border)
                                .bg(theme.surface)
                                .children(|ui| {
                                    ui.column().w_fill().p(8).gap(8).children(|ui| {
                                        for (idx, disk) in disks_snapshot.iter().enumerate() {
                                            let is_sel =
                                                app.usb_wizard_state.selected_disk_idx == idx;
                                            let border_c = if is_sel {
                                                theme.accent
                                            } else {
                                                theme.border
                                            };
                                            ui.key(("usb_cand", disk.disk_number), |ui| {
                                                ui.column()
                                                    .w_fill()
                                                    .p(10)
                                                    .gap(6)
                                                    .rounded(6)
                                                    .border(1, border_c)
                                                    .bg(theme.background)
                                                    .children(|ui| {
                                                        ui.radio(
                                                            &mut app
                                                                .usb_wizard_state
                                                                .selected_disk_idx,
                                                            idx,
                                                            disk.display_title(),
                                                        );
                                                        match &disk.strategy {
                                                            UsbProvisionStrategy::ReuseHiddenVolume { .. } => {
                                                                ui.row().gap(6).items_center().children(|ui| {
                                                                    ui.badge(tr(
                                                                        "复用已有隐藏卷 · 0 UAC",
                                                                        "Reuse Hidden Volume · 0 UAC",
                                                                    ))
                                                                    .success();
                                                                });
                                                                ui.text(tr(
                                                                    "检测到已存在无盘符 SWENVKEY 隐藏卷，直接写入密钥槽，保留盘内全部文件且无需管理员提权。",
                                                                    "Existing drive-letterless SWENVKEY hidden volume found; writes key slot directly with 0 UAC and keeps all existing files.",
                                                                ))
                                                                .text_sm()
                                                                .muted()
                                                                .w_fill();
                                                            }
                                                            UsbProvisionStrategy::ShrinkTail16Mb {
                                                                partition_number,
                                                                ..
                                                            } => {
                                                                ui.row().gap(6).items_center().children(|ui| {
                                                                    ui.badge(tr(
                                                                        "NTFS 尾部无损划分 16MB（保留原有文件）",
                                                                        "Non-Destructive 16MB Tail (Keeps Files)",
                                                                    ))
                                                                    .primary();
                                                                });
                                                                let desc = if *partition_number == 0 {
                                                                    tr(
                                                                        "利用磁盘尾部已有未分配空间创建 16MB 无盘符 FAT32 隐藏区（保留原有文件，需 1 次 UAC 授权）。",
                                                                        "Uses existing trailing unallocated space for a 16MB drive-letterless FAT32 hidden partition (keeps files, 1 UAC prompt).",
                                                                    )
                                                                } else {
                                                                    tr(
                                                                        "从 NTFS 分区尾部无损压缩划分 16MB 无盘符 FAT32 隐藏区（保留原有文件，需 1 次 UAC 授权）。",
                                                                        "Shrinks trailing NTFS space by 16MB to create a drive-letterless FAT32 hidden partition (keeps files, 1 UAC prompt).",
                                                                    )
                                                                };
                                                                ui.text(desc).text_sm().muted().w_fill();
                                                            }
                                                            UsbProvisionStrategy::RepartitionDualGpt { .. } => {
                                                                ui.row().gap(6).items_center().children(|ui| {
                                                                    ui.badge(tr(
                                                                        "exFAT/FAT32 重建 GPT 双分区（需备份清空数据）",
                                                                        "Rebuild Dual-GPT Layout (Wipes Existing Files)",
                                                                    ))
                                                                    .warning();
                                                                });
                                                                ui.text(tr(
                                                                    "将重建为「前部 exFAT 正常可见数据区 + 尾部 16MB 无盘符隐藏密钥区」（会清空盘内现有文件，需确认已备份 + 1 次 UAC）。",
                                                                    "Rebuilds drive as front visible exFAT data volume + tail 16MB drive-letterless hidden key volume (erases existing USB files; requires confirmation + 1 UAC).",
                                                                ))
                                                                .text_sm()
                                                                .muted()
                                                                .w_fill();
                                                            }
                                                        }
                                                    });
                                            });
                                        }
                                    });
                                });
                        }

                        if let Some(ref err) = app.usb_wizard_state.error {
                            ui.alert(err).danger();
                        }

                        ui.row().w_fill().gap(8).children(|ui| {
                            ui.spacer();
                            if ui.button(tr("取消", "Cancel")).clicked() {
                                close_wizard = true;
                            }
                            let can_next = !app.usb_wizard_state.loading_disks
                                && !app.usb_wizard_state.disks.is_empty();
                            if ui
                                .button(tr("下一步", "Next"))
                                .primary()
                                .disabled(!can_next)
                                .clicked()
                            {
                                app.usb_wizard_state.step = 2;
                                app.usb_wizard_state.confirm_wipe_checked = false;
                                app.usb_wizard_state.error = None;
                            }
                        });
                    }
                    2 => {
                        let selected_disk = app
                            .usb_wizard_state
                            .disks
                            .get(app.usb_wizard_state.selected_disk_idx)
                            .cloned();

                        if let Some(disk) = selected_disk {
                            let is_destructive = disk.strategy.is_destructive();

                            ui.column()
                                .w_fill()
                                .p(12)
                                .gap(8)
                                .rounded(8)
                                .border(1, theme.border)
                                .bg(theme.surface)
                                .children(|ui| {
                                    ui.row().w_fill().items_center().gap(8).children(|ui| {
                                        ui.icon(IconName::HardDrive).text_color(theme.accent);
                                        ui.text(disk.display_title()).w_fill();
                                    });

                                    ui.text(tr("目标 U 盘分区布局说明：", "Target USB Partition Layout:"))
                                        .text_sm()
                                        .muted();
                                    ui.text(tr(
                                        "• 可见数据分区：资源管理器正常显示盘符，日常拷文件互不干扰\n• 尾部 16 MB SWENVKEY 隐藏卷：移除盘符并写入 GPT NO_DRIVE_LETTER 属性，日常免 UAC 通过 Volume GUID 读取密钥槽",
                                        "• Visible Data Volume: normal drive letter in File Explorer for everyday files\n• Tail 16 MB SWENVKEY Hidden Volume: drive-letterless (GPT NO_DRIVE_LETTER), accessed with 0 UAC via Volume GUID",
                                    ))
                                    .text_sm()
                                    .w_fill();

                                    ui.text(tr(
                                        "安全顺序保障：只有 U 盘隐藏卷写入并回读校验成功后，才会原子切换本机主密钥；若中途取消 UAC，本机现有加密数据不受任何影响。",
                                        "Atomic safety guarantee: your local master key is updated only after the USB hidden volume key is written and verified by read-back; cancelling UAC leaves local keys untouched.",
                                    ))
                                    .text_sm()
                                    .muted()
                                    .w_fill();
                                });

                            if is_destructive {
                                ui.alert(tr(
                                    "当前 U 盘采用 exFAT/FAT32 等不可无损缩容的文件系统，重建 GPT 双分区将清空该 U 盘上的现有文件（重建后前部大容量可见分区仍可正常存放文件）。",
                                    "This USB drive requires rebuilding as a dual-GPT layout, which will erase existing files on this USB drive (the front exFAT data partition remains usable for files afterward).",
                                ))
                                .warning();

                                ui.checkbox(
                                    &mut app.usb_wizard_state.confirm_wipe_checked,
                                    tr(
                                        "我已备份该 U 盘内的原有文件，确认重建 GPT 双分区",
                                        "I have backed up existing files on this USB drive and confirm repartitioning",
                                    ),
                                );
                            }

                            if app.usb_wizard_state.provisioning {
                                ui.row().w_fill().items_center().gap(8).children(|ui| {
                                    ui.spinner().size(16);
                                    ui.text(tr(
                                        "正在配置无盘符隐藏分区并写入硬件密钥（如弹出 UAC 请授权）…",
                                        "Provisioning hidden volume and writing hardware key (approve UAC if prompted)…",
                                    ))
                                    .text_sm()
                                    .muted();
                                });
                            }

                            if let Some(ref err) = app.usb_wizard_state.error {
                                ui.alert(err).danger();
                            }

                            ui.row().w_fill().gap(8).children(|ui| {
                                if ui
                                    .button(tr("上一步", "Back"))
                                    .disabled(app.usb_wizard_state.provisioning)
                                    .clicked()
                                {
                                    app.usb_wizard_state.step = 1;
                                    app.usb_wizard_state.error = None;
                                }
                                ui.spacer();
                                let can_provision = !app.usb_wizard_state.provisioning
                                    && (!is_destructive
                                        || app.usb_wizard_state.confirm_wipe_checked);
                                let exec_btn = ui
                                    .button(tr("执行写入并启用钥匙", "Provision & Bind Key"))
                                    .icon(IconName::Usb)
                                    .disabled(!can_provision);
                                let exec_btn = if is_destructive {
                                    exec_btn.danger()
                                } else {
                                    exec_btn.primary()
                                };
                                if exec_btn.clicked() {
                                    app.usb_wizard_state.provisioning = true;
                                    app.usb_wizard_state.error = None;
                                    app.worker.send(WorkerCommand::ProvisionAndBindUsbKey {
                                        disk: disk.clone(),
                                        allow_repartition_wipe: app
                                            .usb_wizard_state
                                            .confirm_wipe_checked,
                                    });
                                }
                            });
                        } else {
                            app.usb_wizard_state.step = 1;
                        }
                    }
                    _ => {
                        // Step 3: Highlight and copy one-time emergency recovery code
                        ui.alert(tr(
                            "U 盘无盘符隐藏卷硬件钥匙已绑定生效！拔出 U 盘立即锁定，插入自动识别解锁。",
                            "USB hidden volume hardware key is bound and active! Unplugging locks immediately; inserting unlocks automatically.",
                        ))
                        .success();

                        ui.row().w_fill().items_center().gap(8).children(|ui| {
                            ui.badge(format!(
                                "Key ID: {}",
                                app.usb_wizard_state.provisioned_key_id
                            ))
                            .success();
                            ui.text(&app.usb_wizard_state.provisioned_volume_guid)
                                .mono()
                                .text_sm()
                                .muted()
                                .truncate()
                                .w_fill()
                                .selectable();
                        });

                        ui.column()
                            .w_fill()
                            .p(14)
                            .gap(8)
                            .rounded(8)
                            .border(1, theme.warning)
                            .bg(theme.surface)
                            .children(|ui| {
                                ui.text(tr(
                                    "本机应急恢复码（仅展示此一次，U 盘遗失或损坏时唯一恢复凭证）",
                                    "Emergency Recovery Code (Shown Once — Sole Recovery Credential if USB is Lost)",
                                ));

                                ui.row()
                                    .w_fill()
                                    .p(10)
                                    .rounded(6)
                                    .border(1, theme.border)
                                    .bg(theme.background)
                                    .center()
                                    .children(|ui| {
                                        ui.text(&app.usb_wizard_state.provisioned_recovery_code)
                                            .mono()
                                            .selectable();
                                    });

                                ui.row().w_fill().items_center().gap(8).children(|ui| {
                                    let copy_lbl = if app.usb_wizard_state.recovery_copied {
                                        tr("已复制到剪贴板", "Copied to Clipboard")
                                    } else {
                                        tr("一键复制恢复码", "Copy Recovery Code")
                                    };
                                    let copy_icon = if app.usb_wizard_state.recovery_copied {
                                        IconName::ClipboardCheck
                                    } else {
                                        IconName::Copy
                                    };
                                    if ui.button(copy_lbl).icon(copy_icon).small().clicked() {
                                        ui.copy_text(
                                            &app.usb_wizard_state.provisioned_recovery_code,
                                        );
                                        app.usb_wizard_state.recovery_copied = true;
                                    }
                                    ui.text(tr(
                                        "请离线保存在密码管理器或纸质备忘中",
                                        "Save offline in a password manager or safe place",
                                    ))
                                    .text_sm()
                                    .muted();
                                });
                            });

                        ui.checkbox(
                            &mut app.usb_wizard_state.recovery_saved_checked,
                            tr(
                                "我已复制并妥善保存上述应急恢复码",
                                "I have copied and safely saved the emergency recovery code above",
                            ),
                        );

                        ui.row().w_fill().children(|ui| {
                            ui.spacer();
                            if ui
                                .button(tr("完成", "Finish"))
                                .icon(IconName::Check)
                                .primary()
                                .disabled(!app.usb_wizard_state.recovery_saved_checked)
                                .clicked()
                            {
                                close_wizard = true;
                            }
                        });
                    }
                }
            });

            if close_wizard && !app.usb_wizard_state.provisioning {
                app.usb_wizard_state.clear_secrets();
                app.usb_wizard_state = Default::default();
                ui.close_dialog("usb_wizard_dialog");
            }
        });
}

pub fn render_usb_recovery_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let w = dialog_width(ui, 470.0);

    ui.dialog("usb_recovery_dialog")
        .title(tr(
            "使用应急恢复码解锁",
            "Unlock with Emergency Recovery Code",
        ))
        .children(|ui| {
            let mut do_unlock = false;
            let mut do_cancel = false;

            ui.column().w(w).gap(10).children(|ui| {
                ui.text(tr(
                    "当绑定的钥匙 U 盘遗失或损坏时，输入绑定本机时生成的应急恢复码（SWENV-XXXX-...）即可恢复主密钥。",
                    "If your bound USB key drive is lost or damaged, enter the emergency recovery code (SWENV-XXXX-...) generated when binding this PC.",
                ))
                .text_sm()
                .muted()
                .w_fill();

                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text(tr("应急恢复码", "Emergency Recovery Code")).muted();
                    let inp = ui
                        .text_input(&mut app.usb_recovery_state.recovery_code)
                        .autofocus()
                        .placeholder("SWENV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX")
                        .w_fill();
                    if inp.submitted()
                        && !app.usb_recovery_state.recovery_code.trim().is_empty()
                        && !app.usb_recovery_state.busy
                    {
                        do_unlock = true;
                    }
                });

                ui.column().w_fill().gap(6).children(|ui| {
                    ui.text(tr("解锁后操作", "Post-Unlock Action")).muted();
                    ui.radio(
                        &mut app.usb_recovery_state.action_mode,
                        RecoveryPostAction::RebindNewUsb,
                        tr(
                            "解锁后换绑新 U 盘（自动打开写入新 U 盘向导）",
                            "Unlock and bind a new USB drive (opens USB Provisioning Wizard)",
                        ),
                    );
                    ui.radio(
                        &mut app.usb_recovery_state.action_mode,
                        RecoveryPostAction::ResetToDpapi,
                        tr(
                            "解锁并回退至系统默认 DPAPI 模式",
                            "Unlock and revert to default Windows DPAPI mode",
                        ),
                    );
                });

                if let Some(ref err) = app.usb_recovery_state.error {
                    ui.alert(err).danger();
                }

                ui.row().w_fill().items_center().gap(8).children(|ui| {
                    if app.usb_recovery_state.busy {
                        ui.spinner().size(16);
                    }
                    ui.spacer();
                    if ui
                        .button(tr("取消", "Cancel"))
                        .disabled(app.usb_recovery_state.busy)
                        .clicked()
                    {
                        do_cancel = true;
                    }
                    if ui
                        .button(tr("验证并解锁", "Verify & Unlock"))
                        .icon(IconName::Unlock)
                        .primary()
                        .disabled(
                            app.usb_recovery_state.recovery_code.trim().is_empty()
                                || app.usb_recovery_state.busy,
                        )
                        .clicked()
                    {
                        do_unlock = true;
                    }
                });
            });

            if do_cancel {
                app.usb_recovery_state.clear_secrets();
                app.usb_recovery_state.error = None;
                ui.close_dialog("usb_recovery_dialog");
            } else if do_unlock {
                let recovery_code = app.usb_recovery_state.recovery_code.trim().to_string();
                let reset_to_dpapi =
                    app.usb_recovery_state.action_mode == RecoveryPostAction::ResetToDpapi;
                app.usb_recovery_state.busy = true;
                app.usb_recovery_state.error = None;
                app.worker.send(WorkerCommand::UnlockWithRecoveryCode {
                    recovery_code,
                    reset_to_dpapi,
                });
            }
        });
}

pub fn render_key_transfer_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();
    let w = dialog_width(ui, 490.0);

    ui.dialog("key_transfer_dialog")
        .title(tr(
            "跨电脑密钥与方案迁移",
            "Cross-PC Key & Profile Migration",
        ))
        .children(|ui| {
            let mut do_close = false;
            let mut trigger_save_swenvkey = false;
            let mut trigger_open_swenvkey = false;

            if app.is_locked {
                app.key_transfer_state.tab = KeyTransferTab::Import;
            }

            let usb_bundles = app.detected_usb_bundles();
            let has_usb_vol = app.usb_connected_volume.is_some()
                || !app.detected_usb_hidden_volumes.is_empty();
            let has_usb_slot = app.has_any_usb_key_slot_attached();

            ui.column().w(w).gap(10).children(|ui| {
                if !app.is_locked {
                    ui.tabs(
                        &mut app.key_transfer_state.tab,
                        &[
                            (
                                KeyTransferTab::Export,
                                tr("导出密钥到其他电脑", "Export Key to Another PC"),
                            ),
                            (
                                KeyTransferTab::Import,
                                tr("导入其他电脑密钥", "Import Key from Another PC"),
                            ),
                        ],
                    );
                } else {
                    ui.badge(tr(
                        "锁定态 · 导入其他电脑密钥包并配对本机",
                        "Locked · Import Key Bundle & Pair This PC",
                    ))
                    .primary();
                }

                match app.key_transfer_state.tab {
                    KeyTransferTab::Export => {
                        ui.text(tr(
                            "将本机后量子主密钥（及可选方案快照）通过传输口令（Argon2id）加密打包，以便在另一台电脑解锁或共用同一把钥匙 U 盘。",
                            "Encrypts your post-quantum master key (and optional profile snapshot) with an Argon2id transfer passphrase for pairing another PC.",
                        ))
                        .text_sm()
                        .muted()
                        .w_fill();

                        ui.column()
                            .w_fill()
                            .p(10)
                            .gap(6)
                            .rounded(6)
                            .border(1, theme.border)
                            .bg(theme.surface)
                            .children(|ui| {
                                ui.row().w_fill().items_center().children(|ui| {
                                    ui.text(tr("导出目标", "Export Destination")).muted();
                                    ui.spacer();
                                    if ui
                                        .button(tr("刷新 U 盘", "Refresh USB"))
                                        .icon(IconName::Refresh)
                                        .small()
                                        .ghost()
                                        .clicked()
                                    {
                                        app.worker.send(WorkerCommand::PollHardwareDeviceChange);
                                    }
                                });
                                ui.radio(
                                    &mut app.key_transfer_state.export_target,
                                    KeyExportTarget::ToUsbHiddenVolume,
                                    tr(
                                        "直接写入当前已连接的 U 盘隐藏卷（多电脑共用同一把 U 盘推荐）",
                                        "Write directly to attached USB hidden volume (Recommended for multi-PC shared USB)",
                                    ),
                                )
                                .disabled(!has_usb_vol);

                                if !has_usb_vol {
                                    ui.text(tr(
                                        "（当前未检测到包含隐藏卷的钥匙 U 盘，可先绑定 U 盘或导出为 .swenvkey 文件）",
                                        "(No attached SwitchEnv USB hidden volume detected; bind a USB drive first or export as .swenvkey)",
                                    ))
                                    .text_sm()
                                    .muted()
                                    .w_fill();
                                }

                                ui.radio(
                                    &mut app.key_transfer_state.export_target,
                                    KeyExportTarget::ToFile,
                                    tr(
                                        "导出为独立密钥包文件（.swenvkey）",
                                        "Export as standalone encrypted bundle (.swenvkey)",
                                    ),
                                );
                            });

                        if app.key_transfer_state.export_target
                            == KeyExportTarget::ToUsbHiddenVolume
                            && !has_usb_vol
                        {
                            app.key_transfer_state.export_target = KeyExportTarget::ToFile;
                        }

                        ui.checkbox(
                            &mut app.key_transfer_state.include_profiles,
                            tr(
                                "同时打包当前全部加密方案快照（推荐）",
                                "Also bundle a snapshot of all current encrypted profiles (Recommended)",
                            ),
                        );

                        ui.column().w_fill().gap(4).children(|ui| {
                            ui.text(tr(
                                "传输加密口令（至少 6 位）",
                                "Transfer Passphrase (at least 6 characters)",
                            ))
                            .muted();
                            ui.text_input(&mut app.key_transfer_state.export_passphrase)
                                .password()
                                .revealable()
                                .placeholder(tr("设置一次性传输口令…", "Set transfer passphrase…"))
                                .w_fill();
                        });

                        ui.column().w_fill().gap(4).children(|ui| {
                            ui.text(tr("确认传输口令", "Confirm Transfer Passphrase"))
                                .muted();
                            ui.text_input(&mut app.key_transfer_state.export_confirm_passphrase)
                                .password()
                                .revealable()
                                .placeholder(tr("再次输入传输口令…", "Re-enter transfer passphrase…"))
                                .w_fill();
                        });

                        if let Some(ref ok_msg) = app.key_transfer_state.export_success {
                            ui.alert(ok_msg).success();
                        }
                        if let Some(ref err) = app.key_transfer_state.export_error {
                            ui.alert(err).danger();
                        }

                        ui.row().w_fill().items_center().gap(8).children(|ui| {
                            if app.key_transfer_state.export_busy {
                                ui.spinner().size(16);
                                ui.text(tr("正在加密生成迁移包…", "Encrypting transfer bundle…"))
                                    .text_sm()
                                    .muted();
                            }
                            ui.spacer();
                            if ui
                                .button(tr("关闭", "Close"))
                                .disabled(app.key_transfer_state.export_busy)
                                .clicked()
                            {
                                do_close = true;
                            }
                            let export_lbl = match app.key_transfer_state.export_target {
                                KeyExportTarget::ToUsbHiddenVolume => {
                                    tr("加密并写入 U 盘隐藏卷", "Encrypt & Write to USB")
                                }
                                KeyExportTarget::ToFile => {
                                    tr("选择路径并导出 .swenvkey…", "Export .swenvkey…")
                                }
                            };
                            if ui
                                .button(export_lbl)
                                .icon(IconName::Upload)
                                .primary()
                                .disabled(app.key_transfer_state.export_busy)
                                .clicked()
                            {
                                let len = app.key_transfer_state.export_passphrase.chars().count();
                                if len < MIN_MASTER_PASSWORD_CHARS {
                                    app.key_transfer_state.export_error = Some(
                                        tr(
                                            "传输口令至少需要 6 个字符。",
                                            "Transfer passphrase must be at least 6 characters.",
                                        )
                                        .to_string(),
                                    );
                                } else if app.key_transfer_state.export_passphrase
                                    != app.key_transfer_state.export_confirm_passphrase
                                {
                                    app.key_transfer_state.export_error = Some(
                                        tr(
                                            "两次输入的传输口令不一致。",
                                            "Transfer passphrases do not match.",
                                        )
                                        .to_string(),
                                    );
                                } else if app.key_transfer_state.export_target
                                    == KeyExportTarget::ToUsbHiddenVolume
                                {
                                    let passphrase =
                                        app.key_transfer_state.export_passphrase.clone();
                                    let include_profiles =
                                        app.key_transfer_state.include_profiles;
                                    app.key_transfer_state.export_busy = true;
                                    app.key_transfer_state.export_error = None;
                                    app.key_transfer_state.export_success = None;
                                    app.worker.send(WorkerCommand::ExportTransferBundle {
                                        passphrase,
                                        include_profiles,
                                        to_usb_hidden_volume: true,
                                        file_path: None,
                                    });
                                } else {
                                    app.key_transfer_state.export_error = None;
                                    trigger_save_swenvkey = true;
                                }
                            }
                        });
                    }
                    KeyTransferTab::Import => {
                        // Source selector: USB hidden volume bundle vs external .swenvkey file
                        ui.column()
                            .w_fill()
                            .p(10)
                            .gap(6)
                            .rounded(6)
                            .border(1, theme.border)
                            .bg(theme.surface)
                            .children(|ui| {
                                ui.row().w_fill().items_center().children(|ui| {
                                    ui.text(tr("密钥迁移包来源", "Transfer Bundle Source"))
                                        .muted();
                                    ui.spacer();
                                    if ui
                                        .button(tr("刷新 U 盘", "Refresh USB"))
                                        .icon(IconName::Refresh)
                                        .small()
                                        .ghost()
                                        .clicked()
                                    {
                                        app.worker.send(WorkerCommand::PollHardwareDeviceChange);
                                    }
                                });

                                ui.radio(
                                    &mut app.key_transfer_state.import_source,
                                    KeyImportSource::FromUsbBundle,
                                    tr(
                                        "从已插入 U 盘隐藏卷中的迁移包导入",
                                        "From transfer bundle on attached USB hidden volume",
                                    ),
                                );

                                if app.key_transfer_state.import_source
                                    == KeyImportSource::FromUsbBundle
                                {
                                    if usb_bundles.is_empty() {
                                        ui.text(tr(
                                            "未在已插入的 U 盘隐藏卷中发现迁移包（请先在原电脑导出至 U 盘隐藏卷，或改选本地 .swenvkey 文件）。",
                                            "No transfer bundle found on attached USB hidden volumes (export to USB on source PC first, or browse a .swenvkey file).",
                                        ))
                                        .text_sm()
                                        .muted()
                                        .w_fill();
                                    } else {
                                        if app.key_transfer_state.selected_usb_bundle_idx
                                            >= usb_bundles.len()
                                        {
                                            app.key_transfer_state.selected_usb_bundle_idx = 0;
                                        }
                                        let options: Vec<(usize, String)> = usb_bundles
                                            .iter()
                                            .enumerate()
                                            .map(|(i, b)| {
                                                let lbl = match b.volume_label.as_deref() {
                                                    Some(v) if !v.is_empty() => {
                                                        format!("Key ID: {} ({})", b.formatted_key_id, v)
                                                    }
                                                    _ => format!("Key ID: {}", b.formatted_key_id),
                                                };
                                                (i, lbl)
                                            })
                                            .collect();
                                        ui.select(
                                            &mut app.key_transfer_state.selected_usb_bundle_idx,
                                            &options,
                                        )
                                        .w_fill()
                                        .small();
                                    }
                                }

                                ui.radio(
                                    &mut app.key_transfer_state.import_source,
                                    KeyImportSource::FromFile,
                                    tr(
                                        "从本地 .swenvkey 文件导入",
                                        "From local .swenvkey bundle file",
                                    ),
                                );

                                if app.key_transfer_state.import_source == KeyImportSource::FromFile
                                {
                                    ui.row().w_fill().items_center().gap(8).children(|ui| {
                                        let file_disp = app
                                            .key_transfer_state
                                            .import_file_path
                                            .as_ref()
                                            .and_then(|p| p.file_name())
                                            .and_then(|n| n.to_str())
                                            .unwrap_or_else(|| {
                                                tr("尚未选择文件", "No file selected")
                                            })
                                            .to_string();
                                        ui.text(file_disp)
                                            .mono()
                                            .text_sm()
                                            .truncate()
                                            .w_fill();
                                        if ui
                                            .button(tr("浏览…", "Browse…"))
                                            .icon(IconName::FolderOpen)
                                            .small()
                                            .clicked()
                                        {
                                            trigger_open_swenvkey = true;
                                        }
                                    });
                                    if let Some(ref meta) = app.key_transfer_state.import_file_meta
                                    {
                                        let meta_line = if is_en() {
                                            format!(
                                                "Bundle info: {} profile(s) · {}",
                                                meta.profile_count,
                                                if meta.requires_usb_secret {
                                                    "Bound to USB key"
                                                } else {
                                                    "Standalone bundle"
                                                }
                                            )
                                        } else {
                                            format!(
                                                "包信息：含 {} 个方案快照 · {}",
                                                meta.profile_count,
                                                if meta.requires_usb_secret {
                                                    "需配合绑定 U 盘钥匙解密"
                                                } else {
                                                    "独立密钥迁移包"
                                                }
                                            )
                                        };
                                        ui.text(meta_line).text_sm().muted().w_fill();
                                    }
                                }
                            });

                        ui.column().w_fill().gap(4).children(|ui| {
                            ui.text(tr("传输解密口令", "Transfer Passphrase")).muted();
                            ui.text_input(&mut app.key_transfer_state.import_passphrase)
                                .password()
                                .revealable()
                                .placeholder(tr(
                                    "输入导出该密钥包时设置的口令…",
                                    "Enter passphrase used during export…",
                                ))
                                .w_fill();
                        });

                        // Target protection mode on THIS computer
                        let can_bind_usb = has_usb_slot || !usb_bundles.is_empty();
                        if app.key_transfer_state.import_target_security
                            == KeyImportSecurityChoice::BindSameUsb
                            && !can_bind_usb
                        {
                            app.key_transfer_state.import_target_security =
                                KeyImportSecurityChoice::UseDefaultDpapi;
                        }

                        ui.column()
                            .w_fill()
                            .p(10)
                            .gap(6)
                            .rounded(6)
                            .border(1, theme.border)
                            .bg(theme.surface)
                            .children(|ui| {
                                ui.text(tr(
                                    "导入后在本机采用的加密方式",
                                    "Protection Mode to Use on This PC",
                                ))
                                .muted();

                                ui.radio(
                                    &mut app.key_transfer_state.import_target_security,
                                    KeyImportSecurityChoice::BindSameUsb,
                                    tr(
                                        "绑定当前同一把 U 盘钥匙（多电脑插拔同一把 U 盘免密解锁）",
                                        "Bind this attached USB key (plug-and-play unlock across PCs)",
                                    ),
                                )
                                .disabled(!can_bind_usb);

                                ui.radio(
                                    &mut app.key_transfer_state.import_target_security,
                                    KeyImportSecurityChoice::SetMasterPassword,
                                    tr(
                                        "在本机设置主密码加密（锁屏/睡眠/注销后需验证）",
                                        "Set a Master Password on this PC (verify after lock/sleep/sign-out)",
                                    ),
                                );

                                if app.key_transfer_state.import_target_security
                                    == KeyImportSecurityChoice::SetMasterPassword
                                {
                                    ui.row().w_fill().gap(6).children(|ui| {
                                        ui.text_input(
                                            &mut app.key_transfer_state.import_new_master_pwd,
                                        )
                                        .password()
                                        .revealable()
                                        .small()
                                        .placeholder(tr("本机主密码(>=6位)", "New master pwd (>=6)"))
                                        .w_fill();
                                        ui.text_input(
                                            &mut app
                                                .key_transfer_state
                                                .import_new_master_pwd_confirm,
                                        )
                                        .password()
                                        .revealable()
                                        .small()
                                        .placeholder(tr("确认主密码", "Confirm password"))
                                        .w_fill();
                                    });
                                    ui.text_input(
                                        &mut app.key_transfer_state.import_new_master_hint,
                                    )
                                    .small()
                                    .placeholder(tr("可选密码提示词", "Optional password hint"))
                                    .w_fill();
                                }

                                ui.radio(
                                    &mut app.key_transfer_state.import_target_security,
                                    KeyImportSecurityChoice::UseDefaultDpapi,
                                    tr(
                                        "使用本机系统默认 DPAPI 加密",
                                        "Use default Windows DPAPI on this PC",
                                    ),
                                );
                            });

                        if app.key_transfer_state.import_source == KeyImportSource::FromUsbBundle {
                            ui.checkbox(
                                &mut app.key_transfer_state.delete_usb_bundle_after,
                                tr(
                                    "配对成功后擦除 U 盘上的一次性迁移包（保留 U 盘硬件解锁密钥）",
                                    "Erase one-time transfer bundle from USB after pairing (keeps USB key slot)",
                                ),
                            );
                        }

                        if let Some(ref err) = app.key_transfer_state.import_error {
                            ui.alert(err).danger();
                        }

                        ui.row().w_fill().items_center().gap(8).children(|ui| {
                            if app.key_transfer_state.import_busy {
                                ui.spinner().size(16);
                                ui.text(tr("正在解密并配对本机密钥…", "Decrypting & pairing key…"))
                                    .text_sm()
                                    .muted();
                            }
                            ui.spacer();
                            if ui
                                .button(tr("取消", "Cancel"))
                                .disabled(app.key_transfer_state.import_busy)
                                .clicked()
                            {
                                do_close = true;
                            }
                            if ui
                                .button(tr("解密并导入本机", "Decrypt & Import"))
                                .icon(IconName::Download)
                                .primary()
                                .disabled(app.key_transfer_state.import_busy)
                                .clicked()
                            {
                                submit_key_transfer_import(app, &usb_bundles);
                            }
                        });
                    }
                }
            });

            if do_close {
                app.key_transfer_state.clear_secrets();
                ui.close_dialog("key_transfer_dialog");
            }
            if trigger_save_swenvkey {
                ui.show_file_dialog(
                    "export_swenvkey_file",
                    FileDialog::save_file()
                        .title(tr("保存跨电脑加密密钥迁移包", "Save Cross-PC Encrypted Key Bundle"))
                        .file_name("switchenv_transfer.swenvkey")
                        .filter(
                            tr("SwitchEnv 密钥迁移包", "SwitchEnv Key Bundle"),
                            &["swenvkey"],
                        ),
                );
            }
            if trigger_open_swenvkey {
                ui.show_file_dialog(
                    "import_swenvkey_file",
                    FileDialog::open_file()
                        .title(tr("选择要导入的密钥迁移包", "Select Key Transfer Bundle to Import"))
                        .filter(
                            tr("SwitchEnv 密钥迁移包", "SwitchEnv Key Bundle"),
                            &["swenvkey"],
                        ),
                );
            }
        });
}

fn submit_key_transfer_import(
    app: &mut SwitchEnvApp,
    usb_bundles: &[crate::ui::DetectedUsbBundleOption],
) {
    if app.key_transfer_state.import_passphrase.is_empty() {
        app.key_transfer_state.import_error = Some(
            tr("请输入密钥迁移包传输口令。", "Please enter the transfer passphrase.").to_string(),
        );
        return;
    }

    let (from_usb, file_path) = match app.key_transfer_state.import_source {
        KeyImportSource::FromUsbBundle => {
            let Some(sel) = usb_bundles.get(app.key_transfer_state.selected_usb_bundle_idx) else {
                app.key_transfer_state.import_error = Some(
                    tr(
                        "未检测到可用的 U 盘隐藏卷迁移包。",
                        "No USB hidden volume transfer bundle selected.",
                    )
                    .to_string(),
                );
                return;
            };
            (
                Some((sel.volume_guid_path.clone(), sel.key_id.clone())),
                None,
            )
        }
        KeyImportSource::FromFile => {
            let Some(ref path) = app.key_transfer_state.import_file_path else {
                app.key_transfer_state.import_error = Some(
                    tr(
                        "请先选择要导入的 .swenvkey 文件。",
                        "Please select a .swenvkey file first.",
                    )
                    .to_string(),
                );
                return;
            };
            (None, Some(path.clone()))
        }
    };

    let target_mode = match app.key_transfer_state.import_target_security {
        KeyImportSecurityChoice::UseDefaultDpapi => ImportTargetSecurityMode::Dpapi,
        KeyImportSecurityChoice::SetMasterPassword => {
            if app
                .key_transfer_state
                .import_new_master_pwd
                .chars()
                .count()
                < MIN_MASTER_PASSWORD_CHARS
            {
                app.key_transfer_state.import_error = Some(
                    tr(
                        "本机新主密码长度至少需要 6 个字符。",
                        "New master password on this PC must be at least 6 characters.",
                    )
                    .to_string(),
                );
                return;
            }
            if app.key_transfer_state.import_new_master_pwd
                != app.key_transfer_state.import_new_master_pwd_confirm
            {
                app.key_transfer_state.import_error = Some(
                    tr(
                        "两次输入的本机主密码不一致。",
                        "New master passwords do not match.",
                    )
                    .to_string(),
                );
                return;
            }
            let hint_trim = app
                .key_transfer_state
                .import_new_master_hint
                .trim()
                .to_string();
            ImportTargetSecurityMode::MasterPassword {
                password: app.key_transfer_state.import_new_master_pwd.clone(),
                hint: if hint_trim.is_empty() {
                    None
                } else {
                    Some(hint_trim)
                },
            }
        }
        KeyImportSecurityChoice::BindSameUsb => {
            let (vol_opt, kid_opt, lbl_opt) = if let Some(ref pair) = from_usb {
                let lbl = usb_bundles
                    .get(app.key_transfer_state.selected_usb_bundle_idx)
                    .and_then(|b| b.volume_label.clone());
                (Some(pair.0.clone()), Some(pair.1.clone()), lbl)
            } else {
                (None, None, None)
            };
            ImportTargetSecurityMode::BindCurrentUsb {
                volume_guid_path: vol_opt,
                key_id: kid_opt,
                device_label: lbl_opt,
            }
        }
    };

    let passphrase = app.key_transfer_state.import_passphrase.clone();
    let delete_usb_bundle_after = app.key_transfer_state.import_source
        == KeyImportSource::FromUsbBundle
        && app.key_transfer_state.delete_usb_bundle_after;

    app.key_transfer_state.import_busy = true;
    app.key_transfer_state.import_error = None;
    app.worker.send(WorkerCommand::ImportTransferBundle {
        from_usb,
        file_path,
        passphrase,
        target_mode,
        delete_usb_bundle_after,
    });
}
