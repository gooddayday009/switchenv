use crate::core::model::{
    normalize_key, AppearanceSetting, BackupPayload, BaselineValue, CloseBehavior, DiffCategory,
    EnvScope, HistoryActionKind, RegType, VarAction,
};
use crate::core::parser::parse_profile_text_with_path;
use crate::core::path::{split_path_raw, PathEntryStatus};
use crate::core::transfer::ExportFormat;
use crate::ui::{
    DirectEnvFormState, EditorMode, EnvTabMode, ImportTargetMode, PathEditMode, SwitchEnvApp,
    ValueDetailOrigin, ValueDetailState, VarFormState, VarOp, WorkspaceView,
};
use crate::worker::{RestorePreviewData, WorkerCommand};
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
        (format!("{}…（共 {} 字符）", head, count), true)
    } else {
        (val.to_string(), false)
    }
}

// ============================================================================
// 1. Profile Variable Editor (Matches prototype: no redundant title header)
// ============================================================================

pub fn render_profile_editor(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let Some(profile) = app.selected_profile().cloned() else {
        ui.empty("尚未选择或创建方案")
            .description("点击左侧「＋」按钮新建一个环境变量方案。");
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
                let table_btn = ui.button("表格").small();
                let table_btn = if app.editor_mode == EditorMode::Table {
                    table_btn.primary()
                } else {
                    table_btn.ghost()
                };
                if table_btn.clicked() {
                    app.editor_mode = EditorMode::Table;
                    app.var_form = VarFormState::default();
                }

                let text_btn = ui.button("文本").small();
                let text_btn = if app.editor_mode == EditorMode::Text {
                    text_btn.primary()
                } else {
                    text_btn.ghost()
                };
                if text_btn.clicked() {
                    if !dirty {
                        app.text_draft = profile.raw_text.clone();
                    }
                    app.editor_mode = EditorMode::Text;
                    app.var_form = VarFormState::default();
                }
            });
    };

    let render_action_buttons = |app: &mut SwitchEnvApp, ui: &mut Ui<'_>| {
        if ui
            .button("导入")
            .icon(IconName::Download)
            .small()
            .ghost()
            .disabled(dirty)
            .clicked()
        {
            ui.show_file_dialog(
                "import_config_file",
                FileDialog::open_file()
                    .title("选择要导入的环境配置文件")
                    .filter("环境配置文件", &["env", "json", "txt"]),
            );
        }

        if ui
            .button("导出")
            .icon(IconName::Upload)
            .small()
            .ghost()
            .disabled(dirty || total_count == 0)
            .clicked()
        {
            app.open_export_for_selected_profile();
        }

        if ui
            .button("新增变量")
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
                ("处理外部冲突", false, true)
            } else if needs_reapply {
                ("预览并重新应用", dirty, false)
            } else if is_up_to_date_active {
                ("已生效", true, false)
            } else {
                ("预览并切换", dirty, false)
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

    if compact {
        ui.column().w_fill().gap(8).children(|ui| {
            ui.row().w_fill().center().gap(8).children(|ui| {
                ui.text("变量");
                ui.text(format!("{} 项", total_count)).muted();
                ui.spacer();
                render_mode_switch(app, ui);
            });
            ui.row().w_fill().items_center().gap(6).children(|ui| {
                render_action_buttons(app, ui);
            });
        });
    } else {
        ui.row().w_fill().center().gap(8).children(|ui| {
            ui.text("变量");
            ui.text(format!("{} 项", total_count)).muted();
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
                        ui.text("文本模式有未保存的改动，保存或放弃后可继续编辑表格。");
                        ui.spacer();
                        if ui.button("回到文本保存").small().clicked() {
                            app.editor_mode = EditorMode::Text;
                        }
                        if ui.button("放弃改动").small().ghost().clicked() {
                            app.discard_selected_draft();
                        }
                    });
            }

            // Two-column Variable Table (变量名 | 值), auto-height with wrapping, collapse >140 chars & click to view/edit
            if total_count == 0 {
                ui.empty("尚未配置变量")
                    .description("点击右上角「新增变量」或切换到「文本」模式粘贴。");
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
                                    ui.text("变量名").muted();
                                });
                                ui.column().w_fill().min_w(0).children(|ui| {
                                    ui.text("值").muted();
                                });
                                ui.column().w(68).children(|ui| {
                                    ui.text("操作").muted();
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
                                                            .button("查看全部")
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
                                                    ui.badge("删除").danger();
                                                }
                                            }
                                        });
                                        ui.column().w(68).children(|ui| {
                                            if ui
                                                .button("编辑")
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
                                                ui.badge("用户前置").warning();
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
                                            if ui
                                                .button(format!(
                                                    "… 共 {} 项，点击查看/编辑",
                                                    profile.path_entries.len()
                                                ))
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
                                            .button("编辑")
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
            ui.text("每行输入 KEY=VALUE、unset KEY 或 PATH=目录1;目录2（前置到用户 Path），以 # 开头为注释")
                .muted();
            let resp = ui
                .textarea(&mut app.text_draft)
                .multiline(10)
                .w_fill()
                .placeholder("API_BASE_URL=http://127.0.0.1:8080\nunset HTTPS_PROXY");
            if resp.changed() {
                app.track_text_draft();
            }
            if let Some(ref err) = app.text_error {
                ui.alert(err).danger();
            }
            ui.row().w_fill().center().gap(8).children(|ui| {
                if ui.button("# 切换注释").small().clicked() {
                    app.toggle_text_comments();
                }
                ui.kbd("Ctrl+/");
                if dirty {
                    ui.text("有未保存的改动").muted();
                } else if let Some(ref st) = app.text_status {
                    ui.text(st).muted();
                }
                ui.spacer();
                if ui
                    .button("保存文本")
                    .primary()
                    .small()
                    .disabled(!dirty)
                    .clicked()
                {
                    app.save_text_draft();
                }
            });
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
                ui.text("用户 Path 前置目录");
                let summary = if profile.path_entries.is_empty() {
                    "未配置前置目录（保持原有用户 Path）".to_string()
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
                .button("编辑 Path")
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
            ui.heading(format!("{} · 编辑 Path", profile_name));
            ui.text("仅前置到用户 Path（生效顺序：系统 → 方案前置 → 用户）")
                .muted()
                .truncate()
                .w_fill();
        });
        if ui.button("返回方案").small().clicked() {
            go_back = true;
        }
        if ui
            .button("保存 Path 配置")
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
        ui.alert(format!(
            "存在 {} 项目录校验未通过，修正后才能保存。",
            blocked_total
        ))
        .danger();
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

    // Toolbar: Prepend directories count + [列表] [文本] mode switch
    ui.row().w_fill().items_center().gap(8).children(|ui| {
        ui.text("前置目录");
        ui.text(format!("{} 项", app.path_draft.len())).muted();
        ui.spacer();
        ui.row()
            .p(2)
            .gap(2)
            .rounded(6)
            .border(1, theme.border)
            .bg(theme.surface)
            .children(|ui| {
                let list_btn = ui.button("列表").small();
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

                let text_btn = ui.button("文本").small();
                let text_btn = if app.path_mode == PathEditMode::Text {
                    text_btn.primary()
                } else {
                    text_btn.ghost()
                };
                if text_btn.clicked() {
                    app.path_text_draft = app.path_draft.join("\n");
                    app.path_mode = PathEditMode::Text;
                }
            });
    });

    match app.path_mode {
        PathEditMode::List => {
            ui.row().w_fill().gap(8).children(|ui| {
                let inp = ui
                    .text_input(&mut app.path_input)
                    .placeholder("输入本地目录路径，例如 D:\\Tools\\jdk-21\\bin")
                    .w_fill();
                let enter_add = inp.submitted();
                if ui.button("选择文件夹…").icon(IconName::FolderOpen).clicked() {
                    ui.show_file_dialog(
                        "pick_path_folder",
                        FileDialog::open_folder().title("选择要前置到用户 Path 的本地目录"),
                    );
                }
                if ui.button("添加").icon(IconName::Plus).clicked() || enter_add {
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
                        ui.text("尚未添加前置目录，可输入路径或点击「选择文件夹…」。")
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
                                                ui.badge("通过").success();
                                            }
                                            Some(PathEntryStatus::Duplicate { .. }) => {
                                                ui.badge("重复").warning();
                                            }
                                            Some(PathEntryStatus::Blocked { .. }) => {
                                                ui.badge("阻止").danger();
                                            }
                                            None => {
                                                ui.badge("校验中…");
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
                                    .button("上移")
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
                                    .button("下移")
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
                                    .button("删除")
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
                .placeholder("每行一个本地目录，顺序即前置优先级，# 开头为注释");
            if resp.changed() {
                app.sync_path_text_to_list();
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
                if ui.button("# 切换注释").small().clicked() {
                    app.toggle_path_text_comments();
                }
                ui.kbd("Ctrl+/");
                let status_str = if app.path_draft.is_empty() {
                    "当前无前置目录".to_string()
                } else if blocked_count > 0 {
                    format!("{} 项 · {} 项被阻止", app.path_draft.len(), blocked_count)
                } else if warn_count > 0 {
                    format!("{} 项 · {} 项重复", app.path_draft.len(), warn_count)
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
                                        ui.badge("阻止").danger();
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
                                        ui.badge("重复").warning();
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
            format!("常用命令命中预览（{} 项变化/受系统级遮蔽）", changed_hits)
        } else if preview.command_hits.is_empty() {
            "常用命令命中预览（未检测到常见命令）".to_string()
        } else {
            format!("常用命令命中预览（{} 项 · 无变化）", preview.command_hits.len())
        };

        ui.collapsible(hit_title)
            .default_open(changed_hits > 0)
            .children(|ui| {
                ui.column().w_fill().gap(4).children(|ui| {
                    if preview.command_hits.is_empty() {
                        ui.text("未在可解析 Path 中检测到常见开发命令。").muted();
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
                                        ui.badge("变化").primary();
                                    } else if hit.system_shadows_new {
                                        ui.badge("系统级优先").warning();
                                    } else {
                                        ui.badge("无变化");
                                    }
                                    let detail = if hit.changed {
                                        format!(
                                            "{} → {}",
                                            hit.before_hit.as_deref().unwrap_or("未命中"),
                                            hit.after_hit.as_deref().unwrap_or("未命中")
                                        )
                                    } else {
                                        hit.after_hit
                                            .as_deref()
                                            .unwrap_or("未命中")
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

        let order_title = format!(
            "有效 Path 顺序预览（系统 {} · 前置 {} · 用户 {}）",
            preview.system_entries.len(),
            preview.effective_prepend.len(),
            preview.user_entries.len()
        );
        ui.collapsible(order_title).children(|ui| {
            ui.column()
                .w_fill()
                .p(10)
                .gap(6)
                .rounded(6)
                .border(1, theme.border)
                .bg(theme.surface)
                .children(|ui| {
                    ui.text("系统级 Path（只读）").muted();
                    if preview.system_entries.is_empty() {
                        ui.text("  无").muted();
                    } else {
                        for e in preview.system_entries.iter().take(8) {
                            ui.text(format!(
                                "  • {}",
                                if e.is_empty() { "（空条目）" } else { e }
                            ))
                            .mono()
                            .muted()
                            .truncate()
                            .w_fill()
                            .selectable();
                        }
                        if preview.system_entries.len() > 8 {
                            ui.text(format!("  … 及其他 {} 项", preview.system_entries.len() - 8))
                                .muted();
                        }
                    }

                    ui.text("方案前置（本次生效）").muted();
                    if preview.effective_prepend.is_empty() {
                        ui.text("  无").muted();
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

                    ui.text("原有用户级 Path（只读）").muted();
                    if preview.user_entries.is_empty() {
                        ui.text("  无").muted();
                    } else {
                        for e in preview.user_entries.iter().take(8) {
                            ui.text(format!(
                                "  • {}",
                                if e.is_empty() { "（空条目）" } else { e }
                            ))
                            .mono()
                            .muted()
                            .truncate()
                            .w_fill()
                            .selectable();
                        }
                        if preview.user_entries.len() > 8 {
                            ui.text(format!("  … 及其他 {} 项", preview.user_entries.len() - 8))
                                .muted();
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
        summary_parts.push(format!("新增 {}", add_n));
    }
    if upd_n > 0 {
        summary_parts.push(format!("更新 {}", upd_n));
    }
    if rem_n > 0 {
        summary_parts.push(format!("移除 {}", rem_n));
    }
    if res_n > 0 {
        summary_parts.push(format!("恢复 {}", res_n));
    }
    if path_changed {
        summary_parts.push("Path 前置变更".to_string());
    }
    let summary_text = if summary_parts.is_empty() {
        "无变量变更".to_string()
    } else {
        summary_parts.join(" · ")
    };

    ui.row().w_fill().center().gap(8).children(|ui| {
        ui.heading("差异审阅");
        ui.badge("作用域：当前用户");
        ui.spacer();
        ui.text(summary_text).muted();
    });

    if !pending.plan.blocked_reasons.is_empty() {
        ui.alert(pending.plan.blocked_reasons.join("\n"))
            .title("无法应用")
            .danger();
    }

    if pending.plan.diffs.is_empty() {
        ui.alert("当前方案与生效环境没有变量差异。确认后将更新已应用状态记录。")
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
                            ui.text("变量名").muted();
                        });
                        ui.column().w_fill().children(|ui| {
                            ui.text("变更前（当前）").muted();
                        });
                        ui.column().w_fill().children(|ui| {
                            ui.text("变更后（应用）").muted();
                        });
                    });

                let groups = [
                    (DiffCategory::Add, "新增用户值"),
                    (DiffCategory::Update, "更新用户值"),
                    (DiffCategory::Remove, "移除用户值"),
                    (DiffCategory::Restore, "退出接管并恢复原值"),
                    (DiffCategory::PathUpdate, "用户 Path 变更"),
                    (DiffCategory::PathRestore, "恢复原有用户 Path"),
                ];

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
                            ui.text(format!("{}（{}）", title, items.len())).muted();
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
                                                    ui.badge("新增用户同名值").warning();
                                                } else {
                                                    ui.badge("新增").success();
                                                }
                                            }
                                            DiffCategory::Update => {
                                                ui.badge("更新").primary();
                                            }
                                            DiffCategory::Remove => {
                                                ui.badge("移除用户值").danger();
                                            }
                                            DiffCategory::Restore => {
                                                ui.badge("恢复原值");
                                            }
                                            DiffCategory::PathUpdate => {
                                                ui.badge("用户前置合并").warning();
                                            }
                                            DiffCategory::PathRestore => {
                                                ui.badge("恢复原 Path");
                                            }
                                        }
                                    });
                                    if item.system_value.is_some() {
                                        ui.text("系统级原值保持不变").muted();
                                    } else if matches!(cat, DiffCategory::PathUpdate) {
                                        ui.text("系统级 Path 保持优先").muted();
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
                                            ui.text("（未设置）").muted();
                                        } else {
                                            for seg in split_path_raw(&raw) {
                                                ui.text(if seg.is_empty() {
                                                    "（空条目）"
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
                                            ui.text("（未设置）").muted();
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
                                                        "（空条目）"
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
                                                    format!(
                                                        "命令 {} 命中变化：{} → {}",
                                                        h.command,
                                                        h.before_hit
                                                            .as_deref()
                                                            .unwrap_or("未命中"),
                                                        h.after_hit
                                                            .as_deref()
                                                            .unwrap_or("未命中")
                                                    )
                                                } else {
                                                    format!(
                                                        "命令 {} 仍由系统级优先命中：{}",
                                                        h.command,
                                                        h.after_hit
                                                            .as_deref()
                                                            .unwrap_or("未命中")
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
        if ui.button("返回编辑").clicked() {
            do_cancel = true;
        }
        if ui.button("应用变更").primary().disabled(blocked).clicked() {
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
        ui.heading("外部改动冲突");
        ui.text("受管变量已被外部修改，请核对后选择保留外部改动并停用，或取消操作")
            .muted();
    });

    ui.alert("检测到已接管的用户变量被 Windows 设置或其他工具修改。为避免覆盖外部改动，自动切换已暂停。")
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
            resolution: "保留外部现值（放弃接管）".to_string(),
        });
    }
    if let Some(ref applied) = app.applied {
        for (norm, managed) in &applied.managed_keys {
            if conflicted_norms.contains(norm) {
                continue;
            }
            rows.push(ConflictRowDisplay {
                key: managed.key.clone(),
                actual: managed.expected.display(),
                expected: managed.expected.display(),
                resolution: format!("恢复基线：{}", managed.baseline.display()),
            });
        }
    }

    if rows.is_empty() {
        ui.text("当前无外部冲突。").muted();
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
                            ui.text("变量名").muted();
                        });
                        ui.column().w_fill().min_w(0).children(|ui| {
                            ui.text("当前现值（外部）").muted();
                        });
                        ui.column().w_fill().min_w(0).children(|ui| {
                            ui.text("SwitchEnv 预期值").muted();
                        });
                        ui.column().w(180).children(|ui| {
                            ui.text("停用后处理").muted();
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
        if ui.button("取消").clicked() {
            app.view = WorkspaceView::ProfileEditor;
        }
        if ui
            .button("停用并保留外部改动")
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
        ui.heading("系统Env");
        ui.text("查看新进程生效环境；在「系统级」或「用户级」页可直接新增、修改或删除变量")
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
                    (EnvTabMode::Effective, "当前生效项"),
                    (EnvTabMode::System, "系统级"),
                    (EnvTabMode::User, "用户级"),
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
                EnvScope::System => "新增系统变量",
                EnvScope::User => "新增用户变量",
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
            .button("导出")
            .icon(IconName::Upload)
            .small()
            .ghost()
            .clicked()
        {
            if let Some(ref views) = app.env_views {
                let (title, rows) = match app.env_tab {
                    EnvTabMode::Effective => ("当前生效环境", views.effective.clone()),
                    EnvTabMode::System => ("系统级环境变量", views.system.clone()),
                    EnvTabMode::User => ("用户级环境变量", views.user.clone()),
                };
                app.open_export_for_env_rows(title, &rows);
            }
        }
        if ui
            .button("刷新")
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
                    ui.badge("管理员模式").success();
                    ui.text("当前具备管理员权限，可直接修改系统级环境变量（HKLM）。")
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
                    ui.text("修改系统级环境变量（HKLM）需要管理员权限。")
                        .w_fill()
                        .selectable();
                    if ui.button("以管理员身份重启").primary().small().clicked() {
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
                    ui.text("修改系统级环境变量（HKLM）需要管理员权限。")
                        .w_fill()
                        .selectable();
                    if ui.button("以管理员身份重启").primary().small().clicked() {
                        do_relaunch = true;
                    }
                });
        }
        if do_relaunch {
            app.trigger_relaunch_as_admin(ui);
        }
    }

    let Some(ref views) = app.env_views else {
        ui.text("正在读取环境变量…").muted();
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
            .placeholder("筛选变量名或值...")
            .small();
        if compact {
            search.w_fill();
        } else {
            search.w(280);
            ui.spacer();
        }
        let count_text = if q.is_empty() {
            format!("{} 项", total_all.unwrap_or(0))
        } else {
            format!("{} / {} 项", filtered.len(), total_all.unwrap_or(0))
        };
        ui.text(count_text).muted();
    });

    if filtered.is_empty() {
        ui.empty("没有匹配的环境变量。");
        return;
    }

    let mut edit_target: Option<(EnvScope, String, String, RegType)> = None;
    let mut detail_target: Option<ValueDetailState> = None;
    let env_key_w = if very_narrow { 120.0 } else { 220.0 };
    let env_act_w = if editable_scope.is_some() { 112.0 } else { 52.0 };

    // Responsive layout:
    // - Compact/small screen (<780px): 2-row card per item (top: Key + actions, bottom: full-width wrapped Value)
    // - Wide screen (>=780px): 3-column table (变量名 | 值 | 操作)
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
                            ui.text("变量名").muted();
                        });
                        ui.column().w_fill().min_w(0).children(|ui| {
                            ui.text("值").muted();
                        });
                        ui.column().w(env_act_w).children(|ui| {
                            ui.text("操作").muted();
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
                                    .button("查看")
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
                                        .button("编辑")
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
                                        "（空条目）"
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
                                    if ui
                                        .button(format!("… 共 {} 项，点击查看全部", segs.len()))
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
                                        .button("查看全部")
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
                                            "（空条目）"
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
                                        if ui
                                            .button(format!("… 共 {} 项，点击查看全部", segs.len()))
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
                                            .button("查看全部")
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
                                    .button("查看")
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
                                        .button("编辑")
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
// 6. History & Backup Panel (P0-12, 3-column table matching prototype)
// ============================================================================

pub fn render_history(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let theme = ui.theme();

    ui.column().gap(4).children(|ui| {
        ui.heading("历史与备份");
        ui.text("后量子加密存储（NIST FIPS 203 ML-KEM-1024 + AES-256-GCM）· 记录方案修改、应用、停用、恢复与手动备份")
            .muted();
    });

    ui.row().w_fill().center().gap(8).children(|ui| {
        ui.text("操作记录");
        ui.spacer();
        if ui
            .button("备份系统变量")
            .icon(IconName::Plus)
            .small()
            .ghost()
            .clicked()
        {
            app.worker.send(WorkerCommand::CreateManualSystemBackup);
        }
        if ui.button("创建备份").icon(IconName::Plus).small().clicked() {
            app.worker.send(WorkerCommand::CreateManualBackup);
        }
    });

    if app.history.is_empty() {
        ui.empty("暂无操作记录")
            .description("修改方案、修改系统/用户变量或点击右上角「创建备份」后将显示在此处。");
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
                            ui.text("时间").muted();
                        });
                        ui.column().w_fill().min_w(0).children(|ui| {
                            ui.text("操作").muted();
                        });
                        ui.column().w(196).children(|ui| {
                            ui.text("备份").muted();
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
                                        ui.badge("系统级").warning();
                                    }
                                    ui.spacer();
                                    ui.text(&local_ts).muted();
                                });
                                ui.text(&entry.summary).muted().w_fill().selectable();
                                if let Some(ref bid) = entry.backup_id {
                                    ui.row().w_fill().gap(6).children(|ui| {
                                        if ui
                                            .button("查看内容")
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
                                            "方案已删"
                                        } else if is_manual {
                                            "恢复备份"
                                        } else {
                                            "恢复前状态"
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
                                            ui.badge("系统级").warning();
                                        }
                                    });
                                    ui.text(&entry.summary).muted().w_fill().selectable();
                                });
                                ui.row().w(196).gap(6).children(|ui| {
                                    if let Some(ref bid) = entry.backup_id {
                                        if ui
                                            .button("查看内容")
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
                                            "方案已删"
                                        } else if is_manual {
                                            "恢复备份"
                                        } else {
                                            "恢复前状态"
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
        .title("注意事项")
        .children(|ui| {
            ui.column().w(w).gap(10).children(|ui| {
                ui.text("应用范围与系统变量");
                ui.text("方案默认写入当前用户（HKCU\\Environment），停用时恢复首次接管前的值。在「系统Env → 系统级」中可直接新增、修改或删除系统级变量（需管理员权限，可一键提权重启）。")
                    .muted()
                    .w_fill()
                    .selectable();

                ui.text("本地数据与备份加密");
                ui.text("方案、已应用状态与全部历史备份均采用 NIST FIPS 203 ML-KEM-1024 + HKDF-SHA3-256 + AES-256-GCM 后量子信封加密，主密钥由当前用户 Windows DPAPI 保护。")
                    .muted()
                    .w_fill()
                    .selectable();

                ui.text("同名优先级");
                ui.text("普通同名变量通常以用户级为准。方案文本中，最后一条未注释的同名定义生效。")
                    .muted()
                    .w_fill()
                    .selectable();

                ui.text("Path 变更");
                ui.text("系统 Path 在前，用户 Path 在后。Path 使用专用流程检查目录和命令命中变化，确认后随方案应用。")
                    .muted()
                    .w_fill()
                    .selectable();

                ui.text("生效时间");
                ui.text("用新开的验证终端核对。已打开的终端和 IDE 可能仍使用原环境。")
                    .muted()
                    .w_fill()
                    .selectable();

                ui.row().w_fill().children(|ui| {
                    ui.spacer();
                    if ui.button("关闭").primary().clicked() {
                        ui.close_dialog("notes_dialog");
                    }
                });
            });
        });
}

pub fn render_settings_dialog(app: &mut SwitchEnvApp, ui: &mut Ui<'_>) {
    let mut changed = false;
    let mut do_relaunch_admin = false;
    let is_elevated = crate::platform::windows::is_process_elevated();
    let w = dialog_width(ui, 420.0);
    ui.dialog("settings_dialog")
        .title("设置")
        .children(|ui| {
            ui.column().w(w).gap(12).children(|ui| {
                ui.text("外观");
                if ui
                    .select(
                        &mut app.settings.appearance,
                        &[
                            (AppearanceSetting::Auto, "跟随 Windows"),
                            (AppearanceSetting::Light, "浅色"),
                            (AppearanceSetting::Dark, "深色"),
                        ],
                    )
                    .w_fill()
                    .changed()
                {
                    changed = true;
                }

                ui.text("点击关闭按钮时");
                if ui
                    .select(
                        &mut app.settings.close_behavior,
                        &[
                            (CloseBehavior::Tray, "收起到系统托盘（推荐）"),
                            (CloseBehavior::Exit, "退出 SwitchEnv（已应用环境变量保持不变）"),
                        ],
                    )
                    .w_fill()
                    .changed()
                {
                    changed = true;
                }

                ui.text("启动选项");
                ui.row().w_fill().center().gap(8).children(|ui| {
                    if ui
                        .switch(&mut app.settings.run_as_admin, "以管理员身份启动")
                        .changed()
                    {
                        changed = true;
                    }
                    ui.spacer();
                    if is_elevated {
                        ui.badge("已提权").success();
                    }
                });
                if app.settings.run_as_admin && !is_elevated {
                    ui.row().w_fill().center().gap(8).children(|ui| {
                        ui.text("下次启动将自动请求管理员权限").muted().w_fill();
                        if ui.button("立即提权重启").small().clicked() {
                            do_relaunch_admin = true;
                        }
                    });
                }

                if ui
                    .switch(&mut app.settings.launch_at_startup, "开机自动启动")
                    .changed()
                {
                    changed = true;
                }

                ui.text("命令行工具 (CLI)");
                if ui
                    .switch(
                        &mut app.settings.cli_enabled,
                        "启用命令行工具（switchenv-cli）",
                    )
                    .changed()
                {
                    changed = true;
                }
                if app.settings.cli_enabled {
                    ui.text("已启用：可在终端使用 switchenv-cli list / status / show / use / off 查询与切换方案")
                        .muted();
                } else {
                    ui.text("未启用：命令行工具将拒绝查询与切换操作")
                        .muted();
                }

                ui.row().w_fill().children(|ui| {
                    ui.spacer();
                    if ui.button("关闭").primary().clicked() {
                        ui.close_dialog("settings_dialog");
                    }
                });
            });
        });

    if changed {
        app.worker.send(WorkerCommand::SaveSettings {
            settings: app.settings.clone(),
        });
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
        .title("恢复备份")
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
                        ui.text(format!(
                            "恢复「{}」修改前的内容（v{}，仅修改编辑态，当前生效环境不变）",
                            profile_name, backup_revision
                        ))
                        .muted();

                        let identical = backup_text == current_text
                            && backup_path_entries == current_path_entries;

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
                                    ui.text("当前内容").muted();
                                    let cur_disp = if current_text.is_empty() {
                                        "（空）".to_string()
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
                                    ui.text("将恢复的备份内容").muted();
                                    let bak_disp = if backup_text.is_empty() {
                                        "（空）".to_string()
                                    } else {
                                        backup_text.clone()
                                    };
                                    ui.text(bak_disp).mono().w_fill().selectable();
                                });
                        });

                        ui.row().w_fill().gap(8).children(|ui| {
                            ui.spacer();
                            if ui.button("取消").clicked() {
                                close_it = true;
                            }
                            if ui
                                .button("确认恢复")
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
                        ui.text(format!(
                            "恢复「{}」· {}",
                            description,
                            if plan.diffs.is_empty() {
                                "变量值无变化".to_string()
                            } else {
                                format!("{} 项用户级变更", plan.diffs.len())
                            }
                        ))
                        .muted();

                        if plan.diffs.is_empty() {
                            ui.text("当前用户级环境变量与该备份完全一致。").muted();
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
                                                ui.text("变量名").muted();
                                            });
                                            ui.column().w_fill().children(|ui| {
                                                ui.text("当前值").muted();
                                            });
                                            ui.column().w_fill().children(|ui| {
                                                ui.text("恢复后").muted();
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
                            if ui.button("取消").clicked() {
                                close_it = true;
                            }
                            if ui
                                .button("确认恢复")
                                .primary()
                                .disabled(!plan.blocked_reasons.is_empty() || plan.diffs.is_empty())
                                .clicked()
                            {
                                confirm_action = Some(WorkerCommand::ExecutePlan {
                                    plan: plan.clone(),
                                    kind: HistoryActionKind::EnvRestore,
                                    summary: format!("从备份恢复环境：{}", description),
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
                        ui.text(format!(
                            "恢复系统级备份「{}」· {}（需管理员权限）",
                            description,
                            if diffs.is_empty() {
                                "变量值无变化".to_string()
                            } else {
                                format!("{} 项系统级变更", diffs.len())
                            }
                        ))
                        .muted();

                        if diffs.is_empty() {
                            ui.text("当前系统级环境变量与该备份完全一致。").muted();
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
                                                    ui.text("变量名").muted();
                                                });
                                                ui.column().w_fill().min_w(0).children(|ui| {
                                                    ui.text("当前系统值").muted();
                                                });
                                                ui.column().w_fill().min_w(0).children(|ui| {
                                                    ui.text("恢复后").muted();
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
                            if ui.button("取消").clicked() {
                                close_it = true;
                            }
                            if ui
                                .button("确认恢复系统变量")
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
                        ui.text("无可恢复的备份数据。").muted();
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
        .title("导出环境配置（可选择 Key）")
        .children(|ui| {
            let total = app.export_state.items.len()
                + usize::from(!app.export_state.path_entries.is_empty());
            let selected_count = app.export_state.items.iter().filter(|i| i.selected).count()
                + usize::from(
                    !app.export_state.path_entries.is_empty() && app.export_state.include_path,
                );

            ui.column().w(w).gap(10).children(|ui| {
                ui.text(format!(
                    "来源：{} · 请勾选要导出的环境变量 Key",
                    app.export_state.source_name
                ))
                .muted();

                ui.row().w_fill().center().gap(8).children(|ui| {
                    ui.text("导出格式").muted();
                    ui.select(
                        &mut app.export_state.format,
                        &[
                            (ExportFormat::Env, ".env 文本格式"),
                            (ExportFormat::Json, ".json 结构化格式"),
                        ],
                    )
                    .w(180)
                    .small();
                    ui.spacer();
                    if ui.button("全选").small().ghost().clicked() {
                        for item in &mut app.export_state.items {
                            item.selected = true;
                        }
                        if !app.export_state.path_entries.is_empty() {
                            app.export_state.include_path = true;
                        }
                    }
                    if ui.button("全不选").small().ghost().clicked() {
                        for item in &mut app.export_state.items {
                            item.selected = false;
                        }
                        app.export_state.include_path = false;
                    }
                    ui.text(format!("已选 {} / {} 项", selected_count, total))
                        .muted();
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
                                        format!("{} （移除用户值）", key)
                                    }
                                };
                                ui.key(("exp_item", idx), |ui| {
                                    ui.checkbox(&mut item.selected, label);
                                });
                            }
                            if !app.export_state.path_entries.is_empty() {
                                let p_label = format!(
                                    "PATH（前置 {} 个目录）",
                                    app.export_state.path_entries.len()
                                );
                                ui.checkbox(&mut app.export_state.include_path, p_label);
                            }
                        });
                    });

                ui.row().w_fill().gap(8).children(|ui| {
                    ui.spacer();
                    if ui.button("取消").clicked() {
                        ui.close_dialog("export_dialog");
                    }
                    if ui
                        .button("导出到文件…")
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
            ExportFormat::Env => ("env", "Env 配置文件"),
            ExportFormat::Json => ("json", "JSON 配置文件"),
        };
        let default_name = format!("{}.{}", app.export_state.source_name, ext);
        ui.show_file_dialog(
            "export_config_file",
            FileDialog::save_file()
                .title("保存导出的环境配置")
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
        .title("导入环境配置（可选择 Key）")
        .children(|ui| {
            let total = app.import_state.items.len()
                + usize::from(!app.import_state.path_entries.is_empty());
            let selected_count = app.import_state.items.iter().filter(|i| i.selected).count()
                + usize::from(
                    !app.import_state.path_entries.is_empty() && app.import_state.include_path,
                );

            ui.column().w(w).gap(10).children(|ui| {
                ui.text(format!(
                    "文件：{} · 勾选要导入的环境变量 Key",
                    app.import_state.file_label
                ))
                .muted();

                ui.row().w_fill().center().gap(8).children(|ui| {
                    ui.text("导入方式").muted();
                    ui.select(
                        &mut app.import_state.target_mode,
                        &[
                            (ImportTargetMode::MergeCurrent, "合并到当前方案"),
                            (ImportTargetMode::CreateNew, "作为新方案导入"),
                        ],
                    )
                    .w(170)
                    .small();
                    if app.import_state.target_mode == ImportTargetMode::CreateNew {
                        ui.text_input(&mut app.import_state.new_profile_name)
                            .placeholder("新方案名称")
                            .w_fill()
                            .small();
                    }
                });

                ui.row().w_fill().center().gap(8).children(|ui| {
                    if ui.button("全选").small().ghost().clicked() {
                        for item in &mut app.import_state.items {
                            item.selected = true;
                        }
                        if !app.import_state.path_entries.is_empty() {
                            app.import_state.include_path = true;
                        }
                    }
                    if ui.button("全不选").small().ghost().clicked() {
                        for item in &mut app.import_state.items {
                            item.selected = false;
                        }
                        app.import_state.include_path = false;
                    }
                    ui.spacer();
                    ui.text(format!("已选 {} / {} 项", selected_count, total))
                        .muted();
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
                                    VarAction::Unset { key } => format!("{} （移除用户值）", key),
                                };
                                ui.key(("imp_item", idx), |ui| {
                                    ui.row().w_fill().center().gap(6).children(|ui| {
                                        ui.checkbox(&mut item.selected, label);
                                        ui.spacer();
                                        if exists {
                                            ui.badge("覆盖已有").warning();
                                        } else {
                                            ui.badge("新增").success();
                                        }
                                    });
                                });
                            }
                            if !app.import_state.path_entries.is_empty() {
                                let p_label = format!(
                                    "PATH（{} 个目录）",
                                    app.import_state.path_entries.len()
                                );
                                ui.checkbox(&mut app.import_state.include_path, p_label);
                            }
                        });
                    });

                if let Some(ref err) = app.import_state.error {
                    ui.text(err).text_color(theme.danger);
                }

                ui.row().w_fill().gap(8).children(|ui| {
                    ui.spacer();
                    if ui.button("取消").clicked() {
                        ui.close_dialog("import_dialog");
                    }
                    if ui
                        .button("确认导入")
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
        .title("变量完整值")
        .children(|ui| {
            let Some(detail) = app.value_detail.clone() else {
                ui.text("无内容").muted();
                return;
            };
            let can_edit = !matches!(detail.origin, ValueDetailOrigin::EffectiveReadOnly);

            ui.column().w(w).gap(10).children(|ui| {
                ui.row().w_fill().items_center().gap(8).children(|ui| {
                    ui.text(&detail.key).mono().truncate().selectable();
                    match detail.origin {
                        ValueDetailOrigin::EffectiveReadOnly => {
                            ui.badge("当前生效 · 只读");
                        }
                        ValueDetailOrigin::DirectEnv { scope, .. } => {
                            if scope == EnvScope::System {
                                ui.badge("系统级").warning();
                            } else {
                                ui.badge("用户级").primary();
                            }
                        }
                        ValueDetailOrigin::ProfileVar => {
                            ui.badge("方案变量").primary();
                        }
                    }
                    ui.spacer();
                    ui.text(format!("{} 字符", detail.value.chars().count())).muted();
                });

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
                                            "（空条目）"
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
                        if ui.button("编辑此变量").icon(IconName::Edit).clicked() {
                            trigger_edit = Some(detail.clone());
                            ui.close_dialog("value_detail_dialog");
                        }
                    }
                    if ui.button("关闭").primary().clicked() {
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
        .title("历史备份原始内容（已后量子解密）")
        .children(|ui| {
            let Some(inspect) = app.backup_inspect.clone() else {
                ui.text("无备份内容").muted();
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
                                        ui.badge("方案内容备份").primary();
                                        ui.text(format!("{} · v{}", profile_name, revision));
                                    });
                                    ui.text(if raw_text.is_empty() {
                                        "（空文本）"
                                    } else {
                                        raw_text.as_str()
                                    })
                                    .mono()
                                    .w_fill()
                                    .selectable();
                                    if !path_entries.is_empty() {
                                        ui.text("Path 前置目录：").muted();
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
                                        ui.badge("用户级环境快照 (HKCU)").primary();
                                        ui.text(format!("共 {} 项", values.len())).muted();
                                    });
                                    ui.text(description).muted().w_fill();
                                    render_backup_kv_list(ui, values, theme.border);
                                }
                                BackupPayload::SystemEnvSnapshot {
                                    description,
                                    values,
                                } => {
                                    ui.row().gap(6).center().children(|ui| {
                                        ui.badge("系统级环境快照 (HKLM)").warning();
                                        ui.text(format!("共 {} 项", values.len())).muted();
                                    });
                                    ui.text(description).muted().w_fill();
                                    render_backup_kv_list(ui, values, theme.border);
                                }
                            }
                        });
                    });

                ui.row().w_fill().children(|ui| {
                    ui.spacer();
                    if ui.button("关闭").primary().clicked() {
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
        ui.text("（快照中无变量记录）").muted();
        return;
    }
    for (norm, val) in values {
        let (key_name, missing, raw_str) = match val {
            BaselineValue::Present(v) => (
                v.name.clone(),
                false,
                v.decode_string().unwrap_or_else(|| v.display_value()),
            ),
            BaselineValue::Missing => (norm.clone(), true, "（原不存在）".to_string()),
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
                        ui.badge("未设置");
                    }
                });
                if key_name.eq_ignore_ascii_case("PATH") && !matches!(val, BaselineValue::Missing)
                {
                    for seg in split_path_raw(&raw_str) {
                        ui.text(if seg.is_empty() {
                            "（空条目）"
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
    let title = if is_edit { "编辑变量" } else { "新增变量" };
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
                    ui.text("变量名").muted();
                    ui.text_input(&mut app.var_form.key)
                        .placeholder("APP_MODE")
                        .w_fill();
                });
                let val_len = app.var_form.value.chars().count();
                let over_limit = val_len > crate::core::path::MAX_ENV_VALUE_LEN;
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.row().w_fill().items_center().children(|ui| {
                        ui.text("变量值").muted();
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
                            if ui.button("打开 Path 编辑器").small().clicked() {
                                open_path = true;
                            }
                        }
                    });
                }

                ui.row().w_fill().gap(8).children(|ui| {
                    if is_edit {
                        if ui.button("删除变量").danger().small().clicked() {
                            do_delete = true;
                        }
                    }
                    ui.spacer();
                    if ui.button("取消").small().clicked() {
                        do_cancel = true;
                    }
                    if ui
                        .button("保存变量")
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
    let title = format!(
        "{}{}变量",
        if is_edit { "编辑" } else { "新增" },
        scope_label
    );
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
                        ui.badge("系统级 (HKLM)").warning();
                    } else {
                        ui.badge("用户级 (HKCU)").primary();
                    }
                });

                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text("变量名").muted();
                    ui.text_input(&mut app.direct_env_form.key)
                        .placeholder("例如：JAVA_HOME")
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
                            ui.text("变量值（每行一个目录，保存时以分号合并）").muted();
                        } else {
                            ui.text("变量值").muted();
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
                            .placeholder("输入变量值")
                            .w_fill();
                    }
                });

                if let Some(ref err) = app.direct_env_form.error {
                    ui.text(err).text_color(theme.danger).w_fill();
                }

                ui.row().w_fill().gap(8).children(|ui| {
                    if is_edit {
                        if ui
                            .button("删除变量")
                            .icon(IconName::Trash)
                            .danger()
                            .small()
                            .clicked()
                        {
                            do_delete = true;
                        }
                    }
                    ui.spacer();
                    if ui.button("取消").small().clicked() {
                        do_cancel = true;
                    }
                    if ui
                        .button(format!("保存并写入{}", scope_label))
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
        .title("关于 SwitchEnv")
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
                            ui.text("当前版本").muted();
                            ui.text(&current_ver).mono();
                            if ui
                                .button(if is_checking { "检查中…" } else { "重新检查" })
                                .small()
                                .ghost()
                                .disabled(is_checking)
                                .clicked()
                            {
                                do_recheck = true;
                            }
                        });
                        ui.row().w_fill().items_center().gap(8).children(|ui| {
                            ui.text("最新稳定版本").muted();
                            let latest_text = match &app.update_state {
                                crate::ui::UpdateCheckState::Idle => "--".to_string(),
                                crate::ui::UpdateCheckState::Checking => "检查中…".to_string(),
                                crate::ui::UpdateCheckState::Loaded(info) => info.tag_name.clone(),
                                crate::ui::UpdateCheckState::Failed(_) => "获取失败".to_string(),
                            };
                            ui.text(latest_text).mono();
                        });
                    });

                // GitHub Releases page link
                let release_page = match &app.update_state {
                    crate::ui::UpdateCheckState::Loaded(info) => info.html_url.clone(),
                    _ => RELEASES_URL.to_string(),
                };
                ui.row().w_fill().items_center().children(|ui| {
                    if ui
                        .button(format!("GitHub 发布页面 · {}", REPO))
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
                        ui.text("点击「重新检查」获取最新稳定版本信息。").muted();
                    }
                    crate::ui::UpdateCheckState::Checking => {
                        ui.text("正在检查 GitHub 最新稳定版本…").muted();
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
                            ui.text(format!(
                                "发现新版本 {}，可点击下方按钮下载更新",
                                info.tag_name
                            ))
                            .text_color(theme.accent);
                        } else {
                            ui.text("当前已是最新版本，可重新下载安装包");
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
                    if ui.button("下载安装包").clicked() {
                        open_target = Some(installer_url);
                    }
                    if ui.button("下载便携 ZIP").clicked() {
                        open_target = Some(portable_url);
                    }
                });

                // Footer close button
                ui.row().w_fill().children(|ui| {
                    ui.spacer();
                    if ui.button("关闭").clicked() {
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
