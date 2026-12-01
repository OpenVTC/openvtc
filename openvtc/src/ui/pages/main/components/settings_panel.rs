//! Settings panel — the persona's settings and the forms opened from them,
//! with the panel's key handling.

use super::panel::Panel;
use super::status::push_status;
use crate::colors::{
    COLOR_BORDER, COLOR_DARK_GRAY, COLOR_ORANGE, COLOR_SOFT_PURPLE, COLOR_SUCCESS,
    COLOR_TEXT_DEFAULT, COLOR_WARNING_ACCESSIBLE_RED,
};
use crate::state_handler::actions::{Action, SettingsAction};
use crate::state_handler::main_page::MainPanel;
use crate::state_handler::{
    main_page::content::{
        ContentPanelState, PROTECTION_CONFIRM_REMOVE, SettingsMode, SettingsState, ThemeRow,
    },
    state::ConnectionState,
};
use crate::ui::pages::main::MainPage;
use crate::ui::pages::main::keymap::{self, k};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    style::{Style, Stylize},
    text::{Line, Span},
};

/// Settings content panel.
pub struct SettingsPanel;

impl Panel for SettingsPanel {
    fn render(
        &self,
        state: &ContentPanelState,
        _connection: &ConnectionState,
    ) -> Vec<Line<'static>> {
        render(&state.settings)
    }
}

/// Render the settings panel content.
pub fn render(state: &SettingsState) -> Vec<Line<'static>> {
    match &state.mode {
        SettingsMode::EditFriendlyName { input } => render_edit("Friendly Name", input),
        SettingsMode::ExportConfig {
            path_input,
            passphrase_len,
            confirm_len,
            active_field,
        } => render_export_form(
            "Export Config",
            path_input,
            *passphrase_len,
            Some(*confirm_len),
            *active_field,
            state.form_problem.as_deref(),
        ),
        SettingsMode::ImportConfig {
            path_input,
            passphrase_len,
            active_field,
        } => render_export_form(
            "Import Config",
            path_input,
            *passphrase_len,
            None,
            *active_field,
            state.form_problem.as_deref(),
        ),
        SettingsMode::ChangeProtection {
            selected_option,
            passphrase_len,
            confirm_len,
            active_field,
        } => render_change_protection(
            *selected_option,
            *passphrase_len,
            *confirm_len,
            *active_field,
            state.form_problem.as_deref(),
        ),
        #[cfg(feature = "openpgp-card")]
        SettingsMode::TokenManagement { selected_index } => {
            render_token_management(state, *selected_index)
        }
        #[cfg(feature = "openpgp-card")]
        SettingsMode::TokenResetConfirm {
            ident,
            manufacturer,
            protects_profile,
            confirm_input,
        } => render_token_reset_confirm(ident, manufacturer, *protects_profile, confirm_input),
        SettingsMode::WipeConfirm { confirm_input } => render_wipe_confirm(state, confirm_input),
        SettingsMode::ThemePicker { rows, selected, .. } => {
            render_theme_picker(state, rows, *selected)
        }
        SettingsMode::View => render_view(state),
    }
}

// Row indices of the settings list. The renderer, the key handler
// (`ui::pages::main`) and the edit dispatch (`settings_actions`) all address
// rows by position, so they share these names: a row added or removed is then
// one edit here, not a hunt for every literal that assumed the old layout.

/// Index of the Friendly Name row — the only editable text row.
pub(crate) const FRIENDLY_NAME_ROW: usize = 0;
/// Index of the Persona row (read-only).
pub(crate) const PERSONA_ROW: usize = 2;
/// Index of the Protection row.
pub(crate) const PROTECTION_ROW: usize = 3;
/// Index of the Export Config row.
pub(crate) const EXPORT_ROW: usize = 4;
/// Index of the Import Config row.
pub(crate) const IMPORT_ROW: usize = 5;
/// Index of the Theme row in the settings list.
pub(crate) const THEME_ROW: usize = 6;
/// Index of the Hardware Token Management row (only with `openpgp-card`).
#[cfg(feature = "openpgp-card")]
pub(crate) const TOKEN_ROW: usize = 7;
/// Index of the Move-VTA row: moving a VTA run inside OpenVTC to a hosted one.
#[cfg(feature = "openpgp-card")]
pub(crate) const MOVE_VTA_ROW: usize = 8;
/// Index of the Move-VTA row: moving a VTA run inside OpenVTC to a hosted one.
#[cfg(not(feature = "openpgp-card"))]
pub(crate) const MOVE_VTA_ROW: usize = 7;
/// Index of the Wipe profile row — always the last.
pub(crate) const WIPE_ROW: usize = MOVE_VTA_ROW + 1;

/// The theme picker. The whole screen is the preview: moving through the list
/// draws everything in the highlighted theme.
fn render_theme_picker(
    state: &SettingsState,
    rows: &[ThemeRow],
    selected: usize,
) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(""),
        Line::from("Theme").fg(COLOR_SUCCESS).bold(),
        Line::from(""),
    ];
    if let Some(msg) = &state.status_message {
        push_status(&mut lines, msg, "");
        lines.push(Line::from(""));
    }
    lines.push(
        Line::from("Moving through the list previews each theme. Enter keeps it; Esc puts back the one you had.")
            .fg(COLOR_DARK_GRAY),
    );
    if crate::theme::no_color() {
        lines.push(
            Line::from("NO_COLOR is set, so themes are not drawn. The one you choose is kept for when it is not.")
                .fg(COLOR_ORANGE),
        );
    }
    lines.push(Line::from(""));
    for (i, row) in rows.iter().enumerate() {
        let is_selected = i == selected;
        let style = if is_selected {
            Style::new().fg(COLOR_SUCCESS).bold()
        } else {
            Style::new().fg(COLOR_TEXT_DEFAULT)
        };
        lines.push(Line::from(vec![
            Span::styled(if is_selected { "▸ " } else { "  " }, style),
            Span::styled(format!("{:<32}", row.name), style),
            Span::styled(row.source.clone(), Style::new().fg(COLOR_DARK_GRAY)),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("  accent ", Style::new().fg(COLOR_BORDER)),
        Span::styled("success ", Style::new().fg(COLOR_SUCCESS)),
        Span::styled("warning ", Style::new().fg(COLOR_ORANGE)),
        Span::styled("danger ", Style::new().fg(COLOR_WARNING_ACCESSIBLE_RED)),
        Span::styled("text ", Style::new().fg(COLOR_TEXT_DEFAULT)),
        Span::styled("muted ", Style::new().fg(COLOR_DARK_GRAY)),
        Span::styled("highlight", Style::new().fg(COLOR_SOFT_PURPLE)),
    ]));
    lines.push(Line::from(""));
    lines.push(
        Line::from("Add your own: c copies the highlighted theme to edit, or run")
            .fg(COLOR_DARK_GRAY),
    );
    lines.push(
        Line::from("`openvtc theme import <scheme | Omarchy theme | nvim:colorscheme>`.")
            .fg(COLOR_DARK_GRAY),
    );
    if let Some(dir) = crate::theme::catalog::Roots::from_env().themes_dir() {
        lines
            .push(Line::from(format!("Your themes live in {}", dir.display())).fg(COLOR_DARK_GRAY));
    }
    lines.push(Line::from(""));
    keymap::footer(
        &mut lines,
        "",
        &[
            k("↑/↓", "preview"),
            k("Enter", "use"),
            k("c", "copy to edit"),
            k("r", "reload"),
            k("Esc", "cancel"),
        ],
    );
    lines
}

const WIPE_CONFIRM_TOKEN: &str = "WIPE";

/// Width the settings rows truncate their values to.
const VALUE_WIDTH: usize = 50;

/// Index of the Mediator DID row in the settings list. Shared with
/// `settings_actions`, which must not open an edit mode for it.
pub(crate) const MEDIATOR_ROW: usize = 1;

fn render_wipe_confirm(state: &SettingsState, confirm_input: &str) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from("")];
    lines.push(
        Line::from(" Wipe profile")
            .fg(COLOR_WARNING_ACCESSIBLE_RED)
            .bold(),
    );
    lines.push(Line::from(""));
    lines.push(Line::styled(
        "  This will permanently remove this profile from this host:",
        Style::new().fg(COLOR_TEXT_DEFAULT),
    ));
    lines.push(Line::from(""));
    lines.push(Line::styled(
        "    • openvtc config file",
        Style::new().fg(COLOR_TEXT_DEFAULT),
    ));
    lines.push(Line::styled(
        "    • openvtc keyring entry (secured config)",
        Style::new().fg(COLOR_TEXT_DEFAULT),
    ));
    lines.push(Line::styled(
        "    • did-git-sign config + keyring entries (if installed)",
        Style::new().fg(COLOR_TEXT_DEFAULT),
    ));
    lines.push(Line::styled(
        "    • git config keys did-git-sign owns",
        Style::new().fg(COLOR_TEXT_DEFAULT),
    ));
    lines.push(Line::from(""));
    lines.push(Line::styled(
        "  Your VTA-side context, persona DID, and keys are NOT affected.",
        Style::new().fg(COLOR_DARK_GRAY),
    ));
    lines.push(Line::styled(
        "  If you want to clean those up too, run this first:",
        Style::new().fg(COLOR_DARK_GRAY),
    ));
    lines.push(Line::from(""));
    // Its own row, like every other command this TUI hands over: it is meant to
    // be retyped in another terminal, and a command sharing a line with the
    // prose around it is one an eye has to pick apart first.
    lines.push(Line::styled(
        format!("    {}", wipe_context_command(&state.context_id)),
        Style::new().fg(COLOR_ORANGE),
    ));
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("  Type ", Style::new().fg(COLOR_TEXT_DEFAULT)),
        Span::styled(
            WIPE_CONFIRM_TOKEN,
            Style::new().fg(COLOR_WARNING_ACCESSIBLE_RED).bold(),
        ),
        Span::styled(
            " to confirm and press Enter:",
            Style::new().fg(COLOR_TEXT_DEFAULT),
        ),
    ]));
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("  > ", Style::new().fg(COLOR_SOFT_PURPLE).bold()),
        Span::styled(
            confirm_input.to_string(),
            Style::new().fg(COLOR_SOFT_PURPLE),
        ),
    ]));
    lines.push(Line::from(""));
    keymap::footer(
        &mut lines,
        "  ",
        &[
            k(keymap::TYPE, "the word"),
            k("Enter", "confirm"),
            k("Esc", "cancel"),
        ],
    );
    lines
}

fn render_view(state: &SettingsState) -> Vec<Line<'static>> {
    // The persona row names the party, so it shows the verified agent name and
    // falls back to the DID — hence "Persona", not "Persona DID". The value was
    // already on the view model and simply never read here.
    let persona = openvtc_core::display::display_identifier(
        state.persona_agent_name.as_deref(),
        &state.persona_did,
        VALUE_WIDTH,
    )
    .into_owned();
    // The mediator is read-only: it is chosen when a persona is minted and baked
    // into that persona's published DID document (the `#public-didcomm` service
    // endpoint IS the mediator DID). Editing it here would move only where *we*
    // connect, while everyone else keeps resolving the document, finding the old
    // mediator, and delivering to a mailbox we no longer read — so the row shows
    // the value and says where it comes from rather than offering an edit that
    // silently desynchronises the profile from its own published address.
    //
    // An empty value is the no-persona case, which is a "not yet", not a blank
    // setting; say so, because a bare empty row is what read as "it did not take".
    let mediator = if state.mediator_did.is_empty() {
        "— no persona yet".to_string()
    } else {
        state.mediator_did.clone()
    };
    // Indexed by `FRIENDLY_NAME_ROW`, `MEDIATOR_ROW` and `PERSONA_ROW`.
    let settings = [
        ("Friendly Name", state.friendly_name.clone(), true),
        ("Mediator DID", mediator, false),
        ("Persona", persona, false),
    ];
    // The rows below continue the numbering, so this list must end exactly
    // where `PROTECTION_ROW` begins.
    debug_assert_eq!(settings.len(), PERSONA_ROW + 1);
    debug_assert_eq!(PROTECTION_ROW, PERSONA_ROW + 1);

    let mut lines = vec![Line::from("")];

    if let Some(msg) = &state.status_message {
        push_status(&mut lines, msg, "");
        lines.push(Line::from(""));
    }

    for (i, (label, value, editable)) in settings.iter().enumerate() {
        let is_selected = i == state.selected_index;
        let prefix = if is_selected { "▸ " } else { "  " };
        let style = if is_selected {
            Style::new().fg(COLOR_SUCCESS).bold()
        } else {
            Style::new().fg(COLOR_TEXT_DEFAULT)
        };

        let edit_hint = if i == MEDIATOR_ROW && is_selected {
            " [Enter to reconnect]"
        } else if *editable && is_selected {
            " [Enter to edit]"
        } else if !editable && i != MEDIATOR_ROW {
            " (read-only)"
        } else {
            ""
        };

        lines.push(Line::from(vec![
            Span::styled(prefix, style),
            Span::styled(format!("{}: ", label), style),
            Span::styled(
                // `&value[..47]` sliced by *bytes* — it panics when the cut
                // lands inside a multi-byte character, which a friendly name or
                // an agent name may well contain. The mediator row is a DID, so
                // the cut takes the middle: two mediators that share a host are
                // told apart by their tails.
                openvtc_core::display::shorten_for_display(value, VALUE_WIDTH).into_owned(),
                Style::new().fg(COLOR_SOFT_PURPLE),
            ),
            Span::styled(edit_hint, Style::new().fg(COLOR_DARK_GRAY)),
        ]));

        // "(read-only)" answers *whether* it can be changed but not *why not*,
        // which is the question a mediator row invites. Answer it on selection,
        // where the operator is already looking, rather than in a doc nobody
        // reaches from here.
        if i == MEDIATOR_ROW && is_selected {
            lines.push(Line::from(Span::styled(
                "      set when the persona was created, and published in its DID document",
                Style::new().fg(COLOR_DARK_GRAY),
            )));
        }
    }

    lines.push(Line::from(""));

    let prot_selected = state.selected_index == PROTECTION_ROW;
    let prot_style = if prot_selected {
        Style::new().fg(COLOR_SUCCESS).bold()
    } else {
        Style::new().fg(COLOR_TEXT_DEFAULT)
    };
    lines.push(Line::from(vec![
        Span::styled(if prot_selected { "▸ " } else { "  " }, prot_style),
        Span::styled("Protection: ", prot_style),
        Span::styled(state.protection_type.clone(), Style::new().fg(COLOR_ORANGE)),
        Span::styled(
            if prot_selected {
                " [Enter to change]"
            } else {
                ""
            },
            Style::new().fg(COLOR_DARK_GRAY),
        ),
    ]));

    // Volatile-storage warning, sitting between Protection (which fixes it)
    // and Export (which insures against it) — the two actions it asks for.
    if let Some(warning) = &state.storage_warning {
        for line in textwrap_warning(warning) {
            lines.push(Line::from(Span::styled(
                line,
                Style::new().fg(COLOR_ORANGE).bold(),
            )));
        }
    }

    let export_selected = state.selected_index == EXPORT_ROW;
    let export_style = if export_selected {
        Style::new().fg(COLOR_SUCCESS).bold()
    } else {
        Style::new().fg(COLOR_TEXT_DEFAULT)
    };
    lines.push(Line::from(vec![
        Span::styled(if export_selected { "▸ " } else { "  " }, export_style),
        Span::styled("Export Config", export_style),
    ]));

    let import_selected = state.selected_index == IMPORT_ROW;
    let import_style = if import_selected {
        Style::new().fg(COLOR_SUCCESS).bold()
    } else {
        Style::new().fg(COLOR_TEXT_DEFAULT)
    };
    lines.push(Line::from(vec![
        Span::styled(if import_selected { "▸ " } else { "  " }, import_style),
        Span::styled("Import Config", import_style),
    ]));

    let theme_selected = state.selected_index == THEME_ROW;
    let theme_style = if theme_selected {
        Style::new().fg(COLOR_SUCCESS).bold()
    } else {
        Style::new().fg(COLOR_TEXT_DEFAULT)
    };
    let (theme_id, theme_name) = crate::theme::active_theme();
    lines.push(Line::from(vec![
        Span::styled(if theme_selected { "▸ " } else { "  " }, theme_style),
        Span::styled("Theme: ", theme_style),
        Span::styled(
            crate::theme::display_name(&theme_id, &theme_name),
            Style::new().fg(COLOR_SOFT_PURPLE),
        ),
        Span::styled(
            if theme_selected {
                " [Enter to change]"
            } else {
                ""
            },
            Style::new().fg(COLOR_DARK_GRAY),
        ),
    ]));

    #[cfg(feature = "openpgp-card")]
    {
        let token_selected = state.selected_index == TOKEN_ROW;
        let token_style = if token_selected {
            Style::new().fg(COLOR_SUCCESS).bold()
        } else {
            Style::new().fg(COLOR_TEXT_DEFAULT)
        };
        lines.push(Line::from(vec![
            Span::styled(if token_selected { "▸ " } else { "  " }, token_style),
            Span::styled("Hardware Token Management", token_style),
        ]));
    }

    let move_selected = state.selected_index == MOVE_VTA_ROW;
    let move_style = if move_selected {
        Style::new().fg(COLOR_SUCCESS).bold()
    } else {
        Style::new().fg(COLOR_TEXT_DEFAULT)
    };
    lines.push(Line::from(vec![
        Span::styled(if move_selected { "▸ " } else { "  " }, move_style),
        Span::styled("Move my VTA to a hosted VTA", move_style),
    ]));

    let wipe_selected = state.selected_index == WIPE_ROW;
    let wipe_style = if wipe_selected {
        Style::new().fg(COLOR_WARNING_ACCESSIBLE_RED).bold()
    } else {
        Style::new().fg(COLOR_TEXT_DEFAULT)
    };
    lines.push(Line::from(vec![
        Span::styled(if wipe_selected { "▸ " } else { "  " }, wipe_style),
        Span::styled("Wipe profile", wipe_style),
    ]));

    lines.push(Line::from(""));
    keymap::footer(
        &mut lines,
        "",
        &[k("↑/↓", "move"), k("Enter", "edit/open"), k("Esc", "back")],
    );

    lines
}

#[cfg(feature = "openpgp-card")]
fn render_token_management(state: &SettingsState, selected_index: usize) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from("")];
    lines.push(
        Line::from("Hardware Token Management")
            .fg(COLOR_SUCCESS)
            .bold(),
    );
    lines.push(Line::from(""));

    // Token status
    let detected = state.token.detected_count;
    if detected > 0 {
        lines.push(Line::from(format!("  Tokens detected: {}", detected)).fg(COLOR_SUCCESS));
    } else {
        lines.push(Line::from("  No tokens detected").fg(COLOR_ORANGE));
    }
    lines.push(Line::from(""));

    // Action items
    let actions = ["Detect Tokens", "Factory Reset"];

    for (i, label) in actions.iter().enumerate() {
        let is_selected = i == selected_index;
        let prefix = if is_selected { "▸ " } else { "  " };
        let style = if is_selected {
            Style::new().fg(COLOR_SUCCESS).bold()
        } else {
            Style::new().fg(COLOR_TEXT_DEFAULT)
        };
        lines.push(Line::from(vec![Span::styled(
            format!("{}{}", prefix, label),
            style,
        )]));
    }

    // Messages from token operations
    if !state.token.messages.is_empty() {
        lines.push(Line::from(""));
        for msg in &state.token.messages {
            lines.push(Line::from(format!("  {}", msg)).fg(COLOR_TEXT_DEFAULT));
        }
    }

    if state.token.reset_completed {
        lines.push(Line::from(""));
        lines.push(Line::from("  Factory reset completed.").fg(COLOR_SUCCESS));
    }

    lines.push(Line::from(""));
    keymap::footer(
        &mut lines,
        "",
        &[k("↑/↓", "move"), k("Enter", "run"), k("Esc", "back")],
    );

    lines
}

/// What the operator types to confirm a token factory reset. Shared with
/// `settings_actions`, which checks it.
#[cfg(feature = "openpgp-card")]
pub(crate) const TOKEN_RESET_CONFIRM_TOKEN: &str = "RESET";

#[cfg(feature = "openpgp-card")]
fn render_token_reset_confirm(
    ident: &str,
    manufacturer: &str,
    protects_profile: bool,
    confirm_input: &str,
) -> Vec<Line<'static>> {
    let text = Style::new().fg(COLOR_TEXT_DEFAULT);
    let mut lines = vec![
        Line::from(""),
        Line::from(" Factory reset hardware token")
            .fg(COLOR_WARNING_ACCESSIBLE_RED)
            .bold(),
        Line::from(""),
        Line::from(vec![
            Span::styled("  Token: ", text),
            Span::styled(ident.to_string(), Style::new().fg(COLOR_ORANGE).bold()),
            Span::styled(format!("  ({manufacturer})"), text),
        ]),
        Line::from(""),
        Line::styled(
            "  Every key and all data on this token will be erased. This cannot be undone.",
            text,
        ),
    ];
    if protects_profile {
        lines.push(Line::from(""));
        lines.push(
            Line::from(
                "  This token protects this profile. After a reset the profile can no longer \
                 be unlocked.",
            )
            .fg(COLOR_WARNING_ACCESSIBLE_RED)
            .bold(),
        );
    }
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("  Type ", text),
        Span::styled(
            TOKEN_RESET_CONFIRM_TOKEN,
            Style::new().fg(COLOR_WARNING_ACCESSIBLE_RED).bold(),
        ),
        Span::styled(" to confirm and press Enter:", text),
    ]));
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("  > ", Style::new().fg(COLOR_SOFT_PURPLE).bold()),
        Span::styled(
            confirm_input.to_string(),
            Style::new().fg(COLOR_SOFT_PURPLE),
        ),
    ]));
    lines.push(Line::from(""));
    keymap::footer(
        &mut lines,
        "  ",
        &[
            k(keymap::TYPE, "the word"),
            k("Enter", "confirm"),
            k("Esc", "cancel"),
        ],
    );
    lines
}

/// Render inline edit for a settings field.
fn render_edit(label: &str, input: &str) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(""),
        Line::from(format!("Editing: {}", label))
            .fg(COLOR_SUCCESS)
            .bold(),
        Line::from(""),
        Line::from(
            vec![Span::styled("  ", Style::default())]
                .into_iter()
                .chain(crate::ui::pages::main::text_input::cursor_spans(
                    input,
                    true,
                    Style::new().fg(COLOR_SOFT_PURPLE),
                ))
                .collect::<Vec<_>>(),
        ),
        Line::from(""),
    ];
    keymap::footer(
        &mut lines,
        "",
        &[
            k(keymap::TYPE, "edit"),
            k("Enter", "save"),
            k("Esc", "cancel"),
        ],
    );
    lines
}

/// Render a config form (export or import) with path and passphrase fields.
/// The export and import forms. `confirm_len` is `Some` on export, which
/// asks for the passphrase twice.
fn render_export_form(
    title: &str,
    path_input: &str,
    passphrase_len: usize,
    confirm_len: Option<usize>,
    active_field: usize,
    problem: Option<&str>,
) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(""),
        Line::from(title.to_string()).fg(COLOR_SUCCESS).bold(),
        Line::from(""),
    ];

    // Path field (index 0)
    let path_active = active_field == 0;
    let path_style = if path_active {
        Style::new().fg(COLOR_SUCCESS)
    } else {
        Style::new().fg(COLOR_TEXT_DEFAULT)
    };
    lines.push(Line::from(
        vec![
            Span::styled(if path_active { "▸ " } else { "  " }, path_style),
            Span::styled("File path:  ", path_style),
        ]
        .into_iter()
        .chain(crate::ui::pages::main::text_input::cursor_spans(
            path_input,
            path_active,
            Style::new().fg(COLOR_SOFT_PURPLE),
        ))
        .collect::<Vec<_>>(),
    ));

    // Passphrase field (index 1) — display masked length only
    let pass_active = active_field == 1;
    let pass_style = if pass_active {
        Style::new().fg(COLOR_SUCCESS)
    } else {
        Style::new().fg(COLOR_TEXT_DEFAULT)
    };
    lines.push(Line::from(vec![
        Span::styled(if pass_active { "▸ " } else { "  " }, pass_style),
        Span::styled("Passphrase: ", pass_style),
        Span::styled(
            "*".repeat(passphrase_len),
            Style::new().fg(COLOR_SOFT_PURPLE),
        ),
        Span::styled(
            if pass_active { "▎" } else { "" },
            Style::new().fg(COLOR_SUCCESS),
        ),
    ]));

    if let Some(confirm_len) = confirm_len {
        let confirm_active = active_field == 2;
        let confirm_style = if confirm_active {
            Style::new().fg(COLOR_SUCCESS)
        } else {
            Style::new().fg(COLOR_TEXT_DEFAULT)
        };
        lines.push(Line::from(vec![
            Span::styled(if confirm_active { "▸ " } else { "  " }, confirm_style),
            Span::styled("Confirm:    ", confirm_style),
            Span::styled("*".repeat(confirm_len), Style::new().fg(COLOR_SOFT_PURPLE)),
            Span::styled(
                if confirm_active { "▎" } else { "" },
                Style::new().fg(COLOR_SUCCESS),
            ),
        ]));
    }

    push_form_problem(&mut lines, problem);
    lines.push(Line::from(""));
    let last = if confirm_len.is_some() { 2 } else { 1 };
    let submit = if confirm_len.is_some() {
        "export"
    } else {
        "import"
    };
    keymap::footer(
        &mut lines,
        "",
        &[
            k(keymap::TYPE, "this field"),
            k("Tab/↑/↓", "switch field"),
            k(
                "Enter",
                if active_field == last {
                    submit
                } else {
                    "next field"
                },
            ),
            k("Esc", "cancel"),
        ],
    );

    lines
}

/// Why the form was not submitted, under its fields.
fn push_form_problem(lines: &mut Vec<Line<'static>>, problem: Option<&str>) {
    if let Some(why) = problem {
        lines.push(Line::from(""));
        lines.push(Line::from(format!("  {why}")).fg(COLOR_WARNING_ACCESSIBLE_RED));
    }
}

fn render_change_protection(
    selected_option: usize,
    passphrase_len: usize,
    confirm_len: usize,
    active_field: usize,
    problem: Option<&str>,
) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from("")];
    lines.push(
        Line::from("Change Config Protection")
            .fg(COLOR_SUCCESS)
            .bold(),
    );
    lines.push(Line::from(""));

    if active_field == PROTECTION_CONFIRM_REMOVE {
        lines.push(Line::from(
            "Remove the unlock code? The profile is then protected by the OS keyring only.",
        ));
        lines.push(Line::from(""));
        lines.push(
            Line::from(crate::ui::pages::main::confirm::prompt(
                "Remove the unlock code?",
            ))
            .fg(COLOR_ORANGE)
            .bold(),
        );
    } else if active_field == 0 {
        // Option selection mode
        let options = [
            "Set an unlock code",
            "Remove the unlock code (keyring only)",
        ];
        for (i, label) in options.iter().enumerate() {
            let is_selected = i == selected_option;
            let style = if is_selected {
                Style::new().fg(COLOR_SUCCESS).bold()
            } else {
                Style::new().fg(COLOR_TEXT_DEFAULT)
            };
            lines.push(Line::from(vec![Span::styled(
                format!("{}{}", if is_selected { "▸ " } else { "  " }, label),
                style,
            )]));
        }
        lines.push(Line::from(""));
        keymap::footer(
            &mut lines,
            "",
            &[
                k(if selected_option == 0 { "↓" } else { "↑" }, "select"),
                k("Enter", "choose"),
                k("Esc", "cancel"),
            ],
        );
    } else {
        // Passphrase input mode — display masked lengths only
        lines.push(Line::from(vec![
            Span::styled(
                if active_field == 1 { "▸ " } else { "  " },
                Style::new().fg(if active_field == 1 {
                    COLOR_SUCCESS
                } else {
                    COLOR_TEXT_DEFAULT
                }),
            ),
            Span::styled(
                "Unlock code: ",
                Style::new().fg(if active_field == 1 {
                    COLOR_SUCCESS
                } else {
                    COLOR_TEXT_DEFAULT
                }),
            ),
            Span::styled(
                "*".repeat(passphrase_len),
                Style::new().fg(COLOR_SOFT_PURPLE),
            ),
            Span::styled(
                if active_field == 1 { "▎" } else { "" },
                Style::new().fg(COLOR_SUCCESS),
            ),
        ]));

        lines.push(Line::from(vec![
            Span::styled(
                if active_field == 2 { "▸ " } else { "  " },
                Style::new().fg(if active_field == 2 {
                    COLOR_SUCCESS
                } else {
                    COLOR_TEXT_DEFAULT
                }),
            ),
            Span::styled(
                "Confirm:     ",
                Style::new().fg(if active_field == 2 {
                    COLOR_SUCCESS
                } else {
                    COLOR_TEXT_DEFAULT
                }),
            ),
            Span::styled("*".repeat(confirm_len), Style::new().fg(COLOR_SOFT_PURPLE)),
            Span::styled(
                if active_field == 2 { "▎" } else { "" },
                Style::new().fg(COLOR_SUCCESS),
            ),
        ]));

        push_form_problem(&mut lines, problem);

        lines.push(Line::from(""));
        keymap::footer(
            &mut lines,
            "",
            &[
                k(keymap::TYPE, "unlock code"),
                k("Tab", "switch field"),
                k(if active_field == 1 { "↓" } else { "↑" }, "switch field"),
                k(
                    "Enter",
                    if active_field == 2 {
                        "save"
                    } else {
                        "next field"
                    },
                ),
                k("Esc", "cancel"),
            ],
        );
    }

    lines
}

/// The `pnm` command that removes what this wipe deliberately leaves behind.
///
/// Named with the account's own context id when we have it. This screen is the
/// last place that id appears — the wipe takes the config file and the keyring
/// entry holding it with it — so sending the operator away to look it up is
/// sending them somewhere that will not exist in a moment. Hence "first".
///
/// `id` is positional on `pnm contexts delete` (verified against `pnm-cli`'s
/// `ContextCommands`); the placeholder is only for an account that has not been
/// loaded, where naming the wrong context would be worse than naming none.
fn wipe_context_command(context_id: &str) -> String {
    let id = if context_id.trim().is_empty() {
        "<context id>"
    } else {
        context_id
    };
    format!("pnm contexts delete {id}")
}

/// Wrap the volatile-storage warning to the settings panel's width, prefixed so
/// it reads as an aside rather than another selectable row.
///
/// A hand-rolled wrap rather than a dependency: this is the only place in the
/// panel that needs one, and the panel builds `Line`s directly rather than
/// going through a `Paragraph` that could wrap for us.
fn textwrap_warning(warning: &str) -> Vec<String> {
    const WIDTH: usize = 64;
    let mut out = vec![String::from("  ⚠ ")];
    for word in warning.split_whitespace() {
        let current = out.last_mut().expect("seeded with one line");
        if current.chars().count() + word.chars().count() + 1 > WIDTH {
            out.push(format!("    {word}"));
        } else {
            if !current.ends_with(' ') {
                current.push(' ');
            }
            current.push_str(word);
        }
    }
    out
}

impl MainPage {
    pub(in crate::ui::pages::main) fn handle_settings_key(&mut self, key: KeyEvent) -> bool {
        use crate::state_handler::main_page::content::SettingsMode;

        let settings = &self.props.main_page.content_panel.settings;

        match &settings.mode {
            SettingsMode::EditFriendlyName { input } => {
                let current = input.clone();
                match key.code {
                    KeyCode::Esc => {
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::CancelEdit));
                        true
                    }
                    KeyCode::Enter => {
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::SubmitEdit {
                                value: current,
                            }));
                        true
                    }
                    // Typing is the field's (`text_input`).
                    _ => false,
                }
            }
            SettingsMode::ExportConfig {
                path_input,
                active_field,
                ..
            } => {
                let active = *active_field;
                let path = path_input.clone();
                self.handle_config_form_key(key, active, path, true, |path, passphrase| {
                    SettingsAction::ExportConfig { path, passphrase }
                })
            }
            SettingsMode::ChangeProtection {
                selected_option,
                active_field,
                ..
            } => {
                let active = *active_field;
                let sel = *selected_option;
                // Removing the passphrase weakens what protects the keys: it
                // is armed by Enter and committed only by `y` (#579).
                if active == PROTECTION_CONFIRM_REMOVE {
                    let action = if crate::ui::pages::main::confirm::is_yes(&key) {
                        SettingsAction::RemovePassphrase
                    } else {
                        SettingsAction::ProtectionTabSwitch(0)
                    };
                    let _ = self.action_tx.send(Action::Settings(action));
                    return true;
                }
                match key.code {
                    KeyCode::Esc => {
                        self.passphrase_buffer.clear();
                        self.confirm_buffer.clear();
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::CancelEdit));
                        true
                    }
                    KeyCode::Up if active == 0 && sel > 0 => {
                        let _ = self.action_tx.send(Action::Settings(
                            SettingsAction::ProtectionOptionSelect(sel - 1),
                        ));
                        true
                    }
                    KeyCode::Down if active == 0 && sel < 1 => {
                        let _ = self.action_tx.send(Action::Settings(
                            SettingsAction::ProtectionOptionSelect(sel + 1),
                        ));
                        true
                    }
                    KeyCode::Enter if active == 0 => {
                        if sel == 0 {
                            // Switch to passphrase input
                            let _ = self
                                .action_tx
                                .send(Action::Settings(SettingsAction::ProtectionStartInput));
                        } else {
                            // Remove passphrase — arm the confirmation.
                            let _ = self.action_tx.send(Action::Settings(
                                SettingsAction::ProtectionTabSwitch(PROTECTION_CONFIRM_REMOVE),
                            ));
                        }
                        true
                    }
                    KeyCode::Tab if active >= 1 => {
                        let next = if active == 1 { 2 } else { 1 };
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::ProtectionTabSwitch(next)));
                        true
                    }
                    KeyCode::Up if active == 2 => {
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::ProtectionTabSwitch(1)));
                        true
                    }
                    KeyCode::Down if active == 1 => {
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::ProtectionTabSwitch(2)));
                        true
                    }
                    KeyCode::Enter if active == 1 => {
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::ProtectionTabSwitch(2)));
                        true
                    }
                    KeyCode::Enter if active == 2 => {
                        // Submit passphrase — or say why not. An Enter that
                        // silently does nothing reads as a frozen form.
                        let action = match passphrase_problem(
                            self.passphrase_buffer.as_str(),
                            self.confirm_buffer.as_str(),
                        ) {
                            Some(why) => SettingsAction::FormProblem(why),
                            None => {
                                let passphrase = self.passphrase_buffer.take();
                                self.confirm_buffer.clear();
                                SettingsAction::SetPassphrase { passphrase }
                            }
                        };
                        let _ = self.action_tx.send(Action::Settings(action));
                        true
                    }
                    code if active >= 1 => {
                        // Secure passphrase / confirm buffers: apply the keystroke
                        // to the active buffer and report only its length.
                        let buffer = if active == 1 {
                            &mut self.passphrase_buffer
                        } else {
                            &mut self.confirm_buffer
                        };
                        match code {
                            KeyCode::Backspace => {
                                buffer.pop();
                            }
                            KeyCode::Char(c)
                                if !key
                                    .modifiers
                                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                            {
                                buffer.push(c);
                            }
                            _ => return false,
                        }
                        let len = buffer.len();
                        let action = if active == 1 {
                            SettingsAction::ProtectionPassphraseLen(len)
                        } else {
                            SettingsAction::ProtectionConfirmLen(len)
                        };
                        let _ = self.action_tx.send(Action::Settings(action));
                        true
                    }
                    _ => false,
                }
            }
            #[cfg(feature = "openpgp-card")]
            SettingsMode::TokenManagement { selected_index } => {
                let sel = *selected_index;
                match key.code {
                    KeyCode::Esc => {
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::TokenBack));
                        true
                    }
                    KeyCode::Up if sel > 0 => {
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::Select(sel - 1)));
                        true
                    }
                    KeyCode::Down if sel < 1 => {
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::Select(sel + 1)));
                        true
                    }
                    KeyCode::Enter => {
                        match sel {
                            0 => {
                                let _ = self
                                    .action_tx
                                    .send(Action::Settings(SettingsAction::TokenDetect));
                            }
                            1 => {
                                let _ = self
                                    .action_tx
                                    .send(Action::Settings(SettingsAction::TokenFactoryResetStart));
                            }
                            _ => {}
                        }
                        true
                    }
                    _ => false,
                }
            }
            SettingsMode::ImportConfig {
                path_input,
                active_field,
                ..
            } => {
                let active = *active_field;
                let path = path_input.clone();
                self.handle_config_form_key(key, active, path, false, |path, passphrase| {
                    SettingsAction::ImportConfig { path, passphrase }
                })
            }
            SettingsMode::View => {
                use crate::ui::pages::main::components::settings_panel as rows;
                let selected = settings.selected_index;
                let max_index = rows::WIPE_ROW;

                match key.code {
                    KeyCode::Up if selected > 0 => {
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::Select(selected - 1)));
                        true
                    }
                    KeyCode::Down if selected < max_index => {
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::Select(selected + 1)));
                        true
                    }
                    KeyCode::Enter => {
                        // Friendly name, export and import each open a form;
                        // `settings_actions::handle_start_edit` picks which.
                        if selected == rows::FRIENDLY_NAME_ROW
                            || selected == rows::EXPORT_ROW
                            || selected == rows::IMPORT_ROW
                        {
                            let _ = self
                                .action_tx
                                .send(Action::Settings(SettingsAction::StartEdit));
                        } else if selected == MEDIATOR_ROW {
                            // The mediator is fixed by the DID document; what
                            // can be done from here is reconnect to it (#585).
                            let _ = self
                                .action_tx
                                .send(Action::Settings(SettingsAction::ReconnectMediator));
                        } else if selected == rows::PROTECTION_ROW {
                            let _ = self
                                .action_tx
                                .send(Action::Settings(SettingsAction::ChangeProtection));
                        } else if selected == rows::THEME_ROW {
                            let _ = self
                                .action_tx
                                .send(Action::Settings(SettingsAction::ThemeOpen));
                        }
                        #[cfg(feature = "openpgp-card")]
                        if selected == rows::TOKEN_ROW {
                            let _ = self
                                .action_tx
                                .send(Action::Settings(SettingsAction::TokenManagement));
                        }
                        if selected == rows::MOVE_VTA_ROW {
                            let _ = self.action_tx.send(Action::VtaMove(
                                crate::state_handler::vta_move_actions::VtaMoveAction::Open,
                            ));
                        }
                        if selected == rows::WIPE_ROW {
                            let _ = self
                                .action_tx
                                .send(Action::Settings(SettingsAction::WipeProfileStart));
                        }
                        true
                    }
                    KeyCode::Esc => {
                        let _ = self
                            .action_tx
                            .send(Action::MainPanelSwitch(MainPanel::MainMenu));
                        true
                    }
                    _ => false,
                }
            }
            SettingsMode::ThemePicker { rows, selected, .. } => {
                let (selected, count) = (*selected, rows.len());
                let action = match key.code {
                    KeyCode::Up if selected > 0 => SettingsAction::ThemeSelect(selected - 1),
                    KeyCode::Down if selected + 1 < count => {
                        SettingsAction::ThemeSelect(selected + 1)
                    }
                    KeyCode::Enter => SettingsAction::ThemeApply,
                    KeyCode::Esc => SettingsAction::ThemeCancel,
                    KeyCode::Char('c') => SettingsAction::ThemeCopy,
                    KeyCode::Char('r') => SettingsAction::ThemeReload,
                    _ => return false,
                };
                let _ = self.action_tx.send(Action::Settings(action));
                true
            }
            #[cfg(feature = "openpgp-card")]
            SettingsMode::TokenResetConfirm { .. } => {
                let action = match key.code {
                    // Back to the token screen — nothing is erased.
                    KeyCode::Esc => SettingsAction::TokenManagement,
                    KeyCode::Enter => SettingsAction::TokenFactoryReset,
                    // Typing is the field's (`text_input`).
                    _ => return false,
                };
                let _ = self.action_tx.send(Action::Settings(action));
                true
            }
            SettingsMode::WipeConfirm { .. } => {
                match key.code {
                    KeyCode::Esc => {
                        // Drop back to the Settings list — wipe is cancelled.
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::CancelEdit));
                        true
                    }
                    KeyCode::Enter => {
                        let _ = self
                            .action_tx
                            .send(Action::Settings(SettingsAction::WipeProfileConfirm));
                        true
                    }
                    // Typing is the field's (`text_input`).
                    _ => false,
                }
            }
        }
    }

    /// Shared key handling for the Export/Import config forms. The two forms are
    /// identical except for the submit Action, supplied via `make_submit`
    /// (called with the path and the taken passphrase buffer). `active` is the
    /// focused field (0 = path, 1 = passphrase).
    fn handle_config_form_key(
        &mut self,
        key: KeyEvent,
        active: usize,
        path: String,
        confirm: bool,
        make_submit: impl FnOnce(String, secrecy::SecretString) -> SettingsAction,
    ) -> bool {
        // The field Enter submits from: the confirmation on export, the
        // passphrase on import.
        let last = if confirm { 2 } else { 1 };
        match key.code {
            KeyCode::Esc => {
                self.passphrase_buffer.clear();
                self.confirm_buffer.clear();
                let _ = self
                    .action_tx
                    .send(Action::Settings(SettingsAction::CancelEdit));
                true
            }
            KeyCode::Tab | KeyCode::Up | KeyCode::Down => {
                let _ = self
                    .action_tx
                    .send(Action::Settings(SettingsAction::FormTabSwitch));
                true
            }
            KeyCode::Enter if active == 0 || (active == 1 && confirm) => {
                let _ = self
                    .action_tx
                    .send(Action::Settings(SettingsAction::FormTabSwitch));
                true
            }
            KeyCode::Enter if active == last => {
                // A typo in an export passphrase makes a backup nobody can
                // open, discovered only when it is needed.
                let problem = if confirm {
                    passphrase_problem(
                        self.passphrase_buffer.as_str(),
                        self.confirm_buffer.as_str(),
                    )
                } else {
                    None
                };
                let action = match problem {
                    Some(why) => SettingsAction::FormProblem(why),
                    None => {
                        let passphrase = self.passphrase_buffer.take();
                        self.confirm_buffer.clear();
                        make_submit(path, passphrase)
                    }
                };
                let _ = self.action_tx.send(Action::Settings(action));
                true
            }
            code => {
                if active == 0 {
                    // Typing is the field's (`text_input`).
                    false
                } else {
                    let buffer = if active == 1 {
                        &mut self.passphrase_buffer
                    } else {
                        &mut self.confirm_buffer
                    };
                    match code {
                        KeyCode::Backspace => {
                            buffer.pop();
                        }
                        KeyCode::Char(c)
                            if !key
                                .modifiers
                                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                        {
                            buffer.push(c);
                        }
                        _ => return false,
                    }
                    let len = buffer.len();
                    let action = if active == 1 {
                        SettingsAction::PassphraseLen(len)
                    } else {
                        SettingsAction::ExportConfirmLen(len)
                    };
                    let _ = self.action_tx.send(Action::Settings(action));
                    true
                }
            }
        }
    }
}

/// Why a new passphrase and its confirmation cannot be submitted, if they
/// cannot. Checked before anything leaves the form.
fn passphrase_problem(passphrase: &str, confirm: &str) -> Option<String> {
    if passphrase.is_empty() {
        Some("Enter a passphrase.".to_string())
    } else if openvtc_core::config::validate_passphrase(passphrase).is_err() {
        Some(format!(
            "Passphrases must be at least {} characters.",
            openvtc_core::config::MIN_PASSPHRASE_LENGTH
        ))
    } else if passphrase != confirm {
        Some("The passphrases do not match.".to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod wipe_confirm_tests {
    use super::*;

    fn text(lines: &[Line<'static>]) -> String {
        lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The wipe takes the config file and the keyring entry with it, so this
    /// screen is the last place the context id appears. A command that made the
    /// operator go and look it up would be sending them somewhere that is about
    /// to stop existing.
    #[test]
    fn the_cleanup_command_names_this_accounts_context() {
        let state = SettingsState {
            context_id: "openvtc".to_string(),
            ..SettingsState::default()
        };
        let out = text(&render_wipe_confirm(&state, ""));
        assert!(out.contains("pnm contexts delete openvtc"), "{out}");
        assert!(!out.contains("<context id>"), "{out}");
    }

    /// `id` is positional on `pnm contexts delete`. A grown `--id` flag would be
    /// a command that fails on paste — the shape that had to be fixed on the
    /// identity pane's `pnm acl update` hint.
    #[test]
    fn the_cleanup_command_passes_the_id_positionally() {
        assert_eq!(
            wipe_context_command("openvtc"),
            "pnm contexts delete openvtc"
        );
        assert!(!wipe_context_command("openvtc").contains("--id"));
    }

    /// A nested context keeps its full path: `pnm` addresses a sub-context by
    /// `<parent>/<id>`, and the leaf alone names a different context or none.
    #[test]
    fn a_nested_context_keeps_its_whole_path() {
        assert_eq!(
            wipe_context_command("acme/eng"),
            "pnm contexts delete acme/eng"
        );
    }

    /// With no account loaded there is no id to name, and inventing one would
    /// point a destructive command at the wrong context.
    #[test]
    fn an_unloaded_account_falls_back_to_a_placeholder() {
        assert_eq!(
            wipe_context_command("  "),
            "pnm contexts delete <context id>"
        );
    }

    /// The screen must keep saying what the wipe does *not* touch. The command
    /// is the remedy; the sentence above it is the fact that makes it needed.
    #[test]
    fn the_screen_still_says_what_survives_the_wipe() {
        let out = text(&render_wipe_confirm(&SettingsState::default(), ""));
        assert!(out.contains("NOT affected"), "{out}");
    }
}

#[cfg(test)]
mod storage_warning_tests {
    use super::textwrap_warning;

    #[test]
    fn warning_wraps_within_the_panel_and_keeps_every_word() {
        let warning = "This profile's keys are lost when this machine reboots and are NOT \
                       on disk. Set a passphrase to store them durably, and export a backup now.";
        let lines = textwrap_warning(warning);
        assert!(lines.len() > 1, "a long warning must wrap");
        for line in &lines {
            assert!(line.chars().count() <= 70, "line too wide: {line}");
        }
        let rejoined = lines.join(" ");
        for word in warning.split_whitespace() {
            assert!(rejoined.contains(word), "wrapping dropped {word}");
        }
    }
}
