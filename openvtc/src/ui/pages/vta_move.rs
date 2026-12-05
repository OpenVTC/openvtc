//! Moving the embedded VTA to a hosted one (docs/design/embedded-vta-move.md).
//!
//! Before the export: what moves, and a backup password (twice). After it: the
//! backup's path and checksum, the operator's import command, OpenVTC's admin
//! DID (for a direct import), an optional REST address and target DID, and
//! Check / Direct import / Undo. When the move ends the page says to reopen
//! OpenVTC. Passwords live only in this component, never in `State`.

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind};
use ratatui::{
    Frame,
    layout::{
        Constraint::{Length, Min},
        Layout, Margin,
    },
    style::{Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Padding, Paragraph, Wrap},
};
use secrecy::SecretString;
use tokio::sync::mpsc::UnboundedSender;
use tui_input::{Input, backend::crossterm::EventHandler};

use crate::colors::{
    COLOR_BORDER, COLOR_DARK_GRAY, COLOR_SOFT_PURPLE, COLOR_SUCCESS, COLOR_TEXT_DEFAULT,
    COLOR_WARNING_ACCESSIBLE_RED,
};
use crate::state_handler::{
    actions::Action,
    state::{ActivePage, State},
    vta_move_actions::{VtaMoveAction, VtaMoveState},
};
use crate::ui::component::{Component, ComponentRender};

/// Fields before the export: password, confirm. After: REST URL, target DID,
/// password (for a direct import).
pub struct VtaMovePage {
    action_tx: UnboundedSender<Action>,
    state: VtaMoveState,
    password: Input,
    confirm: Input,
    rest_url: Input,
    target_did: Input,
    import_password: Input,
    field: usize,
    problem: Option<String>,
}

impl VtaMovePage {
    fn exported(&self) -> bool {
        self.state.record.is_some()
    }

    fn field_count(&self) -> usize {
        if self.exported() { 3 } else { 2 }
    }

    fn input_mut(&mut self) -> &mut Input {
        match (self.exported(), self.field) {
            (false, 0) => &mut self.password,
            (false, _) => &mut self.confirm,
            (true, 0) => &mut self.rest_url,
            (true, 1) => &mut self.target_did,
            (true, _) => &mut self.import_password,
        }
    }

    fn send(&self, action: VtaMoveAction) {
        let _ = self.action_tx.send(Action::VtaMove(action));
    }
}

impl Component for VtaMovePage {
    fn new(state: &std::sync::Arc<State>, action_tx: UnboundedSender<Action>) -> Self {
        VtaMovePage {
            action_tx,
            state: state.vta_move.clone(),
            password: Input::default(),
            confirm: Input::default(),
            rest_url: Input::default(),
            target_did: Input::default(),
            import_password: Input::default(),
            field: 0,
            problem: None,
        }
    }

    fn move_with_state(self, state: &std::sync::Arc<State>) -> Self {
        if !matches!(state.active_page, ActivePage::VtaMove) {
            return self;
        }
        let exported_now = state.vta_move.record.is_some() && self.state.record.is_none();
        VtaMovePage {
            state: state.vta_move.clone(),
            // The export consumed the password fields; start the next step at
            // its first field.
            field: if exported_now { 0 } else { self.field },
            ..self
        }
    }

    fn handle_key_event(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if key.code == KeyCode::F(10) {
            let _ = self.action_tx.send(Action::Exit);
            return;
        }
        if self.state.ended.is_some() {
            if matches!(key.code, KeyCode::Enter | KeyCode::Char('q')) {
                let _ = self.action_tx.send(Action::Exit);
            }
            return;
        }
        if self.state.busy {
            return;
        }
        match key.code {
            KeyCode::Tab | KeyCode::Down => self.field = (self.field + 1) % self.field_count(),
            KeyCode::BackTab | KeyCode::Up => {
                self.field = (self.field + self.field_count() - 1) % self.field_count();
            }
            KeyCode::Esc if !self.exported() => self.send(VtaMoveAction::Close),
            KeyCode::Enter if !self.exported() => {
                let p = self.password.value().to_string();
                if p.chars().count() < 15 {
                    self.problem = Some("The password needs at least 15 characters.".into());
                } else if p != self.confirm.value() {
                    self.problem = Some("The two passwords differ.".into());
                    self.field = 1;
                } else {
                    self.problem = None;
                    self.password.reset();
                    self.confirm.reset();
                    self.send(VtaMoveAction::Begin {
                        password: SecretString::from(p),
                    });
                }
            }
            // After the export: Enter checks; Ctrl-I imports directly; Ctrl-U undoes.
            KeyCode::Enter if self.exported() => {
                let url = self.rest_url.value().trim().to_string();
                self.send(VtaMoveAction::Check {
                    rest_url: (!url.is_empty()).then_some(url),
                });
            }
            KeyCode::Char('o')
                if self.state.verified.is_some()
                    && key
                        .modifiers
                        .contains(crossterm::event::KeyModifiers::CONTROL) =>
            {
                self.send(VtaMoveAction::Confirm);
            }
            KeyCode::Char('u')
                if self.exported()
                    && key
                        .modifiers
                        .contains(crossterm::event::KeyModifiers::CONTROL) =>
            {
                self.send(VtaMoveAction::Undo);
            }
            KeyCode::Char('d')
                if self.exported()
                    && key
                        .modifiers
                        .contains(crossterm::event::KeyModifiers::CONTROL) =>
            {
                let did = self.target_did.value().trim().to_string();
                let password = self.import_password.value().to_string();
                if did.is_empty() || password.is_empty() {
                    self.problem = Some(
                        "For a direct import, enter the hosted VTA's DID and the backup password."
                            .into(),
                    );
                } else {
                    self.problem = None;
                    self.import_password.reset();
                    self.send(VtaMoveAction::DirectImport {
                        target_did: did,
                        password: SecretString::from(password),
                    });
                }
            }
            _ => {
                self.input_mut().handle_event(&Event::Key(key));
            }
        }
    }

    fn handle_paste_event(&mut self, text: &str) {
        let input = self.input_mut();
        for c in text.trim().chars().filter(|c| !c.is_control()) {
            input.handle(tui_input::InputRequest::InsertChar(c));
        }
    }
}

impl ComponentRender<()> for VtaMovePage {
    fn render(&self, frame: &mut Frame, _props: ()) {
        let [main, bottom] = Layout::vertical([Min(0), Length(2)]).areas(frame.area());
        frame.render_widget(
            Block::bordered()
                .fg(COLOR_BORDER)
                .padding(Padding::proportional(1))
                .title(" Move my VTA to a hosted VTA "),
            main,
        );
        let inner = main.inner(Margin::new(3, 2));
        let mut lines: Vec<Line> = Vec::new();

        match &self.state.record {
            None => {
                for t in [
                    "Your VTA runs inside OpenVTC. A hosted VTA is always on — reachable while",
                    "OpenVTC is closed. Moving keeps everything: your VTA's DID, your personas,",
                    "your communities' credentials, and OpenVTC's access.",
                    "",
                    "OpenVTC takes an encrypted backup of your VTA and stops it. You give the",
                    "backup to the hosted VTA (its operator imports it), then OpenVTC checks",
                    "that the hosted VTA has taken over. You can undo until then.",
                    "",
                ] {
                    lines.push(Line::styled(t, Style::new().fg(COLOR_TEXT_DEFAULT)));
                }
                lines.push(field_line(
                    "Backup password (15+ characters)",
                    &"•".repeat(self.password.value().chars().count()),
                    self.field == 0,
                ));
                lines.push(field_line(
                    "Again",
                    &"•".repeat(self.confirm.value().chars().count()),
                    self.field == 1,
                ));
                lines.push(Line::default());
                lines.push(keys(&[
                    ("[TAB]", "next"),
                    ("[ENTER]", "back up and stop my VTA"),
                    ("[ESC]", "cancel"),
                ]));
            }
            Some(record) => {
                lines.push(Line::styled(
                    "Give the hosted VTA's operator this file and its password:",
                    Style::new().fg(COLOR_BORDER).bold(),
                ));
                lines.push(Line::styled(
                    format!("  {}", record.backup_path.display()),
                    Style::new().fg(COLOR_SOFT_PURPLE),
                ));
                lines.push(Line::styled(
                    format!("  SHA-256 {}", record.backup_sha256),
                    Style::new().fg(COLOR_DARK_GRAY),
                ));
                lines.push(Line::styled(
                    format!(
                        "  They run: pnm backup import {} --move",
                        record.backup_path.display()
                    ),
                    Style::new().fg(COLOR_DARK_GRAY),
                ));
                lines.push(Line::default());
                lines.push(Line::styled(
                    format!(
                        "Or, if OpenVTC's admin DID has super-admin on the hosted VTA, import it directly:  {}",
                        self.state.admin_did
                    ),
                    Style::new().fg(COLOR_DARK_GRAY),
                ));
                lines.push(Line::default());
                lines.push(field_line(
                    "Hosted VTA REST address (optional)",
                    self.rest_url.value(),
                    self.field == 0,
                ));
                lines.push(field_line(
                    "Hosted VTA DID (direct import)",
                    self.target_did.value(),
                    self.field == 1,
                ));
                lines.push(field_line(
                    "Backup password (direct import)",
                    &"•".repeat(self.import_password.value().chars().count()),
                    self.field == 2,
                ));
                lines.push(Line::default());
                if self.state.ended.is_some() {
                    lines.push(keys(&[("[ENTER]", "quit, then reopen OpenVTC")]));
                } else if self.state.verified.is_some() {
                    lines.push(keys(&[
                        ("[CTRL-O]", "switch to the verified hosted VTA"),
                        ("[ENTER]", "check again"),
                    ]));
                } else {
                    lines.push(keys(&[
                        ("[ENTER]", "check for the hosted VTA"),
                        ("[CTRL-D]", "import directly"),
                        ("[CTRL-U]", "undo the move"),
                    ]));
                }
            }
        }

        lines.push(Line::default());
        if let Some(p) = &self.problem {
            lines.push(Line::styled(
                p.clone(),
                Style::new().fg(COLOR_WARNING_ACCESSIBLE_RED),
            ));
        }
        for entry in self.state.log.iter().rev().take(8).rev() {
            lines.push(match entry {
                Ok(t) => Line::styled(t.clone(), Style::new().fg(COLOR_SUCCESS)),
                Err(t) => Line::styled(t.clone(), Style::new().fg(COLOR_WARNING_ACCESSIBLE_RED)),
            });
        }
        if self.state.busy {
            lines.push(Line::styled("Working…", Style::new().fg(COLOR_DARK_GRAY)));
        }
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        frame.render_widget(
            Paragraph::new(keys(&[("[F10]", "quit")]))
                .block(Block::new().padding(Padding::new(2, 0, 0, 0))),
            bottom,
        );
    }
}

fn field_line(label: &str, value: &str, focused: bool) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!("{label}: "),
            if focused {
                Style::new().fg(COLOR_SUCCESS).bold()
            } else {
                Style::new().fg(COLOR_BORDER)
            },
        ),
        Span::styled(value.to_string(), Style::new().fg(COLOR_SOFT_PURPLE)),
        Span::styled(
            if focused { "▏" } else { "" },
            Style::new().fg(COLOR_SUCCESS),
        ),
    ])
}

fn keys(pairs: &[(&str, &str)]) -> Line<'static> {
    let mut spans = Vec::new();
    for (i, (k, what)) in pairs.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("  |  ", Style::new().fg(COLOR_TEXT_DEFAULT)));
        }
        spans.push(Span::styled(
            k.to_string(),
            Style::new().fg(COLOR_BORDER).bold(),
        ));
        spans.push(Span::styled(
            format!(" to {what}"),
            Style::new().fg(COLOR_TEXT_DEFAULT),
        ));
    }
    Line::from(spans)
}
