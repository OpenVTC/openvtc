//! The quick start: set a VTA up inside OpenVTC.
//!
//! Three pages: the DID hosting service (and a domain on it), the details
//! (the VTA's name, the invite, the mediator), and setup's live progress.
//! Setting up is the backend's (`setup_quickstart_actions`); on success the
//! wizard joins the remote flow at the protection pages.

use crossterm::event::{Event, KeyCode, KeyEvent};
use ratatui::{
    Frame,
    layout::{
        Constraint::{Length, Min},
        Layout, Margin, Rect,
    },
    style::{Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Padding, Paragraph, Wrap},
};
use secrecy::SecretString;
use tui_input::{Input, backend::crossterm::EventHandler};

use openvtc_core::embedded_vta::{HostDomain, SUGGESTED_MEDIATORS};

use crate::colors::{
    COLOR_BORDER, COLOR_DARK_GRAY, COLOR_SOFT_PURPLE, COLOR_SUCCESS, COLOR_TEXT_DEFAULT,
    COLOR_WARNING_ACCESSIBLE_RED,
};
use crate::state_handler::{
    actions::{Action, QuickStartRequest},
    setup_sequence::{Completion, MessageType, SetupState},
};
use crate::ui::pages::setup_flow::{
    SetupFlow,
    navigation::{SetupEvent, handle_nav_result, navigate},
    render_setup_header,
};

/// The domains on the offered host that admit an invite.
fn invite_domains(state: &SetupState) -> Vec<HostDomain> {
    state
        .quick
        .offer
        .as_ref()
        .map(|o| {
            o.domains
                .iter()
                .filter(|d| d.admits_invites)
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

// ****************************************************************************
// Page 1: the hosting service
// ****************************************************************************
#[derive(Clone, Debug, Default)]
pub struct QuickStartHost {
    pub url: Input,
    /// Which invite-admitting domain is chosen.
    pub domain: usize,
}

impl QuickStartHost {
    pub fn handle_key_event(flow: &mut SetupFlow, key: KeyEvent) {
        let state = &flow.props.state;
        if state.quick.busy {
            if key.code == KeyCode::F(10) {
                let _ = flow.action_tx.send(Action::Exit);
            }
            return;
        }
        let domains = invite_domains(state);
        let asked_this_url = state.quick.offer.is_some()
            && state.quick.host_url == flow.quick_host.url.value().trim();
        match key.code {
            KeyCode::F(10) => {
                let _ = flow.action_tx.send(Action::Exit);
            }
            KeyCode::Up if !domains.is_empty() => {
                flow.quick_host.domain = flow.quick_host.domain.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Tab if !domains.is_empty() => {
                flow.quick_host.domain = (flow.quick_host.domain + 1) % domains.len();
            }
            KeyCode::Enter => {
                if asked_this_url && !domains.is_empty() {
                    flow.quick_host.domain = flow.quick_host.domain.min(domains.len() - 1);
                    flow.quick_details.domain = Some(domains[flow.quick_host.domain].clone());
                    handle_nav_result(
                        navigate(SetupEvent::QuickStartHostChosen, &flow.props.state),
                        flow,
                    );
                } else {
                    let url = flow.quick_host.url.value().trim().to_string();
                    if !url.is_empty() {
                        flow.quick_host.domain = 0;
                        let _ = flow.action_tx.send(Action::QuickStartDiscoverHost(url));
                    }
                }
            }
            _ => {
                flow.quick_host.url.handle_event(&Event::Key(key));
            }
        }
    }

    pub fn render(&self, state: &SetupState, frame: &mut Frame<'_>) {
        let (middle, bottom) = frame_layout(frame, state, " Quick start — DID hosting ");
        let [intro, input, rest] = Layout::vertical([Length(5), Length(2), Min(0)]).areas(middle);

        frame.render_widget(
            Paragraph::new(vec![
                Line::styled(
                    "Your VTA's DID is published by a DID hosting service, so it resolves even",
                    dim(),
                ),
                Line::styled(
                    "while OpenVTC is closed. Its operator gives you an invite: a token and a code.",
                    dim(),
                ),
                Line::default(),
                Line::styled(
                    "Enter the hosting service's address (e.g. https://did.example.com):",
                    Style::new().fg(COLOR_BORDER).bold(),
                ),
            ])
            .wrap(Wrap { trim: false }),
            intro,
        );
        render_prompt_input(&self.url, frame, input, true);

        let mut lines = Vec::new();
        if state.quick.busy {
            lines.push(Line::styled("Asking the hosting service…", dim()));
        }
        lines.extend(messages(&state.quick.messages));
        let domains = invite_domains(state);
        if !domains.is_empty() {
            lines.push(Line::styled(
                "Domains that accept your invite:",
                Style::new().fg(COLOR_BORDER).bold(),
            ));
            for (i, d) in domains.iter().enumerate() {
                let prefixes = if d.path_prefixes.is_empty() {
                    String::new()
                } else {
                    format!("  (under /{})", d.path_prefixes.join(", /"))
                };
                let marker = if i == self.domain.min(domains.len() - 1) {
                    "▶ "
                } else {
                    "  "
                };
                lines.push(Line::styled(
                    format!("{marker}{}{prefixes}", d.domain),
                    if marker == "▶ " {
                        Style::new().fg(COLOR_SUCCESS).bold()
                    } else {
                        Style::new().fg(COLOR_TEXT_DEFAULT)
                    },
                ));
            }
            lines.push(Line::default());
            lines.push(keys(&[
                ("[↑/↓]", "choose a domain"),
                ("[ENTER]", "continue"),
            ]));
        } else if !state.quick.busy {
            lines.push(keys(&[("[ESC]", "go back"), ("[ENTER]", "look it up")]));
        }
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), rest);
        render_bottom(frame, bottom);
    }
}

// ****************************************************************************
// Page 2: name, invite, mediator
// ****************************************************************************
#[derive(Clone, Debug, Default)]
pub struct QuickStartDetails {
    pub name: Input,
    pub token: Input,
    pub claim: Input,
    /// Index into [`SUGGESTED_MEDIATORS`]; one past the end is a custom DID.
    pub mediator: usize,
    pub custom_mediator: Input,
    /// The field with focus: name, token, claim, mediator choice, custom DID.
    pub field: usize,
    /// The domain chosen on the host page.
    pub domain: Option<HostDomain>,
    pub error: Option<String>,
}

impl QuickStartDetails {
    fn custom_selected(&self) -> bool {
        self.mediator >= SUGGESTED_MEDIATORS.len()
    }

    fn field_count(&self) -> usize {
        if self.custom_selected() { 5 } else { 4 }
    }

    pub fn handle_key_event(flow: &mut SetupFlow, key: KeyEvent) {
        let d = &mut flow.quick_details;
        match key.code {
            KeyCode::F(10) => {
                let _ = flow.action_tx.send(Action::Exit);
            }
            KeyCode::Tab | KeyCode::Down => d.field = (d.field + 1) % d.field_count(),
            KeyCode::BackTab | KeyCode::Up => {
                d.field = (d.field + d.field_count() - 1) % d.field_count();
            }
            KeyCode::Left | KeyCode::Right if d.field == 3 => {
                let n = SUGGESTED_MEDIATORS.len() + 1;
                d.mediator = if key.code == KeyCode::Right {
                    (d.mediator + 1) % n
                } else {
                    (d.mediator + n - 1) % n
                };
            }
            KeyCode::Enter => submit(flow),
            _ => {
                let input = match d.field {
                    0 => &mut d.name,
                    1 => &mut d.token,
                    2 => &mut d.claim,
                    4 => &mut d.custom_mediator,
                    _ => return,
                };
                input.handle_event(&Event::Key(key));
            }
        }
    }

    pub fn render(&self, state: &SetupState, frame: &mut Frame<'_>) {
        let (middle, bottom) = frame_layout(frame, state, " Quick start — your VTA ");
        let domain = self.domain.clone();

        let rows = Layout::vertical([
            Length(2),
            Length(2),
            Length(2),
            Length(2),
            Length(2),
            Length(2),
            Min(0),
        ])
        .split(middle);

        let preview = domain.as_ref().map_or_else(String::new, |d| {
            let prefix = d
                .path_prefixes
                .first()
                .map(|p| format!("{p}/"))
                .unwrap_or_default();
            format!("  → {}/{prefix}{}", d.domain, self.name.value())
        });
        frame.render_widget(
            Paragraph::new(vec![Line::from(vec![
                label("Name (2–63 of a–z, 0–9, -)", self.field == 0),
                Span::styled(preview, dim()),
            ])]),
            rows[0],
        );
        render_prompt_input(&self.name, frame, rows[1], self.field == 0);

        frame.render_widget(
            Paragraph::new(label("Invite token", self.field == 1)),
            rows[2],
        );
        render_prompt_input(&self.token, frame, rows[3], self.field == 1);

        let [claim_label, claim_input] = Layout::vertical([Length(1), Length(1)]).areas(rows[4]);
        frame.render_widget(
            Paragraph::new(label("Claim code", self.field == 2)),
            claim_label,
        );
        render_prompt_input(&self.claim, frame, claim_input, self.field == 2);

        let mediator_name = SUGGESTED_MEDIATORS
            .get(self.mediator)
            .map_or("Custom DID…", |m| m.label);
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                label("Mediator", self.field == 3),
                Span::styled(
                    format!("  ◀ {mediator_name} ▶"),
                    Style::new().fg(COLOR_SOFT_PURPLE).bold(),
                ),
            ])),
            rows[5],
        );

        let mut lines = Vec::new();
        if self.custom_selected() {
            lines.push(Line::from(label("Mediator DID", self.field == 4)));
        }
        let [custom_area, rest] =
            Layout::vertical([Length(if self.custom_selected() { 2 } else { 0 }), Min(0)])
                .areas(rows[6]);
        if self.custom_selected() {
            let [l, i] = Layout::vertical([Length(1), Length(1)]).areas(custom_area);
            frame.render_widget(Paragraph::new(lines), l);
            render_prompt_input(&self.custom_mediator, frame, i, self.field == 4);
        }

        let mut tail = Vec::new();
        if let Some(e) = &self.error {
            tail.push(Line::styled(
                e.clone(),
                Style::new().fg(COLOR_WARNING_ACCESSIBLE_RED),
            ));
        }
        tail.push(Line::default());
        tail.push(keys(&[
            ("[TAB]", "next field"),
            ("[←/→]", "change mediator"),
            ("[ESC]", "go back"),
            ("[ENTER]", "set up my VTA"),
        ]));
        frame.render_widget(
            Paragraph::new(tail).wrap(Wrap { trim: false }),
            rest.inner(Margin::new(0, 1)),
        );
        render_bottom(frame, bottom);
    }
}

fn submit(flow: &mut SetupFlow) {
    let Some(domain) = flow.quick_details.domain.clone() else {
        flow.quick_details.error = Some("Choose a hosting service first.".into());
        return;
    };
    let d = &mut flow.quick_details;
    let name = d.name.value().trim().to_string();
    let prefix = domain.path_prefixes.first().cloned();
    if let Err(e) = openvtc_core::embedded_vta::hosted_url(&domain.domain, prefix.as_deref(), &name)
    {
        d.error = Some(e.to_string());
        d.field = 0;
        return;
    }
    let token = d.token.value().trim().to_string();
    let claim = d.claim.value().trim().to_string();
    if token.is_empty() || claim.is_empty() {
        d.error = Some("Paste both halves of the invite: the token and the claim code.".into());
        d.field = if token.is_empty() { 1 } else { 2 };
        return;
    }
    let mediator_did = match SUGGESTED_MEDIATORS.get(d.mediator) {
        Some(m) => m.did.to_string(),
        None => {
            let custom = d.custom_mediator.value().trim().to_string();
            if !custom.starts_with("did:") {
                d.error = Some("Enter the mediator's DID (it starts with did:).".into());
                d.field = 4;
                return;
            }
            custom
        }
    };
    d.error = None;
    let request = QuickStartRequest {
        domain: domain.domain,
        prefix,
        name,
        invite_token: SecretString::from(token),
        claim_code: SecretString::from(claim),
        mediator_did: Some(mediator_did),
    };
    let _ = flow
        .action_tx
        .send(Action::QuickStartProvision(Box::new(request)));
    handle_nav_result(
        navigate(SetupEvent::QuickStartSubmitted, &flow.props.state),
        flow,
    );
}

// ****************************************************************************
// Page 3: setup's progress
// ****************************************************************************
#[derive(Clone, Copy, Debug, Default)]
pub struct QuickStartProvisioning;

impl QuickStartProvisioning {
    pub fn handle_key_event(flow: &mut SetupFlow, key: KeyEvent) {
        match key.code {
            KeyCode::F(10) => {
                let _ = flow.action_tx.send(Action::Exit);
            }
            KeyCode::Enter => match flow.props.state.quick.completed {
                Completion::CompletedOK => handle_nav_result(
                    navigate(SetupEvent::VtaAuthCompleted, &flow.props.state),
                    flow,
                ),
                Completion::CompletedFail => {
                    flow.props.state.active_page =
                        crate::state_handler::setup_sequence::SetupPage::QuickStartDetails;
                }
                Completion::NotFinished => {}
            },
            _ => {}
        }
    }

    pub fn render(&self, state: &SetupState, frame: &mut Frame<'_>) {
        let (middle, bottom) = frame_layout(frame, state, " Quick start — setting up your VTA ");
        let mut lines = messages(&state.quick.messages);
        match state.quick.completed {
            Completion::NotFinished => {
                lines.push(Line::default());
                lines.push(Line::styled(
                    "Working… registering with the hosting service can take a moment.",
                    dim(),
                ));
            }
            Completion::CompletedOK => {
                lines.push(Line::default());
                lines.push(keys(&[("[ENTER]", "continue")]));
            }
            Completion::CompletedFail => {
                lines.push(Line::default());
                lines.push(keys(&[("[ENTER]", "go back and change the details")]));
            }
        }
        // Keep the newest lines in view.
        let height = middle.height as usize;
        let skip = lines.len().saturating_sub(height);
        frame.render_widget(
            Paragraph::new(lines.into_iter().skip(skip).collect::<Vec<_>>())
                .wrap(Wrap { trim: false }),
            middle,
        );
        render_bottom(frame, bottom);
    }
}

// ****************************************************************************
// Shared pieces
// ****************************************************************************
fn frame_layout(frame: &mut Frame<'_>, state: &SetupState, title: &str) -> (Rect, Rect) {
    let [top, middle, bottom] =
        Layout::vertical([Length(3), Min(0), Length(3)]).areas(frame.area());
    render_setup_header(frame, top, state);
    frame.render_widget(
        Block::bordered()
            .fg(COLOR_BORDER)
            .padding(Padding::proportional(1))
            .title(title.to_string()),
        middle,
    );
    (middle.inner(Margin::new(3, 2)), bottom)
}

fn dim() -> Style {
    Style::new().fg(COLOR_DARK_GRAY)
}

fn label(text: &str, focused: bool) -> Span<'static> {
    Span::styled(
        text.to_string(),
        if focused {
            Style::new().fg(COLOR_SUCCESS).bold()
        } else {
            Style::new().fg(COLOR_BORDER)
        },
    )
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

fn messages(messages: &[MessageType]) -> Vec<Line<'static>> {
    messages
        .iter()
        .map(|m| match m {
            MessageType::Info(t) => Line::styled(t.clone(), Style::new().fg(COLOR_SUCCESS)),
            MessageType::Error(t) => Line::styled(
                format!("ERROR: {t}"),
                Style::new().fg(COLOR_WARNING_ACCESSIBLE_RED),
            ),
        })
        .collect()
}

fn render_prompt_input(input: &Input, frame: &mut Frame, area: Rect, focused: bool) {
    let [prompt, field] = Layout::horizontal([Length(2), Min(0)]).areas(area);
    frame.render_widget(
        Paragraph::new(Span::styled(
            "> ",
            Style::new().fg(COLOR_SOFT_PURPLE).bold(),
        )),
        prompt,
    );
    let width = field.width.max(3) - 3;
    let scroll = input.visual_scroll(width as usize);
    frame.render_widget(
        Paragraph::new(Span::styled(
            input.value().to_string(),
            Style::new().fg(COLOR_SOFT_PURPLE),
        ))
        .scroll((0, scroll as u16)),
        field,
    );
    if focused {
        let x = input.visual_cursor().max(scroll) - scroll;
        frame.set_cursor_position((field.x + x as u16, field.y));
    }
}

fn render_bottom(frame: &mut Frame, bottom: Rect) {
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("[F10]", Style::new().fg(COLOR_BORDER).bold()),
            Span::styled(" to quit", Style::new().fg(COLOR_TEXT_DEFAULT)),
        ]))
        .block(Block::new().padding(Padding::new(2, 0, 1, 0))),
        bottom,
    );
}
