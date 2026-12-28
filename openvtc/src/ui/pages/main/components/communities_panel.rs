//! Communities panel — the persona's community memberships and the sub-views
//! opened from them. Key handling lives in the `keys` submodule.

mod keys;

use super::panel::Panel;
use crate::colors::{
    COLOR_DARK_GRAY, COLOR_ORANGE, COLOR_SOFT_PURPLE, COLOR_SUCCESS, COLOR_TEXT_DEFAULT,
};
use crate::state_handler::{
    main_page::content::{
        CommunitiesState, CommunitySend, ContentPanelState, ContextDeletePhase, ContextDeleteView,
        DeviceAccessView, GrantListing,
    },
    state::ConnectionState,
};
use crate::ui::pages::main::keymap::{self, k};
use openvtc_core::community_access::{DEVICE_ROLE, EXPIRY_CHOICES};
use openvtc_core::config::community_context::DELETE_CONFIRMATION;
use ratatui::{
    style::{Style, Stylize},
    text::{Line, Span},
};
use std::time::SystemTime;

/// Width for identifier rows in the expanded detail block. Generous, because a
/// DID shown here is what you copy when diagnosing — truncating it would defeat
/// the purpose of the block.
const ID_WIDTH: usize = 256;

/// Communities overview content panel (R-C-1..R-C-8).
pub struct CommunitiesPanel;

impl Panel for CommunitiesPanel {
    fn render(
        &self,
        state: &ContentPanelState,
        _connection: &ConnectionState,
    ) -> Vec<Line<'static>> {
        render(&state.communities, &state.identity.bindings)
    }
}

/// Render the communities panel content.
///
/// `bindings` is the persona pane's map, read here rather than copied: this
/// panel and the persona pane render the same thing — what a persona presents in a
/// community — and two copies of it would drift the moment one was refreshed
/// and the other was not.
pub fn render(
    state: &CommunitiesState,
    bindings: &std::collections::HashMap<
        (String, String),
        openvtc_core::persona::binding::BindingSummary,
    >,
) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from("")];

    if let Some(msg) = &state.status_message {
        super::status::push_status(&mut lines, msg, "");
        lines.push(Line::from(""));
    }

    // A context deletion or device access, while open, is the whole panel.
    if let Some(view) = &state.context_delete {
        render_context_delete(&mut lines, view);
        return lines;
    }
    if let Some(view) = &state.device_access {
        render_device_access(&mut lines, view, state.device_grants.get(&view.context_id));
        return lines;
    }
    if let Some(view) = &state.personhood_evidence {
        render_personhood_evidence(&mut lines, view);
        return lines;
    }

    push_personhood_challenge(&mut lines, state);

    if state.items.is_empty() && state.joining.is_empty() {
        let mut lines = render_empty(lines);
        lines.push(Line::from(""));
        keymap::footer(&mut lines, "", &self::bindings(state));
        return lines;
    }

    // Header with actions-required count (R-C-3). With no membership yet but a
    // join under way, the header says both halves: not a member, and applying.
    // "You haven't joined any communities yet" alone was true and still read
    // as though nothing were happening.
    if state.items.is_empty() {
        let applying = match state.joining.as_ref() {
            [only] => only.community_name.clone(),
            many => format!("{} communities", many.len()),
        };
        lines.push(
            Line::from(format!(
                " Not a member of any community yet — you are applying to {applying}"
            ))
            .fg(COLOR_TEXT_DEFAULT),
        );
    } else if state.actions_required > 0 {
        lines.push(
            Line::from(format!(
                " ● {} communit{} need your attention",
                state.actions_required,
                if state.actions_required == 1 {
                    "y"
                } else {
                    "ies"
                }
            ))
            .fg(COLOR_ORANGE),
        );
    } else {
        lines.push(
            Line::from(format!(
                " {} communit{}",
                state.items.len(),
                if state.items.len() == 1 { "y" } else { "ies" }
            ))
            .fg(COLOR_TEXT_DEFAULT),
        );
    }
    lines.push(Line::from(""));

    for (i, c) in state.items.iter().enumerate() {
        let is_selected = i == state.selected_index;
        // A community may hold several memberships (one per persona). Rows are
        // grouped: the community name is shown once as a header, then each
        // membership is a selectable sub-row labelled by its presented persona.
        let new_group = i == 0 || state.items[i - 1].vtc_did != c.vtc_did;
        if new_group {
            let mut header = vec![
                Span::raw("  "),
                super::vetting_panel::accent_swatch(c.accent),
                Span::styled(
                    c.display_name.clone(),
                    Style::new().fg(COLOR_TEXT_DEFAULT).bold(),
                ),
            ];
            // On the community's own line, where they are read as properties
            // of the community rather than of one membership. Any membership's
            // credential is evidence of how the community signs.
            let group = state.items.iter().filter(|m| m.vtc_did == c.vtc_did);
            if group.clone().any(|m| m.post_quantum) {
                header.push(Span::raw("  "));
                header.push(crate::ui::badges::pqc());
            }
            if group.clone().any(|m| m.pcs_zkp) {
                header.push(Span::raw("  "));
                header.push(crate::ui::badges::pcs_zkp());
            }
            lines.push(Line::from(header));
        }

        let row_style = if is_selected {
            Style::new().fg(COLOR_SUCCESS).bold()
        } else if c.is_inactive {
            // Inactive memberships are read-only (D14) — dimmed in the list.
            Style::new().fg(COLOR_DARK_GRAY)
        } else {
            Style::new().fg(COLOR_TEXT_DEFAULT)
        };
        let prefix = if is_selected { "    ▸ " } else { "      " };
        let star = if c.favourite { "★ " } else { "" };
        let attention = if c.needs_attention { " ●" } else { "" };
        let persona = if c.persona_label.is_empty() {
            c.persona_did.clone()
        } else {
            c.persona_label.clone()
        };

        // Membership sub-row: the presented persona is the selectable label.
        lines.push(Line::from(vec![
            Span::styled(prefix, row_style),
            Span::styled(star, Style::new().fg(COLOR_ORANGE)),
            Span::styled(format!("as {persona}"), row_style),
            Span::styled(attention, Style::new().fg(COLOR_ORANGE)),
        ]));

        // Secondary line: status · member-since · what this persona presents.
        //
        // The row above says WHICH of the holder's personas this community sees;
        // this says WHAT that persona tells them. Both halves are needed to answer
        // "what does this community know about me", and until now only the
        // first was on screen.
        //
        // An absent entry reads "presents: unknown" rather than being omitted.
        // Omitting it would render identically to a persona bound to nothing,
        // and "we have not asked yet" is not "you are sharing nothing" — see
        // `BindingSummary::unknown`.
        let mut detail = format!("        {}", c.status_label);
        if !c.member_since.is_empty() {
            detail.push_str(&format!("  ·  since {}", c.member_since));
        }
        if !c.sub_context_id.is_empty() && !c.persona_did.is_empty() {
            let key = (c.sub_context_id.clone(), c.persona_did.clone());
            let summary = bindings
                .get(&key)
                .cloned()
                .unwrap_or_else(openvtc_core::persona::binding::BindingSummary::unknown);
            detail.push_str(&format!("  ·  {}", summary.describe()));
        }
        if c.archived {
            detail.push_str("  ·  archived");
        }
        let detail_style = if is_selected {
            Style::new().fg(COLOR_SOFT_PURPLE)
        } else {
            Style::new().fg(COLOR_DARK_GRAY)
        };
        lines.push(Line::from(Span::styled(detail, detail_style)));

        // A Pending join the VTC hasn't acknowledged within the grace window: the
        // submit may have been dropped (size limit / unhandled type) rather than
        // healthily awaiting a decision. Surface it so a stuck join is visible
        // long before the 7-day Expired (D16).
        if c.pending_unacknowledged {
            // Name the transport the submit went out over. "No response" alone
            // reads identically whether the community ignored the request, the
            // mediator dropped it, or the community could not decode the
            // transport its own document advertises — and only the last of
            // those is fixed somewhere other than here.
            let over = c
                .submit_transport
                .as_deref()
                .map_or(String::new(), |t| format!(" (sent over {t})"));
            lines.push(Line::from(Span::styled(
                format!(
                    "    ⚠ no response from the community yet{over} — the request may not have \
                     been received"
                ),
                Style::new().fg(COLOR_ORANGE),
            )));
        }

        // Approved, but the membership credential never arrived: the decision
        // is made and delivery is what failed, which needs different words —
        // and a different remedy — than a request nobody acknowledged.
        if c.approved_awaiting_credential {
            // It may have arrived and been refused: then delivery worked, and
            // what the member (and the community) need is the reason.
            let status = match (&c.credential_refused, &c.credential_resend_note) {
                (Some(reason), _) => {
                    format!(
                        "    ✓ approved — the membership credential arrived but was refused: {reason}."
                    )
                }
                (None, Some(note)) => {
                    format!("    ✓ approved — membership credential not received yet; {note}.")
                }
                (None, None) => {
                    "    ✓ approved — membership credential not received yet.".to_string()
                }
            };
            lines.push(Line::from(Span::styled(
                status,
                Style::new().fg(COLOR_ORANGE),
            )));
            lines.push(Line::from(Span::styled(
                "      Press R to have the community re-issue it.".to_string(),
                Style::new().fg(COLOR_ORANGE),
            )));
        }

        // Expanded troubleshooting detail for the selected community: which
        // persona this community actually uses (full DID), the VTC, the
        // sub-context, the in-flight request id, and which credentials are held.
        if is_selected {
            let label = Style::new().fg(COLOR_DARK_GRAY);
            let value = Style::new().fg(COLOR_TEXT_DEFAULT);
            let kv = |k: &str, v: String| {
                Line::from(vec![
                    Span::styled(format!("      {k:<13}"), label),
                    Span::styled(v, value),
                ])
            };
            // The identifier row shows the verified agent name when there is
            // one, and the DID when there is not — so the label is "Persona",
            // not "Persona DID": it names the party, and the DID is simply what
            // it falls back to. Two rows per identity (name above DID) read as
            // two different things to someone scanning the block.
            lines.push(kv(
                "Persona:",
                openvtc_core::display::display_identifier(
                    c.persona_agent_name.as_deref(),
                    &c.persona_did,
                    ID_WIDTH,
                )
                .into_owned(),
            ));
            lines.push(kv(
                "Community:",
                openvtc_core::display::display_identifier(
                    c.vtc_agent_name.as_deref(),
                    &c.vtc_did,
                    ID_WIDTH,
                )
                .into_owned(),
            ));
            if !c.sub_context_id.is_empty() {
                lines.push(kv(
                    "Context:",
                    format!("{}  ({})", c.sub_context_id, c.context_note),
                ));
            }
            if c.has_own_context {
                push_device_grants(&mut lines, state.device_grants.get(&c.sub_context_id));
            }
            if !c.request_id.is_empty() {
                lines.push(kv("Request ID:", c.request_id.clone()));
            }
            lines.push(kv(
                "Credentials:",
                format!(
                    "membership {}   role {}",
                    if c.has_membership_credential {
                        "✓"
                    } else {
                        "—"
                    },
                    match (c.has_role_credential, c.role_names.is_empty()) {
                        (false, _) => "—".to_string(),
                        (true, true) => "✓".to_string(),
                        (true, false) => format!("✓ ({})", c.role_names.join(", ")),
                    },
                ),
            ));
            // Credentials set aside on load because they pre-date DTG
            // Credentials v1: say what went and what to do, rather than
            // showing the membership as if nothing were missing.
            for note in &c.retired_credentials {
                lines.push(Line::from(format!("⚠ {note}")).fg(COLOR_ORANGE));
            }
            // Why a Rejected/Removed membership ended, as the community stated it
            // (#240). The reason always renders — "no reason given" when
            // none travelled — so a terminal row never silently omits its cause;
            // authority, code, time and disposition appear only when carried.
            if let Some(d) = &c.decision {
                lines.push(kv("Reason:", d.reason.clone()));
                if let Some(by) = &d.decided_by {
                    lines.push(kv("Decided by:", by.clone()));
                }
                if let Some(at) = &d.decided_at {
                    lines.push(kv("Decided at:", at.clone()));
                }
                if let Some(code) = &d.code {
                    lines.push(kv("Code:", code.clone()));
                }
                if let Some(disp) = &d.disposition {
                    lines.push(kv("Record:", disp.clone()));
                }
            }
        }
    }

    // Each badge is a claim about cryptography, so the page says once what it
    // means — only for the badges actually drawn above.
    for (shown, badge, meaning) in [
        (
            state.items.iter().any(|c| c.post_quantum),
            crate::ui::badges::pqc(),
            crate::ui::badges::PQC_MEANING,
        ),
        (
            state.items.iter().any(|c| c.pcs_zkp),
            crate::ui::badges::pcs_zkp(),
            crate::ui::badges::PCS_ZKP_MEANING,
        ),
    ] {
        if shown {
            lines.push(Line::from(vec![
                Span::raw("  "),
                badge,
                Span::styled(format!(" {meaning}"), Style::new().fg(COLOR_DARK_GRAY)),
            ]));
        }
    }

    push_joining(&mut lines, state);

    lines.push(Line::from(""));
    let confirm_name = |idx: usize| {
        state
            .items
            .get(idx)
            .map(|c| c.display_name.clone())
            .unwrap_or_else(|| "this community".to_string())
    };
    if let Some(idx) = state.confirm_delete {
        lines.push(
            Line::from(crate::ui::pages::main::confirm::prompt(&format!(
                "Delete “{}”?",
                confirm_name(idx)
            )))
            .fg(COLOR_ORANGE)
            .bold(),
        );
    } else if let Some(idx) = state.confirm_leave {
        lines.push(
            Line::from(crate::ui::pages::main::confirm::prompt(&format!(
                "Leave “{}”? This sends a self-removal to the community.",
                confirm_name(idx)
            )))
            .fg(COLOR_ORANGE)
            .bold(),
        );
    } else if let Some(idx) = state.confirm_withdraw {
        lines.push(
            Line::from(crate::ui::pages::main::confirm::prompt(&format!(
                "Cancel the pending join to “{}”? The request will be marked withdrawn.",
                confirm_name(idx)
            )))
            .fg(COLOR_ORANGE)
            .bold(),
        );
    } else if let Some(send) = state.confirm_send {
        let question = match send {
            CommunitySend::IssueVmc(idx) => format!(
                "Issue your membership credential (VMC) to “{}”? It is signed and sent to the community.",
                confirm_name(idx)
            ),
            CommunitySend::Renew(idx) => format!(
                "Ask “{}” to renew your membership? It re-issues your credentials.",
                confirm_name(idx)
            ),
        };
        lines.push(
            Line::from(crate::ui::pages::main::confirm::prompt(&question))
                .fg(COLOR_ORANGE)
                .bold(),
        );
    } else {
        keymap::footer(&mut lines, "", &self::bindings(state));
    }

    lines
}

/// The "Joining" section: vetting applications not yet submitted as a join,
/// below the memberships.
///
/// Below rather than among them because a membership is something the
/// community has a record of and an application is not — the community learns
/// of it only when the join goes in. Each row names the community, the persona
/// the application joins as, and where it stands; Enter opens its journey on
/// the Vetting page, which is where every step of it is taken.
fn push_joining(lines: &mut Vec<Line<'static>>, state: &CommunitiesState) {
    if state.joining.is_empty() {
        return;
    }
    if !state.items.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(" Joining").fg(COLOR_DARK_GRAY).bold());
    for (i, j) in state.joining.iter().enumerate() {
        let is_selected = state.selected_index == state.items.len() + i;
        let row_style = if is_selected {
            Style::new().fg(COLOR_SUCCESS).bold()
        } else {
            Style::new().fg(COLOR_TEXT_DEFAULT)
        };
        lines.push(Line::from(vec![
            Span::styled(if is_selected { "  ▸ " } else { "    " }, row_style),
            super::vetting_panel::accent_swatch(j.accent),
            Span::styled(j.community_name.clone(), row_style),
            Span::styled(
                format!("  as {}", j.persona_label),
                Style::new().fg(COLOR_DARK_GRAY),
            ),
        ]));
        let standing_style = if j.ready {
            Style::new().fg(COLOR_SUCCESS)
        } else if is_selected {
            Style::new().fg(COLOR_SOFT_PURPLE)
        } else {
            Style::new().fg(COLOR_DARK_GRAY)
        };
        lines.push(Line::from(Span::styled(
            format!("        {}", j.standing),
            standing_style,
        )));
    }
}

/// The detail block's device-access rows for a membership's own context.
///
/// A context never read says so rather than reading as "no devices": not having
/// asked is not the same answer as nobody having access.
fn push_device_grants(lines: &mut Vec<Line<'static>>, listing: Option<&GrantListing>) {
    let label = Style::new().fg(COLOR_DARK_GRAY);
    let value = Style::new().fg(COLOR_TEXT_DEFAULT);
    let row = |k: &str, v: String, style: Style| {
        Line::from(vec![
            Span::styled(format!("      {k:<13}"), label),
            Span::styled(v, style),
        ])
    };
    let now = SystemTime::now();
    match listing {
        None => lines.push(row(
            "Devices:",
            "not read yet — g to see device access".to_string(),
            label,
        )),
        Some(GrantListing::Loading) => {
            lines.push(row("Devices:", "reading…".to_string(), label));
        }
        Some(GrantListing::Failed(e)) => lines.push(row(
            "Devices:",
            format!("could not read: {e}"),
            Style::new().fg(COLOR_ORANGE),
        )),
        Some(GrantListing::Loaded(grants)) if grants.is_empty() => lines.push(row(
            "Devices:",
            "none — g to give a device access".to_string(),
            value,
        )),
        Some(GrantListing::Loaded(grants)) => {
            for (i, grant) in grants.iter().enumerate() {
                lines.push(row(
                    if i == 0 { "Devices:" } else { "" },
                    format!("{}  ({})", grant.did, grant.describe(now)),
                    if grant.is_expired(now) { label } else { value },
                ));
            }
        }
    }
}

/// Deleting a membership's context: what the VTA will remove, and the typed
/// confirmation.
fn render_context_delete(lines: &mut Vec<Line<'static>>, view: &ContextDeleteView) {
    let dim = Style::new().fg(COLOR_DARK_GRAY);
    lines.push(
        Line::from(format!(" Delete the context for “{}”", view.community))
            .fg(COLOR_ORANGE)
            .bold(),
    );
    lines.push(Line::from(format!("   {}", view.context_id)).fg(COLOR_TEXT_DEFAULT));
    lines.push(Line::from(""));
    match &view.phase {
        ContextDeletePhase::Previewing => {
            lines.push(Line::from("   Asking your VTA what this would remove…").style(dim));
            lines.push(Line::from(""));
            keymap::footer(lines, "", &[k("Esc", "cancel")]);
        }
        ContextDeletePhase::Ready(preview) => {
            lines.push(Line::from(" Your VTA will permanently remove:").fg(COLOR_TEXT_DEFAULT));
            for line in preview.lines() {
                lines.push(Line::from(format!("   {line}")).fg(COLOR_SOFT_PURPLE));
            }
            if preview.holds_nothing() {
                lines.push(
                    Line::from("   (no keys, DIDs or access entries — only the context itself)")
                        .style(dim),
                );
            }
            // What goes beyond the VTA's preview: a persona deleted with the
            // context, and the membership record with it — or the record kept.
            lines.push(Line::from(""));
            let takes_persona = view.takes_persona.is_some();
            for line in view.deletion().consequences(&view.community) {
                let line = Line::from(format!(" {line}"));
                lines.push(if takes_persona {
                    line.fg(COLOR_ORANGE)
                } else {
                    line.style(dim)
                });
            }
            lines.push(Line::from(""));
            lines.push(
                Line::from(format!(
                    " This cannot be undone. Type {DELETE_CONFIRMATION} and press Enter to delete."
                ))
                .fg(COLOR_ORANGE),
            );
            lines.push(Line::from(
                [Span::styled("   > ", dim)]
                    .into_iter()
                    .chain(crate::ui::pages::main::text_input::cursor_spans(
                        &view.typed,
                        true,
                        Style::new().fg(COLOR_SOFT_PURPLE).bold(),
                    ))
                    .collect::<Vec<_>>(),
            ));
            lines.push(Line::from(""));
            keymap::footer(
                lines,
                "",
                &[
                    k(keymap::TYPE, "the confirmation word"),
                    k("Enter", "delete"),
                    k("Esc", "cancel"),
                ],
            );
        }
        ContextDeletePhase::Deleting => {
            lines.push(Line::from("   Deleting…").style(dim));
        }
    }
}

/// Device access for one membership's context: its grants, the new-grant form,
/// and what the role allows.
fn render_device_access(
    lines: &mut Vec<Line<'static>>,
    view: &DeviceAccessView,
    listing: Option<&GrantListing>,
) {
    let dim = Style::new().fg(COLOR_DARK_GRAY);
    let text = Style::new().fg(COLOR_TEXT_DEFAULT);
    lines.push(
        Line::from(format!(" Device access — {}", view.community))
            .style(text)
            .bold(),
    );
    lines.push(Line::from(format!("   Context {}", view.context_id)).style(dim));
    lines.push(
        Line::from(format!(
            "   A device added here holds the {DEVICE_ROLE} role in this context only: it can sign and"
        ))
        .style(dim),
    );
    lines.push(
        Line::from(
            "   present as you here, but cannot mint keys, manage access, or reach your other",
        )
        .style(dim),
    );
    lines.push(Line::from("   communities. Every grant expires.").style(dim));
    lines.push(
        Line::from(
            "   In data rooms it acts under its own identifier: it isn't shown your sealed rooms,",
        )
        .style(dim),
    );
    lines.push(Line::from("   and can't write in them as you.").style(dim));
    lines.push(Line::from(""));

    let now = SystemTime::now();
    let grants = listing.map_or(&[][..], GrantListing::grants);
    match listing {
        None | Some(GrantListing::Loading) => {
            lines.push(Line::from("   Reading device access…").style(dim));
        }
        Some(GrantListing::Failed(e)) => {
            lines.push(Line::from(format!("   Couldn't read device access: {e}")).fg(COLOR_ORANGE))
        }
        Some(GrantListing::Loaded(_)) if grants.is_empty() => {
            lines.push(Line::from("   No device has access to this context.").style(text));
        }
        Some(GrantListing::Loaded(_)) => {
            for (i, grant) in grants.iter().enumerate() {
                let selected = i == view.selected && view.form.is_none();
                let style = if selected {
                    Style::new().fg(COLOR_SUCCESS).bold()
                } else if grant.is_expired(now) {
                    dim
                } else {
                    text
                };
                lines.push(Line::from(Span::styled(
                    format!("{}{}", if selected { " ▸ " } else { "   " }, grant.did),
                    style,
                )));
                lines.push(Line::from(Span::styled(
                    format!("     {}", grant.describe(now)),
                    dim,
                )));
            }
        }
    }

    if let Some(form) = &view.form {
        lines.push(Line::from(""));
        lines.push(Line::from(" Add a device").fg(COLOR_SUCCESS).bold());
        let field = |index: usize, name: &str, value: String, typed: bool| {
            let focused = form.field == index;
            let mut spans = vec![
                Span::styled(
                    if focused { "   ▸ " } else { "     " },
                    if focused {
                        Style::new().fg(COLOR_SUCCESS).bold()
                    } else {
                        dim
                    },
                ),
                Span::styled(format!("{name:<10}"), text),
            ];
            spans.extend(crate::ui::pages::main::text_input::cursor_spans(
                &value,
                focused && typed,
                Style::new().fg(COLOR_SOFT_PURPLE),
            ));
            if focused && !typed {
                spans.push(Span::styled("  ←/→", dim));
            }
            Line::from(spans)
        };
        lines.push(field(0, "did:key", form.did.clone(), true));
        lines.push(field(1, "Name", form.name.clone(), true));
        lines.push(field(
            2,
            "Expires",
            EXPIRY_CHOICES
                .get(form.expiry)
                .map_or("—", |c| c.label)
                .to_string(),
            false,
        ));
    }

    if view.confirm_revoke
        && let Some(grant) = grants.get(view.selected)
    {
        lines.push(Line::from(""));
        lines.push(
            Line::from(crate::ui::pages::main::confirm::prompt(&format!(
                " Revoke {}'s access to this community?",
                grant.did
            )))
            .fg(COLOR_ORANGE)
            .bold(),
        );
    }
    if let Some(message) = &view.message {
        lines.push(Line::from(""));
        super::status::push_status(lines, message, "");
    }

    lines.push(Line::from(""));
    let hints = if view.busy {
        lines.push(Line::from("working…").style(dim));
        vec![k("Esc", "close")]
    } else if let Some(form) = &view.form {
        let mut hints = Vec::new();
        if form.field < 2 {
            hints.push(k(keymap::TYPE, "this field"));
        } else {
            hints.push(k("←/→", "expiry"));
        }
        hints.extend([
            k("Tab/↓", "next field"),
            k("Shift+Tab/↑", "previous field"),
            k("Enter", "grant"),
            k("Esc", "cancel"),
        ]);
        hints
    } else {
        let mut hints = Vec::new();
        if !grants.is_empty() {
            hints.push(k("↑/↓", "select"));
        }
        if view.can_grant {
            hints.push(k("n", "add a device"));
        }
        if !grants.is_empty() {
            hints.push(k("x/Del", "revoke"));
        }
        hints.extend([k("r", "refresh"), k("Esc", "close")]);
        hints
    };
    keymap::footer(lines, "", &hints);
    if !view.can_grant {
        lines.push(
            Line::from(
                "This membership is over: no device can be added, but existing access can be revoked.",
            )
            .style(dim),
        );
    }
}

/// The witness-credential picker of a personhood assertion: each witnessed relationship, what the
/// community learns from including it, and what is chosen. Nothing is chosen until the member
/// chooses it; "include all" is a question of its own.
fn render_personhood_evidence(
    lines: &mut Vec<Line<'static>>,
    view: &crate::state_handler::main_page::content::PersonhoodEvidenceView,
) {
    let dim = Style::new().fg(COLOR_DARK_GRAY);
    lines.push(
        Line::from("Witness credentials for this personhood assertion")
            .fg(COLOR_SUCCESS)
            .bold(),
    );
    lines.push(Line::from(""));
    for text in [
        "None is included unless you choose it. For each one you include, the community",
        "learns that the relationship exists (your relationship DID and the other party's),",
        "which witness attested it, and the witness credential's digest.",
    ] {
        lines.push(Line::from(text).fg(COLOR_ORANGE));
    }
    lines.push(Line::from(""));
    for (i, choice) in view.choices.iter().enumerate() {
        let chosen = view.chosen.get(i).copied().unwrap_or(false);
        let at = i == view.cursor;
        let style = if at {
            Style::new().fg(COLOR_SUCCESS).bold()
        } else {
            Style::new().fg(COLOR_TEXT_DEFAULT)
        };
        lines.push(Line::from(vec![
            Span::styled(if at { "▸ " } else { "  " }, style),
            Span::styled(if chosen { "[x] " } else { "[ ] " }, style),
            Span::styled(format!("with {}", choice.counterparty), style),
            Span::styled(format!("  {}", choice.witnessed_at), dim),
        ]));
        lines.push(Line::from(vec![
            Span::styled("      witness: ", dim),
            Span::styled(choice.witness.clone(), Style::new().fg(COLOR_SOFT_PURPLE)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("      digest:  ", dim),
            Span::styled(choice.digest.clone(), dim),
        ]));
    }
    lines.push(Line::from(""));
    if let Some(notice) = &view.notice {
        lines.push(Line::from(notice.clone()).fg(COLOR_ORANGE));
        lines.push(Line::from(""));
    }
    if view.confirm_all {
        keymap::confirming();
        lines.push(
            Line::from(format!(
                "Include all {} for this assertion only? The community learns each relationship.   y: include all    any other key: back",
                view.choices.len()
            ))
            .fg(COLOR_ORANGE)
            .bold(),
        );
    } else {
        let n = view.chosen.iter().filter(|c| **c).count();
        lines.push(Line::from(format!("{n} chosen")).style(dim));
        keymap::footer(
            lines,
            "",
            &[
                k("↑/↓", "move"),
                k("Space", "include/exclude"),
                k("A", "include all…"),
                k("Enter", "assert"),
                k("Esc", "cancel"),
            ],
        );
    }
}

/// Show the live personhood challenge, if there is one.
///
/// The match code is the point of this block. It is the thing a member reads
/// aloud to whoever is vetting them, so it is rendered on its own line, spaced,
/// and in the panel's emphasis colour rather than folded into the status text —
/// a code that has to be picked out of a sentence is a code that gets misread.
///
/// A lapsed challenge renders as lapsed rather than vanishing. Silently
/// removing it would leave a member who has just been read a code looking at a
/// panel that never mentioned one, with no way to tell that time ran out from
/// never having received it.
fn push_personhood_challenge(lines: &mut Vec<Line<'static>>, state: &CommunitiesState) {
    let Some(challenge) = &state.personhood_challenge else {
        return;
    };

    if challenge.is_live(SystemTime::now()) {
        lines.push(
            Line::from(format!(
                " Personhood challenge from {}",
                challenge.challenger
            ))
            .fg(COLOR_DARK_GRAY),
        );
        lines.push(
            Line::from(format!("   {}", challenge.match_code))
                .style(Style::new().fg(COLOR_SOFT_PURPLE).bold()),
        );
        lines.push(
            Line::from("   Confirm this code with whoever is vetting you, then press P.")
                .fg(COLOR_DARK_GRAY),
        );
    } else {
        lines.push(
            Line::from(" Personhood challenge expired — press p for a fresh one.")
                .fg(COLOR_DARK_GRAY),
        );
    }
    lines.push(Line::from(""));
}

/// The key hints for the selected row, gated exactly as the key handler gates
/// the keys themselves (`ui::pages::main::handle_communities_key`).
///
/// One unconditional string listing every binding would advertise `c` twice —
/// `c: capabilities` and `c: cancel` — and read as a collision. It is not one:
/// `c` is capabilities on an Active row and cancel on a Pending one, and the two
/// states are mutually exclusive. Such a footer describes a keymap that does
/// not exist.
///
/// `c` is only the visible case; every state-gated key is the same. `l`/`m` do
/// nothing on a Pending or Inactive row and `x`/`d` do nothing on an Active one,
/// so offering all four on all three rows would be four silent no-ops. Showing
/// what the current row actually accepts avoids the duplicate and the no-ops
/// together, which is why this is gated per row rather than by special-casing
/// `c`.
///
/// The two ungated keys (`j: join`, `v: show/hide archived`) are always listed:
/// they act on the panel, not the selection, and stay available when nothing is
/// selected at all.
/// The footer as text, each binding preceded by a space so a test can look
/// for one key (`" c: "`) without matching the tail of another (`"Esc: "`).
#[cfg(test)]
fn key_hints(state: &CommunitiesState) -> String {
    bindings(state)
        .iter()
        .map(|b| format!(" {}: {}", b.key, b.does))
        .collect::<Vec<_>>()
        .join("  ")
}

/// The list's keys, gated exactly as the key handler gates them.
pub(crate) fn bindings(state: &CommunitiesState) -> Vec<keymap::Binding> {
    let selected = state.items.get(state.selected_index);
    let rows = state.items.len() + state.joining.len();
    let mut hints = Vec::new();
    if rows > 0 {
        hints.push(k("↑/↓ or j/k", "move"));
    }

    if let Some(community) = selected {
        hints.push(k("Enter", "make it the working community"));
        hints.push(k("f", "★ favourite"));
        hints.push(k("a", "acknowledge"));
        if community.is_active {
            hints.push(k("m", "issue VMC"));
            hints.push(k("R", "renew"));
            hints.push(k("c", "capabilities"));
            hints.push(k("r", "repos"));
            hints.push(k("o", "rooms"));
            hints.push(k("e", "elections"));
            hints.push(k("p", "personhood"));
            hints.push(k("l", "leave"));
        }
        if community.approved_awaiting_credential && !community.is_active {
            // The rescue for a lost delivery; matches the key handler's gate.
            hints.push(k("R", "renew"));
        }
        if community.is_pending {
            hints.push(k("c", "cancel the join"));
        }
        if community.is_inactive {
            hints.push(k("x", "archive"));
            hints.push(k("d/Del", "delete"));
        }
        if community.has_own_context {
            hints.push(k("g", "devices"));
            if community.is_inactive {
                hints.push(k("D", "delete context"));
            }
        }
    } else if joining_selected(state).is_some() {
        // A join in progress has no membership for any of the keys above to act
        // on; its one action is the journey, where its own keys are.
        hints.push(k("Enter", "open application"));
    }

    // Gated on the challenge, not on the row — matching the key handler,
    // which offers `P` only while there is something to answer. A live
    // challenge belongs to the membership that asked for it, so this stays
    // offered while the member navigates the list.
    if state
        .personhood_challenge
        .as_ref()
        .is_some_and(|c| c.is_live(SystemTime::now()))
    {
        hints.push(k("P", "assert personhood"));
    }

    hints.push(k("n", "join a community"));
    hints.push(k(
        "v",
        if state.show_archived {
            "hide archived"
        } else {
            "show archived"
        },
    ));
    hints.push(k("Esc", "back"));
    hints
}

/// The "Joining" row under the cursor, if the cursor is past the memberships —
/// see [`CommunitiesState::selected_index`].
pub(crate) fn joining_selected(
    state: &CommunitiesState,
) -> Option<&crate::state_handler::main_page::content::JoiningSummary> {
    state
        .selected_index
        .checked_sub(state.items.len())
        .and_then(|i| state.joining.get(i))
}

/// Empty state (R-C-5): a welcoming nudge to go find a community, not a dry
/// "no items" message.
///
/// Only for an account with no membership *and* no join in progress: it says
/// nothing is under way, which an applicant part-way through vetting would
/// read as their application having been lost.
fn render_empty(mut lines: Vec<Line<'static>>) -> Vec<Line<'static>> {
    lines.push(
        Line::from("Your account is ready. 🎉")
            .fg(COLOR_SUCCESS)
            .bold(),
    );
    lines.push(Line::from(""));
    lines.push(
        Line::from("You haven't joined any communities yet — that's where the fun begins.")
            .fg(COLOR_TEXT_DEFAULT),
    );
    lines.push(
        Line::from("Find a Verifiable Trust Community and choose who it will know you as.")
            .fg(COLOR_TEXT_DEFAULT),
    );
    lines.push(Line::from(""));
    lines.push(Line::from("Press  n  to join your first community.").fg(COLOR_ORANGE));
    lines
}

#[cfg(test)]
mod key_hint_tests {
    use super::*;
    use crate::state_handler::main_page::content::{CommunitySummary, DecisionSummary};
    use std::sync::Arc;
    use std::time::SystemTime;

    fn row(is_active: bool, is_inactive: bool, is_pending: bool) -> CommunitySummary {
        CommunitySummary {
            display_name: "acme".to_string(),
            post_quantum: false,
            pcs_zkp: false,
            status_label: String::new(),
            persona_label: String::new(),
            member_since: String::new(),
            favourite: false,
            is_active,
            is_inactive,
            is_pending,
            pending_unacknowledged: false,
            approved_awaiting_credential: false,
            credential_resend_note: None,
            credential_refused: None,
            submit_transport: None,
            archived: false,
            needs_attention: false,
            persona_did: String::new(),
            persona_agent_name: None,
            vtc_did: String::new(),
            vtc_agent_name: None,
            sub_context_id: String::new(),
            context_note: String::new(),
            has_own_context: false,
            request_id: String::new(),
            has_membership_credential: false,
            has_role_credential: false,
            role_names: Vec::new(),
            retired_credentials: Vec::new(),
            accent: None,
            decision: None,
        }
    }

    fn hints_for(community: CommunitySummary) -> String {
        key_hints(&CommunitiesState {
            items: Arc::from(vec![community]),
            selected_index: 0,
            ..CommunitiesState::default()
        })
    }

    /// The reported bug: the footer advertised `c` twice. It can never be
    /// ambiguous now, because the two meanings live on mutually exclusive row
    /// states and the footer follows the state.
    #[test]
    fn c_is_never_offered_twice() {
        for (active, inactive, pending) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let hints = hints_for(row(active, inactive, pending));
            assert_eq!(
                hints.matches(" c: ").count(),
                usize::from(active || pending),
                "`c` must appear at most once, and only where it does something: {hints}"
            );
        }
    }

    /// An Active row: capabilities, not cancel — and the leave/VMC pair that
    /// only Active accepts.
    #[test]
    fn an_active_row_offers_capabilities_and_leave() {
        let hints = hints_for(row(true, false, false));
        assert!(hints.contains("c: capabilities"), "{hints}");
        assert!(hints.contains("r: repos"), "{hints}");
        assert!(hints.contains("o: rooms"), "{hints}");
        assert!(hints.contains("e: elections"), "{hints}");
        assert!(hints.contains("l: leave"), "{hints}");
        assert!(hints.contains("m: issue VMC"), "{hints}");
        assert!(!hints.contains("c: cancel"), "{hints}");
        assert!(
            !hints.contains("x: archive") && !hints.contains("d: delete"),
            "archive/delete are inactive-only and would be silent no-ops here: {hints}"
        );
    }

    /// A Pending row: `c` is cancel, and capabilities is gone.
    #[test]
    fn a_pending_row_offers_cancel_not_capabilities() {
        let hints = hints_for(row(false, false, true));
        assert!(hints.contains("c: cancel"), "{hints}");
        assert!(!hints.contains("c: capabilities"), "{hints}");
        assert!(!hints.contains("r: repos"), "{hints}");
        assert!(!hints.contains("o: rooms"), "{hints}");
        assert!(!hints.contains("e: elections"), "{hints}");
        assert!(!hints.contains("l: leave"), "{hints}");
    }

    /// An Inactive row: archive/delete, and none of the Active-only keys.
    #[test]
    fn an_inactive_row_offers_archive_and_delete() {
        let hints = hints_for(row(false, true, false));
        assert!(
            hints.contains("x: archive") && hints.contains("d/Del: delete"),
            "{hints}"
        );
        assert!(!hints.contains(" c: "), "{hints}");
        assert!(!hints.contains("l: leave"), "{hints}");
    }

    /// `n` and `v` act on the panel rather than the selection, so they survive
    /// an empty list — where every selection-gated key must be absent.
    #[test]
    fn panel_level_keys_survive_an_empty_selection() {
        let hints = key_hints(&CommunitiesState::default());
        assert!(hints.contains("n: join"), "{hints}");
        assert!(hints.contains("v: show archived"), "{hints}");
        assert!(!hints.contains("Enter: "), "nothing is selected: {hints}");
        assert!(!hints.contains(" c: "), "nothing is selected: {hints}");
    }

    /// The archived toggle reflects the current state, as it did before.
    #[test]
    fn the_archived_hint_tracks_the_toggle() {
        let hints = key_hints(&CommunitiesState {
            show_archived: true,
            ..CommunitiesState::default()
        });
        assert!(hints.contains("v: hide archived"), "{hints}");
    }

    // ─── personhood ──────────────────────────────────────────────────────

    use crate::state_handler::main_page::content::PersonhoodChallengeView;
    use openvtc_core::config::account::PersonaId;

    fn challenge(expires_in_minutes: i64) -> PersonhoodChallengeView {
        PersonhoodChallengeView {
            vtc_did: "did:webvh:acme".to_string(),
            challenger: PersonhoodChallengeView::challenger_label(Some("Acme"), "did:webvh:acme"),
            persona: PersonaId(uuid::Uuid::nil()),
            challenge_id: uuid::Uuid::nil(),
            match_code: "5CY1-GZEE".to_string(),
            expires_at: affinidi_time::from_unix_seconds(
                affinidi_time::unix_seconds(SystemTime::now()) + expires_in_minutes * 60,
            )
            .unwrap(),
        }
    }

    /// Render with no binding answers in hand — every row reads
    /// "presents: unknown", which is the honest state before the agent has been
    /// asked and the one these tests are not about.
    fn render_for_test(state: &CommunitiesState) -> Vec<Line<'static>> {
        render(state, &std::collections::HashMap::new())
    }

    fn state_with(
        community: Option<CommunitySummary>,
        c: Option<PersonhoodChallengeView>,
    ) -> CommunitiesState {
        CommunitiesState {
            items: Arc::from(community.map(|x| vec![x]).unwrap_or_default()),
            selected_index: 0,
            personhood_challenge: c,
            ..CommunitiesState::default()
        }
    }

    /// `R` is offered where the key handler accepts it: an Active row, and a
    /// Pending row the community approved whose credential never arrived.
    #[test]
    fn renew_is_offered_on_an_approved_join_awaiting_its_credential() {
        let mut approved = row(false, false, true);
        approved.approved_awaiting_credential = true;
        let hints = hints_for(approved.clone());
        assert!(hints.contains("R: renew"), "{hints}");
        assert!(hints.contains("c: cancel"), "still cancellable: {hints}");

        let lines = render_for_test(&state_with(Some(approved), None));
        let text: String = lines
            .iter()
            .flat_map(|l| l.spans.iter().map(|s| s.content.to_string()))
            .collect();
        assert!(
            text.contains("approved — membership credential not received"),
            "{text}"
        );
        assert!(
            !text.contains("may not have been received"),
            "an approved join was received: {text}"
        );
    }

    /// A credential that arrived and was refused says so, with the reason —
    /// not "not received", which points at delivery when delivery worked.
    #[test]
    fn a_refused_credential_reads_as_refused_not_missing() {
        let mut approved = row(false, false, true);
        approved.approved_awaiting_credential = true;
        approved.credential_refused =
            Some("its revocation status could not be checked (could not reach x.example)".into());
        let lines = render_for_test(&state_with(Some(approved), None));
        let text: String = lines
            .iter()
            .flat_map(|l| l.spans.iter().map(|s| s.content.to_string()))
            .collect();
        assert!(text.contains("arrived but was refused"), "{text}");
        assert!(text.contains("could not reach x.example"), "{text}");
        assert!(!text.contains("not received"), "{text}");
    }

    /// `R` is Active-only otherwise, matching the key handler: a Pending join
    /// nobody approved, or an ended row, has no membership to renew.
    #[test]
    fn renew_is_offered_only_on_an_active_row() {
        assert!(hints_for(row(true, false, false)).contains("R: renew"));
        for hints in [
            hints_for(row(false, true, false)),
            hints_for(row(false, false, true)),
        ] {
            assert!(
                !hints.contains("R: renew"),
                "renewal needs an Active membership: {hints}"
            );
        }
    }

    /// `p` is Active-only, matching the key handler. Offering it on a Pending
    /// row would be a silent no-op — the defect this file's hint gating was
    /// written to remove.
    #[test]
    fn personhood_is_offered_only_on_an_active_row() {
        assert!(hints_for(row(true, false, false)).contains("p: personhood"));
        for (active, inactive, pending) in [(false, true, false), (false, false, true)] {
            let hints = hints_for(row(active, inactive, pending));
            assert!(
                !hints.contains("p: personhood"),
                "personhood needs an Active membership: {hints}"
            );
        }
    }

    /// `P` is gated on holding a live challenge, not on the row — exactly as
    /// the key handler gates it. Advertising it with nothing to answer would
    /// be the same class of dead key.
    #[test]
    fn assert_is_offered_only_while_a_live_challenge_is_held() {
        let active = row(true, false, false);

        assert!(
            !key_hints(&state_with(Some(active.clone()), None)).contains("P: assert"),
            "nothing to assert against"
        );
        assert!(
            key_hints(&state_with(Some(active.clone()), Some(challenge(5))))
                .contains("P: assert personhood"),
        );
        assert!(
            !key_hints(&state_with(Some(active), Some(challenge(-1)))).contains("P: assert"),
            "an expired challenge cannot be answered"
        );
    }

    /// The match code is what a member reads aloud, so it has to be on screen
    /// — and on its own line rather than buried in a sentence.
    #[test]
    fn a_live_challenge_shows_its_match_code() {
        let rendered: Vec<String> = render_for_test(&state_with(
            Some(row(true, false, false)),
            Some(challenge(5)),
        ))
        .iter()
        .map(|l| l.to_string())
        .collect();

        assert!(
            rendered.iter().any(|l| l.trim() == "5CY1-GZEE"),
            "the code must stand alone: {rendered:#?}"
        );
    }

    /// The panel names who sent the challenge (SEC-4254 / OVT-D01): a code
    /// confirmed against an unnamed challenger ties the ceremony to nobody.
    #[test]
    fn a_live_challenge_names_its_challenger() {
        let rendered: Vec<String> = render_for_test(&state_with(
            Some(row(true, false, false)),
            Some(challenge(5)),
        ))
        .iter()
        .map(|l| l.to_string())
        .collect();

        assert!(
            rendered
                .iter()
                .any(|l| l.contains("Personhood challenge from Acme (did:webvh:acme)")),
            "the challenger must be named: {rendered:#?}"
        );
    }

    /// An expired challenge says so rather than disappearing. A member who has
    /// just been read a code, looking at a panel that never mentions one,
    /// cannot tell "it lapsed" from "it never arrived".
    #[test]
    fn an_expired_challenge_says_so_rather_than_vanishing() {
        let rendered: Vec<String> = render_for_test(&state_with(
            Some(row(true, false, false)),
            Some(challenge(-1)),
        ))
        .iter()
        .map(|l| l.to_string())
        .collect();

        assert!(
            rendered.iter().any(|l| l.contains("expired")),
            "the lapse must be visible: {rendered:#?}"
        );
        assert!(
            !rendered.iter().any(|l| l.contains("5CY1-GZEE")),
            "a dead code must not still read as answerable: {rendered:#?}"
        );
    }

    // ─── decision evidence (#240) ───────────────────────────────────────

    /// A rejected/removed row spells out why it ended: authority, reason and
    /// timestamp all reach the expanded detail block.
    #[test]
    fn a_terminal_row_shows_its_decision_evidence() {
        let rejected = CommunitySummary {
            decision: Some(DecisionSummary {
                code: Some("adminRemoved".to_string()),
                reason: "code of conduct".to_string(),
                decided_by: Some("did:key:z6MkAdmin".to_string()),
                decided_at: Some("2026-08-23 09:14 UTC".to_string()),
                disposition: Some("tombstone".to_string()),
            }),
            ..row(false, true, false)
        };
        let rendered = text(&render_for_test(&state_with(Some(rejected), None)));

        assert!(rendered.contains("Reason:"), "{rendered}");
        assert!(rendered.contains("code of conduct"), "{rendered}");
        assert!(rendered.contains("Decided by:"), "{rendered}");
        assert!(rendered.contains("did:key:z6MkAdmin"), "{rendered}");
        assert!(rendered.contains("2026-08-23 09:14 UTC"), "{rendered}");
        assert!(rendered.contains("tombstone"), "{rendered}");
    }

    /// When the community gave no reason, the row says so explicitly — the
    /// absence is the answer, not a missing line the reader has to notice.
    #[test]
    fn a_terminal_row_with_no_evidence_says_no_reason_given() {
        let rejected = CommunitySummary {
            decision: Some(DecisionSummary {
                code: None,
                reason: "no reason given".to_string(),
                decided_by: None,
                decided_at: None,
                disposition: None,
            }),
            ..row(false, true, false)
        };
        let rendered = text(&render_for_test(&state_with(Some(rejected), None)));

        assert!(rendered.contains("Reason:"), "{rendered}");
        assert!(rendered.contains("no reason given"), "{rendered}");
        // Nothing else was carried, so no authority/code/disposition rows appear.
        assert!(!rendered.contains("Decided by:"), "{rendered}");
        assert!(!rendered.contains("Code:"), "{rendered}");
    }

    // ─── community contexts ─────────────────────────────────────────────

    use crate::state_handler::main_page::content::{
        ContextDeletePhase, ContextDeleteView, DeviceAccessView, GrantListing,
    };
    use openvtc_core::community_access::DeviceGrant;
    use openvtc_core::config::community_context::ContextDeletionPreview;
    use vta_sdk::protocols::context_management::delete::DeleteContextPreviewResultBody;

    const CTX: &str = "openvtc/acme";

    fn own(is_inactive: bool) -> CommunitySummary {
        CommunitySummary {
            has_own_context: true,
            sub_context_id: CTX.to_string(),
            ..row(!is_inactive, is_inactive, false)
        }
    }

    fn grant(did: &str) -> DeviceGrant {
        DeviceGrant {
            did: did.to_string(),
            role: "application".to_string(),
            label: Some("laptop".to_string()),
            contexts: vec![CTX.to_string()],
            elsewhere: vec![],
            expires_at: None,
        }
    }

    fn text(lines: &[Line<'static>]) -> String {
        lines
            .iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Device access needs a community's own context, and only a finished
    /// membership's context can be deleted — the hints follow the keys.
    #[test]
    fn context_keys_are_offered_only_where_they_act() {
        let active = hints_for(own(false));
        assert!(active.contains("g: devices"), "{active}");
        assert!(!active.contains("D: delete context"), "{active}");

        let finished = hints_for(own(true));
        assert!(
            finished.contains("g: devices") && finished.contains("D: delete context"),
            "{finished}"
        );

        let top = hints_for(row(false, true, false));
        assert!(
            !top.contains("g: devices") && !top.contains("D: delete context"),
            "{top}"
        );
    }

    /// An unread context says so; "none" is only said once the VTA has answered.
    #[test]
    fn the_detail_says_whether_device_access_has_been_read() {
        let mut state = state_with(Some(own(false)), None);
        let unread = text(&render_for_test(&state));
        assert!(unread.contains("not read yet"), "{unread}");

        state.device_grants.insert(
            CTX.to_string(),
            GrantListing::Loaded(vec![grant("did:key:zLaptop")]),
        );
        let read = text(&render_for_test(&state));
        assert!(
            read.contains("did:key:zLaptop") && read.contains("application"),
            "{read}"
        );
    }

    /// A persona deleted with the context is named with its DID, with what that
    /// means, beside the membership record it takes along.
    #[test]
    fn a_deletion_that_takes_the_persona_says_so_plainly() {
        let mut state = state_with(Some(own(true)), None);
        let persona = PersonaId::new();
        state.context_delete = Some(ContextDeleteView {
            vtc_did: "did:webvh:acme".to_string(),
            persona,
            community: "Acme".to_string(),
            context_id: CTX.to_string(),
            takes_persona: Some(openvtc_core::config::community_context::PersonaTakenAlong {
                persona,
                did: "did:webvh:scid:host:kernel-me".to_string(),
                name: "Kernel me".to_string(),
            }),
            phase: ContextDeletePhase::Ready(ContextDeletionPreview::default()),
            typed: String::new(),
        });
        let shown = text(&render_for_test(&state));
        for item in [
            "Persona Kernel me",
            "did:webvh:scid:host:kernel-me",
            "can no longer be used anywhere",
            "stays published there",
            "finished membership of Acme",
            "Type DELETE",
        ] {
            assert!(shown.contains(item), "missing {item:?}:\n{shown}");
        }
    }

    #[test]
    fn a_deletion_shows_everything_the_vta_will_remove_and_what_to_type() {
        let mut state = state_with(Some(own(true)), None);
        state.context_delete = Some(ContextDeleteView {
            vtc_did: "did:webvh:acme".to_string(),
            persona: PersonaId::new(),
            community: "Acme".to_string(),
            context_id: CTX.to_string(),
            takes_persona: None,
            phase: ContextDeletePhase::Ready(ContextDeletionPreview {
                context_id: CTX.to_string(),
                contexts: vec![
                    DeleteContextPreviewResultBody {
                        id: CTX.to_string(),
                        keys: vec!["key-1".to_string()],
                        dids: vec!["did:webvh:scid:host:persona".to_string()],
                        acl_entries_removed: vec!["did:key:zLaptop".to_string()],
                        ..Default::default()
                    },
                    DeleteContextPreviewResultBody {
                        id: format!("{CTX}/ci"),
                        ..Default::default()
                    },
                ],
            }),
            typed: "DEL".to_string(),
        });
        let shown = text(&render_for_test(&state));
        for item in [
            "Acme",
            "key-1",
            "did:webvh:scid:host:persona",
            "did:key:zLaptop",
            "Sub-context openvtc/acme/ci",
            "Type DELETE",
            "> DEL",
        ] {
            assert!(shown.contains(item), "missing {item:?}:\n{shown}");
        }
    }

    #[test]
    fn device_access_names_the_role_and_what_a_finished_membership_allows() {
        let view = DeviceAccessView {
            community: "Acme".to_string(),
            context_id: CTX.to_string(),
            can_grant: true,
            selected: 0,
            form: None,
            confirm_revoke: false,
            busy: false,
            message: None,
        };
        let mut state = state_with(Some(own(false)), None);
        state.device_grants.insert(
            CTX.to_string(),
            GrantListing::Loaded(vec![grant("did:key:zLaptop")]),
        );
        state.device_access = Some(view.clone());
        let live = text(&render_for_test(&state));
        assert!(live.contains("application role"), "{live}");
        assert!(live.contains("did:key:zLaptop"), "{live}");
        assert!(
            live.contains("n: add a device") && live.contains("x/Del: revoke"),
            "{live}"
        );

        state.device_access = Some(DeviceAccessView {
            can_grant: false,
            ..view
        });
        let finished = text(&render_for_test(&state));
        assert!(!finished.contains("n: add a device"), "{finished}");
        assert!(finished.contains("membership is over"), "{finished}");
    }

    // ─── joins in progress ───────────────────────────────────────────────

    use crate::state_handler::main_page::content::JoiningSummary;

    fn joining(community: &str, ready: bool) -> JoiningSummary {
        JoiningSummary {
            application_id: format!("app-{community}"),
            community_name: community.to_string(),
            accent: None,
            persona_label: "Work".to_string(),
            standing: if ready {
                "1 of 1 statement — ready to join".to_string()
            } else {
                "0 of 1 statement — waiting for your vetters".to_string()
            },
            ready,
        }
    }

    /// The reported bug: an applicant part-way through vetting opened
    /// Communities to "You haven't joined any communities yet". With a join
    /// under way the panel says what is true — no membership yet, and the
    /// application — and lists it.
    #[test]
    fn a_join_in_progress_replaces_the_empty_state() {
        let state = CommunitiesState {
            joining: Arc::from(vec![joining("Acme", true)]),
            ..CommunitiesState::default()
        };
        let shown = text(&render_for_test(&state));
        assert!(!shown.contains("haven't joined"), "{shown}");
        assert!(
            shown.contains("Not a member of any community yet — you are applying to Acme"),
            "{shown}"
        );
        assert!(shown.contains("Joining"), "{shown}");
        assert!(
            shown.contains("▸ Acme  as Work"),
            "selected by default:\n{shown}"
        );
        assert!(
            shown.contains("1 of 1 statement — ready to join"),
            "{shown}"
        );
        assert!(shown.contains("Enter: open application"), "{shown}");
    }

    /// Several joins under way are counted in the header, not named one by one.
    #[test]
    fn several_joins_in_progress_are_counted() {
        let state = CommunitiesState {
            joining: Arc::from(vec![joining("Acme", false), joining("Globex", false)]),
            ..CommunitiesState::default()
        };
        let shown = text(&render_for_test(&state));
        assert!(
            shown.contains("you are applying to 2 communities"),
            "{shown}"
        );
        assert!(
            shown.contains("Acme") && shown.contains("Globex"),
            "{shown}"
        );
    }

    /// Nothing under way: the welcome is still the welcome.
    #[test]
    fn the_empty_state_is_kept_when_nothing_is_under_way() {
        let shown = text(&render_for_test(&CommunitiesState::default()));
        assert!(
            shown.contains("haven't joined any communities yet"),
            "{shown}"
        );
        assert!(!shown.contains("Joining"), "{shown}");
    }

    /// Memberships first, then the Joining section; a cursor on a joining row
    /// offers only what acts on it, never a membership key.
    #[test]
    fn joining_rows_follow_the_memberships_and_take_the_cursor() {
        let state = CommunitiesState {
            items: Arc::from(vec![row(true, false, false)]),
            joining: Arc::from(vec![joining("Globex", false)]),
            selected_index: 1,
            ..CommunitiesState::default()
        };
        let shown = text(&render_for_test(&state));
        assert!(shown.contains(" 1 community"), "{shown}");
        let membership = shown.find("as acme").or_else(|| shown.find("acme"));
        let section = shown.find("Joining").expect("section shown");
        assert!(membership.is_some_and(|m| m < section), "{shown}");
        assert!(shown.contains("▸ Globex  as Work"), "{shown}");

        let hints = key_hints(&state);
        assert!(hints.contains("Enter: open application"), "{hints}");
        assert!(!hints.contains("f: ★"), "{hints}");
        assert!(!hints.contains("l: leave"), "{hints}");
        assert!(hints.contains("n: join"), "{hints}");
    }
}

#[cfg(test)]
mod personhood_evidence_tests {
    use super::*;
    use crate::state_handler::main_page::content::{PersonhoodEvidenceView, WitnessChoice};

    fn text(view: &PersonhoodEvidenceView) -> String {
        let mut lines = Vec::new();
        render_personhood_evidence(&mut lines, view);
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

    /// The picker says what the community learns, shows each relationship's witness, other party,
    /// date and digest, and starts with nothing chosen.
    #[test]
    fn the_picker_says_what_is_disclosed_and_starts_empty() {
        let view = PersonhoodEvidenceView {
            choices: vec![WitnessChoice {
                session_id: "urn:uuid:1".into(),
                witness: "witness.example/@w".into(),
                counterparty: "Bob".into(),
                witnessed_at: "2026-10-15 10:00".into(),
                digest: "zQmDigest".into(),
            }],
            chosen: vec![false],
            ..PersonhoodEvidenceView::default()
        };
        let out = text(&view);
        assert!(
            out.contains("None is included unless you choose it"),
            "{out}"
        );
        assert!(out.contains("which witness attested it"), "{out}");
        assert!(out.contains("[ ] with Bob"), "{out}");
        assert!(
            out.contains("witness.example/@w") && out.contains("zQmDigest"),
            "{out}"
        );
        assert!(out.contains("0 chosen"), "{out}");

        let confirming = text(&PersonhoodEvidenceView {
            confirm_all: true,
            ..view
        });
        assert!(
            confirming.contains("for this assertion only"),
            "{confirming}"
        );
    }
}
