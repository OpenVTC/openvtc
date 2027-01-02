#[cfg(feature = "openpgp-card")]
use std::sync::Arc;

#[cfg(feature = "openpgp-card")]
use openpgp_card::{Card, state::Open};
use secrecy::SecretString;
#[cfg(feature = "openpgp-card")]
use tokio::sync::Mutex;

use crate::{
    state_handler::main_page::{MainPanel, menu::MainMenu},
    ui::pages::setup_flow::SetupFlow,
};

// ============================================================================
// Domain sub-enums
// ============================================================================

pub enum InboxAction {
    SelectTask(usize),
    OpenDetail(usize),
    AcceptRelationship {
        task_id: String,
        generate_r_did: bool,
    },
    RejectRelationship {
        task_id: String,
        reason: Option<String>,
    },
    AcceptVrc {
        task_id: String,
    },
    AcceptVrcRequest {
        task_id: String,
    },
    RejectVrcRequest {
        task_id: String,
        reason: Option<String>,
    },
    DismissTask {
        task_id: String,
    },
    ClearAll,
    /// Arm the confirmation for dismissing a single task (R25).
    ConfirmDismiss {
        task_id: String,
    },
    /// Arm the confirmation for clearing all tasks (R25).
    ConfirmClearAll,
    /// Arm the confirmation for rejecting an inbound request (#579): a
    /// rejection is sent to the peer, so it confirms like a removal does.
    /// `vrc` is a VRC request; otherwise a relationship request.
    ConfirmReject {
        task_id: String,
        vrc: bool,
    },
    /// Cancel a pending dismiss/clear-all confirmation (R25).
    CancelConfirm,
    Back,
}

/// Keys of the personhood witness-credential picker. Choosing and submitting go through here;
/// "include all" is two steps — [`Self::ArmIncludeAll`], then [`Self::ConfirmIncludeAll`] —
/// and the second does nothing unless the first armed it.
pub enum PersonhoodEvidenceAction {
    Up,
    Down,
    /// Choose or unchoose the credential under the cursor.
    Toggle,
    /// Ask to include every one — not yet included.
    ArmIncludeAll,
    /// Include every one, for this assertion only, and assert. Inert unless armed.
    ConfirmIncludeAll,
    /// Back out of "include all"; the choices stand.
    CancelIncludeAll,
    /// Close without asserting.
    Close,
}

pub enum RelationshipAction {
    Select(usize),
    OpenDetail(usize),
    StartNewRequest,
    SubmitRequest {
        did: String,
        alias: String,
        reason: Option<String>,
        generate_r_did: bool,
    },
    CancelNewRequest,
    Ping {
        remote_p_did: String,
    },
    Remove {
        remote_p_did: String,
    },
    /// Arm the confirmation for removing a relationship (R25).
    ConfirmRemove {
        remote_p_did: String,
    },
    /// Cancel a pending relationship-removal confirmation (R25).
    CancelRemove,
    Back,
    InputUpdate {
        field: usize,
        value: String,
    },
    ToggleRDid,
    /// Switch focus to a specific form field by index
    FocusField(usize),
    /// Begin editing the alias for a relationship
    StartEditAlias {
        index: usize,
        current_alias: String,
    },
    /// Update the alias input text during editing
    EditAliasUpdate(String),
    /// Submit the edited alias for a relationship
    EditAlias {
        remote_p_did: String,
        alias: String,
    },
    /// Cancel alias editing
    CancelEditAlias {
        index: usize,
    },
    /// Request a VRC from a relationship partner
    RequestVrc {
        remote_p_did: String,
    },
    /// Open the witness prompt for the relationship at `index`.
    StartWitness {
        index: usize,
    },
    /// Update the witness DID being typed.
    WitnessInputUpdate(String),
    /// Turn presenting the membership credential to this witness on or off, for this one
    /// witnessing.
    ToggleWitnessMembership,
    /// Close the witness prompt without witnessing.
    CancelWitness {
        index: usize,
    },
    /// Have the relationship witnessed by `witness` (a DID or an agent name), through the VTA.
    /// The membership credential is presented only when `share_membership` — the member chose
    /// it for this witnessing.
    Witness {
        remote_p_did: String,
        witness: String,
        share_membership: bool,
    },
}

pub enum CredentialAction {
    SwitchTab,
    Select(usize),
    OpenDetail(usize),
    Back,
    StartNewRequest,
    SelectRelationship(usize),
    SubmitRequest {
        relationship_p_did: String,
        reason: Option<String>,
    },
    CancelNewRequest,
    ReasonUpdate(String),
    Remove {
        vrc_id: String,
    },
    /// Arm the confirmation for removing a credential (R25).
    ConfirmRemove {
        vrc_id: String,
    },
    /// Cancel a pending credential-removal confirmation (R25).
    CancelRemove,
}

pub enum SettingsAction {
    Select(usize),
    StartEdit,
    FieldUpdate(String),
    FormFieldUpdate {
        field: usize,
        value: String,
    },
    FormTabSwitch,
    ProtectionOptionSelect(usize),
    ProtectionStartInput,
    ProtectionPassphraseLen(usize),
    ProtectionConfirmLen(usize),
    ProtectionTabSwitch(usize),
    PassphraseLen(usize),
    /// Length of the export form's confirmation field.
    ExportConfirmLen(usize),
    /// Why the open passphrase form was not submitted; shown in the form.
    FormProblem(String),
    SubmitEdit {
        value: String,
    },
    CancelEdit,
    // The passphrases below are `SecretString`s: they cross the action
    // channel, and a plain `String` would leave copies in freed heap.
    ExportConfig {
        path: String,
        passphrase: SecretString,
    },
    ImportConfig {
        path: String,
        passphrase: SecretString,
    },
    ChangeProtection,
    SetPassphrase {
        passphrase: SecretString,
    },
    RemovePassphrase,
    /// Reconnect messaging: Enter on the Settings mediator row, or `r` on
    /// Help / Status.
    ReconnectMediator,
    /// Open the wipe-profile confirmation dialog from the Settings menu.
    WipeProfileStart,
    /// Update the live "type WIPE to confirm" input on the wipe dialog.
    WipeProfileInput(String),
    /// Operator typed `WIPE` and pressed Enter — actually nuke the profile.
    WipeProfileConfirm,
    #[cfg(feature = "openpgp-card")]
    TokenManagement,
    #[cfg(feature = "openpgp-card")]
    TokenDetect,
    /// Open the factory-reset confirmation for the one connected card.
    #[cfg(feature = "openpgp-card")]
    TokenFactoryResetStart,
    /// Update the live "type RESET to confirm" input.
    #[cfg(feature = "openpgp-card")]
    TokenFactoryResetInput(String),
    /// Confirmed: erase the card named in the confirmation.
    #[cfg(feature = "openpgp-card")]
    TokenFactoryReset,
    #[cfg(feature = "openpgp-card")]
    TokenBack,
    /// Clipboard copy result message for display on the status panel.
    ClipboardCopied(crate::state_handler::main_page::status::Status),
    /// Open the theme picker.
    ThemeOpen,
    /// Highlight — and preview — the theme at this row.
    ThemeSelect(usize),
    /// Keep the highlighted theme.
    ThemeApply,
    /// Put back the theme in use before the picker opened.
    ThemeCancel,
    /// Copy the highlighted theme into the person's themes, to edit.
    ThemeCopy,
    /// Re-read the themes, picking up edits to theme files.
    ThemeReload,
}

/// Identity-pane actions — the holder's own personas, pool, profiles and bindings.
///
/// One sub-enum for a pane with five tabs, rather than five: every one of them
/// shares the pane's selection, its confirmation slot and its single load
/// domain, and splitting them would put that shared state behind four names.
pub enum PersonaAction {
    /// Move to the next / previous tab.
    TabNext,
    TabPrev,
    /// Move the selection within the active tab.
    Select(usize),
    /// Re-read the agent-served tabs.
    Refresh,
    /// Ask for the pool *with* values, or stop asking. A re-read either way —
    /// a listing fetched without values does not hold them, which is what makes
    /// this an opt-in rather than a blindfold.
    ToggleValues,
    /// Show the selected attribute's value unmasked, or stop showing it.
    ///
    /// One attribute, not a mode: a claim type carrying a mask style is shown
    /// reduced even in a listing that asked for values, and this lifts that for
    /// the row under the cursor only. Moving the selection puts it back.
    RevealValue(usize),

    // ── Attributes ───────────────────────────────────────────────────────
    /// Open the editor on a new attribute.
    AttributeNew,
    /// Open the editor on an existing one.
    AttributeEdit(usize),
    /// Arm its deletion.
    AttributeDeleteArm(usize),

    // ── Profiles ─────────────────────────────────────────────────────────
    /// Read one profile and show what it would present.
    ProfileOpen(usize),
    /// Close that view.
    ProfileClose,
    /// Move the cursor within the opened face's claims.
    ///
    /// Distinct from [`Select`](Self::Select) because the detail view is a mode
    /// of the profiles tab with a cursor of its own: `Select` moves the face
    /// list behind it, which still has to be where closing the detail lands.
    FaceClaimSelect(usize),
    /// Show the selected claim of the opened face unmasked, or stop showing it.
    ///
    /// The face-view counterpart to [`RevealValue`](Self::RevealValue), and one
    /// claim rather than a mode for the same reason.
    RevealFaceClaim(usize),
    ProfileNew,
    ProfileEdit(usize),
    ProfileDeleteArm(usize),
    /// Arm retiring the face: taken off every community, kept with its history.
    ProfileRetireArm(usize),
    /// Make a retired face (index into the retired list) wearable again.
    ProfileReinstate(usize),
    /// Show the retired faces instead of the active ones, or back.
    ToggleRetired,
    /// Show where the opened face is worn and what it has done, or hide it.
    FaceHistory,

    /// Open the picker: which world does this face belong to?
    ///
    /// On the Faces tab rather than the Worlds one, because the holder has to
    /// be able to see the face they are moving. A world's membership is
    /// therefore edited from exactly one place, which is what keeps the replace
    /// semantics of `persona/world/put` in one place too.
    FacePlaceOpen(usize),

    // ── Worlds ───────────────────────────────────────────────────────────
    WorldNew,
    WorldEdit(usize),
    WorldDeleteArm(usize),

    // ── Communities ──────────────────────────────────────────────────────
    /// Open the picker: what should this persona present here?
    BindOpen(usize),
    /// Arm "present nothing here".
    UnbindArm(usize),
    /// Open the form: make a face for this community and wear it here.
    ComposeOpen(usize),
    /// Show the faces made inside this community, to make a value reusable.
    LocalFacesOpen(usize),
    /// Ask whether to forget the earlier versions of the attribute at this row.
    AttributePurgeArm(usize),
    /// Show the formats the agent can produce, and what each discards.
    RenderersOpen,
    /// Show every persona this community has a binding record for.
    KnownHereOpen(usize),
    /// Show what people in this community have told the holder.
    PeopleOpen(usize),
    /// Read the contact under the cursor in full.
    ContactOpen,
    /// Start recording what someone told the holder.
    ContactNew,
    /// Ask whether to forget the contact under the cursor.
    ContactDeleteArm,
    /// Start making a face inside this community.
    LocalFaceNew,
    /// Ask whether to delete the face under the cursor, made here.
    LocalFaceDeleteArm,
    /// Wear the face under the cursor as the persona used here.
    LocalFaceWear,

    // ── The shared confirmation slot ─────────────────────────────────────
    ConfirmYes,
    ConfirmNo,

    // ── Whichever form or picker is open ─────────────────────────────────
    /// A key for the open form's focused field. Carried whole, like
    /// [`Action::CreatePersonaInput`], so text editing stays in `tui_input`
    /// rather than being re-implemented one `KeyCode` at a time.
    FormKey(crossterm::event::KeyEvent),
    /// Move between fields (`true` = forwards).
    FormField(bool),
    /// Cycle the value type, or move the entry cursor (`true` = forwards).
    FormCycle(bool),
    /// Tick or untick the entry under the cursor.
    FormToggleEntry,
    FormSubmit,
    FormCancel,
}

/// Vetting-page actions (`docs/design/vetting-process.md` §12).
///
/// Forms are driven generically — the focused field takes text, cycles through
/// choices, or ticks — so the page needs no variant per field.
pub enum VettingAction {
    /// Re-read the requirements of every community we vet for, and run the
    /// hidden-vetting schedule (enrol, drip). Run on a timer as well as by key.
    RefreshVetterSide,
    /// Open the highlighted application or desk request as a journey.
    OpenJourney,
    /// Open this application's journey on the Vetting page — from somewhere
    /// other than the Vetting page itself, such as the Communities panel's
    /// "Joining" section, where the selection is not the Vetting list's.
    OpenApplication(String),
    /// Close the journey, back to the list it was opened from.
    CloseJourney,
    /// Show the next tab.
    SwitchTab,
    /// Move one desk view along (`true` forward): requests → tickets → issued.
    SwitchDeskView(bool),
    /// Show the selected ticket's QR code with the whole panel to itself, for
    /// someone to scan off the screen.
    ShowTicket,
    /// Move the selection.
    Select(usize),
    /// Leave the open form.
    Back,
    /// Replace the focused text field's value.
    Input(String),
    /// Focus the next field.
    NextField,
    /// Focus the previous field.
    PrevField,
    /// Cycle the focused choice (`true` = forwards).
    Cycle(bool),
    /// Tick or untick the focused field.
    Toggle,
    /// Commit the open form.
    Submit,
    /// Show a status line (e.g. a clipboard result).
    Status(crate::state_handler::main_page::status::Status),
    /// Pasted text that is a `vetting-ticket:` link, for the request form.
    PasteTicket(String),
    // ── Applicant ────────────────────────────────────────────────────────
    StartApplication,
    ChooseFace,
    RequestVetter,
    RefreshRequirements,
    /// Move the selected application to the next way its community offers to be vetted — the
    /// other path of its criterion (PCS ZKP or named), then the next criterion. Only before it
    /// holds any evidence.
    SwitchVettingPath,
    ReviewCard,
    /// Open the vetter directory.
    FindVetters,
    /// Fetch the next (`true`) or previous directory page.
    DirectoryPage(bool),
    /// Ask the highlighted directory vetter: fill the request form.
    AskListedVetter,
    // ── Vetter ───────────────────────────────────────────────────────────
    NewTicket,
    DeleteTicket,
    OpenSession,
    StartAttest,
    ArmDecline,
    ArmWithdraw,
    /// Open the vetter profile form.
    EditProfile,
    /// Remove the highlighted event from the profile form.
    RemoveEvent,
    /// Ask a community to send our vetter credential again.
    AskResend,
    /// Ask a community to let us vet at one of its published events.
    AskEventMode,
    /// Open the hidden-vetting view: enrolment, tokens and the drip, per
    /// community that hides its vetters.
    OpenHiddenVetting,
    /// Run the hidden-vetting schedule now, from its view.
    DrawNow,
    /// Check again, from the top, the hidden-vetting key the community in view bound us to:
    /// ask it which key, and the VTA to restore it.
    CheckHiddenKey,
    /// Arm the confirmation for abandoning the highlighted application.
    ///
    /// Confirming is `Enter`, which the open mode already routes — the same
    /// shape as every other confirmation on this panel.
    ArmAbandon,
}

/// A membership's VTA context, from the communities panel: deleting a finished
/// membership's context, and giving devices access to a community's context.
///
/// The `*Start`/`*Open`/`*Confirm`/`*Submit`/`Refresh` variants read the config
/// and reach the VTA, so each loop services them; the rest only move the open
/// view's state and are handled by the shared nav reducer.
pub enum CommunityContextAction {
    // ── Delete a context ─────────────────────────────────────────────────
    /// Check whether the membership at this display index may have its
    /// context deleted, and if so ask the VTA what deleting it would remove.
    DeleteStart(usize),
    /// Replace the typed confirmation.
    DeleteInput(String),
    /// Delete, provided the typed confirmation matches.
    DeleteConfirm,
    /// Close the deletion without deleting.
    DeleteCancel,
    // ── Device access ────────────────────────────────────────────────────
    /// Open device access for the membership at this display index and read
    /// its context's grants.
    DevicesOpen(usize),
    /// Close device access.
    DevicesClose,
    /// Move the grant highlight.
    DevicesSelect(usize),
    /// Read the context's grants again.
    DevicesRefresh,
    /// Open the new-grant form.
    GrantStart,
    /// Focus a grant-form field (0 = DID, 1 = name, 2 = expiry).
    GrantField(usize),
    /// Replace a grant-form text field's value.
    GrantInput { field: usize, value: String },
    /// Choose the grant's expiry, by index into the offered expiries.
    GrantExpiry(usize),
    /// Close the new-grant form.
    GrantCancel,
    /// Grant the device in the form.
    GrantSubmit,
    /// Arm revocation of the highlighted grant.
    RevokeArm,
    /// Disarm it.
    RevokeCancel,
    /// Revoke the highlighted grant.
    RevokeConfirm,
}

/// The per-community Rooms panel (data rooms), opened from Communities with `o`.
///
/// `Open`, `Refresh` and `Accept` read the config and ask the community or the member's
/// VTA, so the runtime loop services them; `Back` and `Select` move the open view only.
#[derive(Debug, Clone, PartialEq)]
pub enum RoomsAction {
    /// Open the panel for the Active community at this display index, and read the
    /// community's record of its rooms and the VTA's custody.
    Open(usize),
    /// Read both again.
    Refresh,
    /// Accept the highlighted room's offer — or finish an acceptance begun elsewhere.
    Accept,
    /// Close the panel.
    Back,
    /// Move the highlight.
    Select(usize),
}

/// The per-community Elections panel, opened from Communities with `e`.
///
/// `Open`, `Refresh`, `Show`, `TakeTicket`, `Vote`, `Cast` and `Resend` read the config and
/// ask the community, the member's VTA or the ballot box, so the runtime loop services them;
/// the rest move the open view or edit the ballot only.
#[derive(Debug, Clone, PartialEq)]
pub enum ElectionsAction {
    /// Open the panel for the Active community at this display index, and read its elections.
    Open(usize),
    /// Read the list (or the open election) again.
    Refresh,
    /// Go back a screen; from the list, close the panel.
    Back,
    /// Move the list highlight.
    Select(usize),
    /// Open the highlighted election.
    Show,
    /// Read the election presenting the membership it is put to, as the member chose on the
    /// disclosure screen (VTI-VOT-015, VTI-VOT-016).
    Present,
    /// Take the open election's ticket, and nothing else.
    TakeTicket,
    /// Vote in the open election, or, with no ticket held, take it and stop.
    Vote,
    /// Ballot: move to another question.
    BallotQuestion(isize),
    /// Ballot: move to another option of the question.
    BallotOption(isize),
    /// Ballot: choose / unchoose, or rank / unrank, the focused option.
    BallotToggle,
    /// Ballot: raise or lower the focused option's score.
    BallotAdjust(i64),
    /// Ballot: a character typed into a text answer.
    BallotChar(char),
    /// Ballot: the focused text answer, as edited (cursor editing, paste).
    BallotText(String),
    /// Ballot: delete the last character of a text answer.
    BallotBackspace,
    /// Ballot: leave the focused (optional) question blank, or answer it again.
    BallotAbstain,
    /// Ballot: check it and show it for confirmation.
    Review,
    /// Confirmed: build the cast and send it.
    Cast,
    /// Send the same cast again, after its answer was lost.
    Resend,
}

/// The per-community Repos panel (git namespaces), opened from Communities
/// with `r`.
///
/// `Open`, `Refresh`, `Submit*`, `Confirm` and `Link*` read the config and
/// send a `git-ns/*` task, so the runtime loop services them; the rest move the
/// open view's state only and are handled by the shared nav reducer.
#[derive(Debug, Clone, PartialEq)]
pub enum ReposAction {
    /// Open the panel for the Active community at this display index and read
    /// what it governs (`git-ns/view`).
    Open(usize),
    /// Read the view again.
    Refresh,
    /// Close the current screen: a form, a repository, then the panel.
    Back,
    /// Move the highlight (repositories on the list, people on a repository).
    Select(usize),
    /// Open the highlighted repository.
    OpenRepo,
    // ── New repository ───────────────────────────────────────────────────
    /// Open the new-repository form.
    NewStart,
    /// Focus a form field (0 namespace, 1 name, 2 visibility, 3 description,
    /// 4 owners).
    NewField(usize),
    /// Replace a text field's value.
    NewInput { field: usize, value: String },
    /// Choose the namespace, by index into the ones the member may create in.
    NewNamespace(usize),
    /// Flip visibility.
    NewVisibility,
    /// Replace the owner query / pasted DID on the owner picker.
    NewOwnerQuery(String),
    /// Switch the owner picker between picking a known person and pasting a
    /// DID.
    NewOwnerToggleExternal,
    /// Highlight an owner-picker candidate.
    NewOwnerPick(usize),
    /// Add the highlighted candidate, or the pasted DID, to `owners`.
    NewOwnerAdd,
    /// Drop the last-added owner (backspace on an empty query).
    NewOwnerRemoveLast,
    /// Send `git-ns/repo/create`: sends at once for the requester alone,
    /// arms the confirmation once `owners` names anyone.
    NewSubmit,
    // ── Add a person ─────────────────────────────────────────────────────
    /// Open the add-person form on the open repository.
    AddStart,
    /// Focus a form field (0 person, 1 right, 2 expiry, 3 reason).
    AddField(usize),
    /// Replace the person query / pasted DID, or the reason.
    AddInput { field: usize, value: String },
    /// Switch between picking a known person and pasting a DID.
    AddToggleExternal,
    /// Highlight a picker candidate.
    AddPick(usize),
    /// Choose the right, by index into the repository rights.
    AddRight(usize),
    /// Choose the expiry, by index into the offered expiries.
    AddExpiry(usize),
    /// Grant: sends at once for a `normal` right, arms the confirmation for an
    /// elevated one.
    AddSubmit,
    // ── Revoke / transfer / archive ─────────────────────────────────────
    /// Arm revocation of the highlighted person's right.
    RevokeArm,
    /// Arm transfer of the member's ownership to the highlighted person.
    TransferArm,
    /// Arm archiving the open repository.
    ArchiveArm,
    // ── Drift ────────────────────────────────────────────────────────────
    /// Arm a revert of the highlighted drift item: the bridge makes the forge
    /// match the community's rights again (`git-ns/drift/resolve`, revert).
    DriftRevertArm,
    /// Arm adopting the highlighted drift item: the forge-side role is
    /// recorded as a right (`git-ns/drift/resolve`, adopt).
    DriftAdoptArm,
    /// Send the armed change.
    Confirm,
    /// Disarm it.
    Cancel,
    // ── Forge account ────────────────────────────────────────────────────
    /// Begin linking an account on the first forge a bridge serves
    /// (`git-ns/account/link`).
    LinkStart,
    /// Stop showing the link attempt.
    LinkDismiss,
    // ── This machine: checkouts and signing ─────────────────────────────
    /// A local action — a checkout or did-git-sign — rather than a `git-ns`
    /// task ([`WorkspaceAction`]).
    Workspace(WorkspaceAction),
}

/// The Repos panel's local actions: cloning a repository, making a checkout
/// sign as the community's persona, and did-git-sign's identity for it.
///
/// `Clone`, `Sign`, `Unsign`, `SetUp`, `Confirm`, `SettingsSubmit`,
/// `UseSubmit`, `AccountStart`, `AccountSubmit` and `Fork` run git, gh, did-git-sign or
/// the VTA, so the runtime loop services them; the rest move the view's state
/// only.
#[derive(Debug, Clone, PartialEq)]
pub enum WorkspaceAction {
    /// Clone the highlighted (or open) repository into the workspace, then
    /// make it sign as this persona.
    Clone,
    /// Make the highlighted (or open) checkout sign as this persona, setting
    /// did-git-sign up first if it is not.
    Sign,
    /// Stop that checkout signing with did-git-sign.
    Unsign,
    /// Set did-git-sign up for this persona, or repair it (credential, hook).
    SetUp,
    /// Arm removing this persona's identity from did-git-sign.
    RemoveArm,
    /// Do the armed change.
    Confirm,
    /// Disarm it, or close an open form.
    Cancel,
    /// Open the workspace settings form.
    SettingsStart,
    /// Replace the workspace root being typed.
    SettingsInput(String),
    /// Flip the clone protocol.
    SettingsProtocol,
    /// Save the workspace settings.
    SettingsSubmit,
    /// Open the form for using an existing checkout of the highlighted (or
    /// open) repository.
    UseStart,
    /// Replace the path being typed.
    UseInput(String),
    /// Use that path, once it proves to be a checkout of the repository.
    UseSubmit,
    /// Look for forge accounts (gh, `~/.ssh`), then open the picker for the
    /// highlighted (or open) repository.
    AccountStart,
    /// Highlight a row of the picker.
    AccountPick(usize),
    /// Switch the picker between this repository and the whole forge.
    AccountScope,
    /// Switch whether a gh account also sets the commit author.
    AccountAuthor,
    /// Fork the repository to the chosen gh account (which cannot push to
    /// it) and point the checkout's pushes at the fork.
    Fork,
    /// Point the highlighted (or open) checkout's `origin` and `fork`
    /// remotes at their SSH URLs, for a checkout that cannot push over HTTPS.
    RemotesToSsh,
    /// Replace the key path being typed.
    AccountInput(String),
    /// Store the choice and apply it to the checkouts it covers.
    AccountSubmit,
    /// The UI copied something; say so in the panel.
    Copied(String),
}

// ============================================================================
// Top-level Action enum
// ============================================================================

pub enum Action {
    Exit,

    /// Make MainMenu active
    /// This is used from the setup flow to switch back to the main menu
    ActivateMainMenu,

    /// A main menu item has been selected
    MainMenuSelected(MainMenu),

    /// Active Panel switched to
    MainPanelSwitch(MainPanel),

    // Domain actions (grouped into sub-enums)
    Inbox(InboxAction),
    Relationship(RelationshipAction),
    Credential(CredentialAction),
    Settings(SettingsAction),
    /// Identity pane (personas / pool / profiles / bindings).
    Persona(PersonaAction),
    /// Vetting page (applications / desk / tickets / issued statements).
    Vetting(VettingAction),
    /// Communities panel: a membership's VTA context (deletion, device access).
    CommunityContext(CommunityContextAction),
    /// Communities panel: a community's git repositories (git namespaces).
    Repos(ReposAction),
    /// Communities panel: a community's data rooms.
    Rooms(RoomsAction),
    /// Communities panel: a community's elections.
    Elections(ElectionsAction),

    /// Dismiss the startup loading screen (Enter, once loading has completed) and
    /// reveal the main page. Phase-2 connections are already running in the
    /// background by this point.
    DismissLoading,

    // ************************************************************************
    // JOIN flow (R-A-5 Stage 4 — State-B "join a community")
    /// Open the join flow (pressing `j` on the Communities panel). Handled in
    /// both the degraded loop (State-A first join) and the runtime select loop.
    StartJoin,

    /// Open the join flow for a community already chosen elsewhere — `j` on a
    /// vetting application, which is the join that application was made for.
    /// Skips the DID entry page: the community is the one the application
    /// names, not one to be found and retyped.
    StartJoinFor(String),

    /// Submit the entered community VTC DID. With existing personas this opens
    /// the identity-choice page (R-B-3); with none it kicks off the mint+join
    /// sequence directly.
    JoinSubmitVtc(String),

    /// Move the identity-choice highlight to this row (reuse option, or the
    /// trailing "mint new" row).
    JoinIdentitySelect(usize),

    /// Cycle how a persona minted for this join is presented: the account's
    /// preference, then did:webvh, then did:scid (VTI-VTA-036).
    JoinNewPersonaMethodCycle,

    /// Commit the highlighted identity choice: "mint new" launches the sequence;
    /// a reuse option arms the cross-community linkage warning (R-B-3 / D1).
    JoinIdentityChoose,

    /// Confirm reusing the highlighted persona (after the linkage warning) and
    /// launch the join sequence with it.
    JoinReuseConfirm,

    /// Dismiss the reuse linkage warning without choosing.
    JoinReuseCancel,

    /// Move the invitation-choice highlight: `0` = use the invitation, `1` =
    /// join without it.
    JoinInvitationSelect(usize),

    /// Commit the highlighted invitation choice and proceed to identity
    /// selection (or mint).
    JoinInvitationChoose,

    /// Move the context-choice highlight to this row.
    JoinContextSelect(usize),

    /// Replace the name typed for a new sub-context.
    JoinContextSlug(String),

    /// Commit the highlighted context and launch the join in it.
    JoinContextChoose,

    /// Answers page: highlight this face.
    JoinAnswersSelect(usize),

    /// Answers page: answer with the highlighted face, as shown, and go on.
    JoinAnswersChoose,

    /// Registry page: tick or untick "publish my membership in this
    /// community's trust registry".
    JoinRegistryToggle,

    /// Registry page: answer with the box as it stands, and go on.
    JoinRegistryConfirm,

    /// Wallet page: open a wallet session for the community's criterion.
    JoinWalletStart,

    /// Wallet page: go on without the wallet's credential.
    JoinWalletSkip,

    /// Vetting page: take the highlighted way in. A route the page drew as
    /// blocked answers with why instead.
    JoinVettingTake,
    /// Vetting page: start the application to the community (or continue the
    /// one under way) and go to it on the Vetting page.
    JoinVettingApply,
    /// Vetting page: join now — presenting the application's statements when
    /// it meets the requirements, otherwise without them, which the community
    /// refers to its moderators.
    JoinVettingJoin,
    /// Vetting page: ask the community for its requirements again.
    JoinVettingAskAgain,
    /// Vetting page: move the highlight down the rows (`true` = next). Every
    /// row is a complete choice — way in and persona — so there is nothing to
    /// cycle within one.
    JoinVettingRow(bool),

    /// Issue this Active membership's reciprocal VMC (member → community) and
    /// send it to the community's VTC over DIDComm (`members/vmc/1.0`). Indexed
    /// into the Communities display list.
    IssueMemberVmc(usize),
    /// Ask the community at display index `usize` for a personhood challenge
    /// (`members/personhood/challenge/0.1`). The reply arrives asynchronously
    /// and lands as the panel's live challenge.
    RequestPersonhoodChallenge(usize),
    /// Answer the live personhood challenge (`members/personhood/assert/0.2`).
    ///
    /// Takes no index: the challenge already names the membership it belongs
    /// to, and answering it against whichever row happens to be highlighted is
    /// exactly the confusion the stored `vtc_did` exists to prevent.
    ///
    /// `witnessed` is the witness credentials to present, by session id, exactly as the member
    /// chose them. `None` asks first: when the persona holds any, the picker opens with none
    /// chosen; when it holds none, the assertion goes with none.
    AssertPersonhood {
        witnessed: Option<Vec<String>>,
    },
    /// The witness-credential picker of a personhood assertion.
    PersonhoodEvidence(PersonhoodEvidenceAction),
    /// Ask the community at display index `usize` to renew this Active
    /// membership (`vtc/members/renew/0.1`): re-issue its membership credential
    /// and role credential. The reply arrives asynchronously; when it verifies,
    /// the new credentials replace the old (clearing any pre-v1 notice) and a
    /// fresh acknowledgement is sent back.
    RenewMembership(usize),
    /// Open the capabilities view for the community at display index `usize`
    /// and fire the `governance/capability/list` query.
    CapabilitiesOpen(usize),
    /// Re-fire the list query for the open capabilities view.
    CapabilitiesRefresh,
    /// Close the capabilities view (back to the Communities list).
    CapabilitiesClose,
    /// Move the capabilities selection up / down.
    CapabilitiesUp,
    CapabilitiesDown,
    /// Toggle the manifest detail view for the selected capability.
    CapabilitiesDetail,
    /// Arm enable/disable confirmation for the selected capability.
    CapabilitiesToggleArm,
    /// Cancel an armed enable/disable confirmation.
    CapabilitiesToggleCancel,
    /// Commit the armed enable/disable (signs and sends the governance write).
    CapabilitiesToggleCommit,

    /// Cancel the join flow and return to the main page.
    JoinCancel,

    /// Pasted text on the join entry page that looks like an invitation
    /// credential (VIC) JSON — validated + stashed into the join flow.
    JoinPasteVic(String),

    /// The OS clipboard could not be read on the join entry page; the string
    /// is why.
    ///
    /// Not a paste. `[Ctrl+V]` reads the clipboard where the input lives and
    /// applies the text itself, so only the *failure* needs the loop — which
    /// is the whole point: a key that handed its text to a VIC loader whatever
    /// it was would answer a pasted DID with "not valid JSON".
    ///
    /// Reading the clipboard is arboard-only and so fails over SSH, where the
    /// terminal's own bracketed paste still works; the message says that.
    JoinClipboardFailed(String),

    /// Clear the loaded invitation credential on the join entry page so the
    /// join proceeds without a VIC (explicit "ignore it" choice).
    JoinClearVic,

    /// Move the Communities-list selection to this index.
    CommunitySelect(usize),

    /// Move the TSP Relationships cursor to this row.
    TspSelect(usize),

    /// Make the Active community at this index the working context (D10 / R-C-6):
    /// the community-scoped main page (relationships/inbox/VRCs/identity) switches
    /// to its persona. No-op for a non-Active (read-only) community.
    SetActiveCommunity(usize),

    /// Arm a removal confirmation for the community at this index (the panel
    /// prompts for y/n before anything is deleted).
    CommunityConfirmDelete(usize),

    /// Dismiss a pending removal confirmation without deleting.
    CommunityCancelDelete,

    /// Remove the community at this index in the Communities list (withdraws a
    /// live/pending membership, then deletes the record). Only sent after the
    /// user confirms.
    DeleteCommunity(usize),

    /// Toggle the favourite (★) flag on the community at this Communities-list
    /// display index (R-C-4). Favourites sort to the top and the flag persists.
    ToggleFavourite(usize),

    /// Acknowledge a terminal-outcome community (Rejected / Removed / Expired) at
    /// this display index, clearing its actions-required badge (R-S-2).
    AcknowledgeCommunity(usize),

    /// Arm a leave confirmation for the Active community at this index (the panel
    /// prompts y/n before sending the self-removal).
    CommunityConfirmLeave(usize),

    /// Dismiss a pending leave confirmation without leaving.
    CommunityCancelLeave,

    /// Leave the Active community at this index: send `MEMBER_SELF_REMOVE`, then
    /// set it `Left` and deregister its session (R-L-1 / R-S-3). Only sent after
    /// the user confirms.
    LeaveCommunity(usize),

    /// Arm a cancel confirmation for the Pending join at this index (the panel
    /// prompts y/n before withdrawing).
    CommunityConfirmWithdraw(usize),

    /// Dismiss a pending cancel confirmation without withdrawing.
    CommunityCancelWithdraw,

    /// Arm the confirmation for a message to a community (issue VMC, renew).
    CommunityConfirmSend(crate::state_handler::main_page::content::CommunitySend),

    /// Dismiss a pending send confirmation without sending.
    CommunityCancelSend,

    /// Cancel the Pending join at this index: best-effort notify the VTC, then
    /// set it `Withdrawn` and deregister its session so it can be deleted or
    /// re-joined. Only sent after the user confirms.
    WithdrawJoin(usize),

    /// Archive the inactive community at this index (hide from the default list,
    /// retain the record) (R-C-8).
    ArchiveCommunity(usize),

    /// Toggle whether archived communities are shown in the Communities list, so
    /// archived records stay discoverable (R-C-8).
    ToggleShowArchived,

    /// Every text edit sent before this one has been handled: the loop copies
    /// the number to `MainPageState::text_mark`.
    TextMark(u64),

    /// Open the quick community switcher overlay (R-C-7): a Ctrl+K popup listing
    /// the Active communities, reachable from anywhere on the main page.
    OpenCommunitySwitcher,

    /// Move the switcher overlay's highlighted entry to this index.
    CommunitySwitcherMove(usize),

    /// Switch the working context to the switcher's highlighted Active community
    /// and close the overlay (R-C-6 / R-C-7).
    CommunitySwitcherSelect,

    /// Dismiss the switcher overlay without changing the working community.
    CloseCommunitySwitcher,

    /// Move the Context-Identities (VTA DID manager) selection to this index.
    DidSelect(usize),

    /// Arm a removal confirmation for the context DID at this index.
    DidConfirmDelete(usize),

    /// Dismiss a pending DID removal confirmation without deleting.
    DidCancelDelete,

    /// Delete the orphan context DID at this index — removes it at the VTA and
    /// locally. Only sent after the user confirms; guarded to unbound personas.
    DeleteDid(usize),

    /// Open the "create a new persona DID" overlay (label-entry phase).
    /// Reachable from the top-level menu and the VTA panel.
    StartCreatePersona,

    /// Forward a key event to the create-persona label input (editing keys only;
    /// Enter/Esc are handled by the panel, not forwarded here).
    CreatePersonaInput(crossterm::event::KeyEvent),

    /// Advance the overlay. From the label phase: check the label and ask where
    /// the DID should live on the host. From the path phase: check the path and
    /// offer the contexts the persona can be minted into. From the context
    /// phase: make sure the persona's own sub-context exists, mint its keys and
    /// DID in it, then show + copy the new DID.
    CreatePersonaSubmit,

    /// Choose whether the hosting server names the persona's DID path or the
    /// operator does (path phase).
    CreatePersonaPathChoice(crate::state_handler::main_page::content::PersonaPathChoice),

    /// Cycle how the new persona is presented: the account's preference, then
    /// did:webvh, then did:scid (path phase).
    CreatePersonaMethodCycle,

    /// Forward a key event to the create-persona custom-path input. Sent only
    /// while the custom row is chosen; Enter/Esc are handled by the panel.
    CreatePersonaPathInput(crossterm::event::KeyEvent),

    /// Step back one phase: path → label.
    CreatePersonaBack,

    /// Copy the minted persona DID to the clipboard again (Done phase).
    CreatePersonaCopy,

    /// Close the create-persona overlay.
    CreatePersonaClose,

    // ── Agent-name manager (VTA panel, per persona) ─────────────────────────
    /// Open the "manage agent names" overlay for the persona at the given index
    /// in the VTA panel's context-identity list, and load its registry.
    StartAgentNameManager(usize),

    /// Forward a key event to the new-name input (editing keys only; Enter/Esc
    /// and row actions are handled by the panel).
    AgentNameManagerInput(crossterm::event::KeyEvent),

    /// Move the selected row up (`false`) or down (`true`).
    AgentNameManagerSelect(bool),

    /// Claim the name in the input (`set`), then refresh the registry.
    AgentNameManagerClaim,

    /// Park (`disable`) or resume (`enable`) the selected name, then refresh.
    AgentNameManagerToggle,

    /// Arm the remove confirmation for the selected name (destructive).
    AgentNameManagerConfirmRemove,

    /// Cancel a pending remove confirmation.
    AgentNameManagerCancelRemove,

    /// Remove (release) the selected name, then refresh. Sent only after the
    /// confirmation is armed and the operator presses `y`/Enter.
    AgentNameManagerRemove,

    /// Close the agent-name manager overlay.
    AgentNameManagerClose,

    // ── VIC manager (VTA panel, Invitation Credentials list) ────────────────
    /// (Re)load the VIC list from the vault (async). Sent when the operator
    /// focuses the VIC list so the panel is populated without polling.
    VicRefresh,
    /// Move the VIC-list selection to this index.
    VicSelect(usize),
    /// Toggle whether archived + soft-deleted VICs are listed (`i`); triggers a
    /// re-query.
    VicToggleInactive,
    /// Archive the selected VIC (async).
    VicArchive(usize),
    /// Unarchive the selected (archived) VIC (async).
    VicUnarchive(usize),
    /// Restore the selected (soft-deleted) VIC (async).
    VicRestore(usize),
    /// Arm the soft-delete confirmation for the VIC at this index.
    VicConfirmDelete(usize),
    /// Dismiss the soft-delete confirmation.
    VicCancelDelete,
    /// Soft-delete the VIC at this index (async; after confirm).
    DeleteVic(usize),
    /// Arm the irreversible-purge confirmation for the VIC at this index.
    VicConfirmPurge(usize),
    /// Dismiss the purge confirmation.
    VicCancelPurge,
    /// Irreversibly purge the VIC at this index (async; after confirm).
    PurgeVic(usize),

    /// Open the "import an invitation credential" overlay (paste phase).
    StartAddVic,
    /// Forward a key event to the add-VIC paste input (editing keys only).
    AddVicInput(crossterm::event::KeyEvent),
    /// Set the add-VIC paste input to this text (bracketed-paste path).
    AddVicPaste(String),
    /// Validate + store the pasted VIC (async). Sent from the overlay's input phase.
    AddVicSubmit,
    /// Close the add-VIC overlay.
    AddVicClose,

    // ************************************************************************
    // SETUP Pages
    /// Import existing Config
    /// Filename, config_unlock_passphrase, new_unlock_passphrase
    ImportConfig(String, SecretString, SecretString),

    /// The unlock code chosen in the setup wizard, already checked against
    /// the minimum length. The handler derives the key on the blocking pool,
    /// records it as the protection, and creates the account.
    SetUnlockCode(SecretString),

    // ************************************************************************
    // Moving the embedded VTA to a hosted one
    VtaMove(crate::state_handler::vta_move_actions::VtaMoveAction),

    // ************************************************************************
    // Quick start (a VTA run inside OpenVTC)
    /// Ask the hosting service at this URL what it offers.
    QuickStartDiscoverHost(String),
    /// Set the embedded VTA up and register its DID with the chosen host.
    QuickStartProvision(Box<QuickStartRequest>),

    // ************************************************************************
    // VTA Actions
    /// Submit the VTA DID. Triggers URL resolution + ephemeral setup-key mint
    /// for the new online provisioning flow.
    VtaSubmitDid(String),

    /// Operator finished the PNM ACL grant — kick off
    /// `provision_client::run_connection_test` to bootstrap. Carries the
    /// context id the operator typed on the AclInstructions screen so it
    /// matches what they ran `pnm contexts create --id …` with, and the
    /// transport they picked there — `None` lets the runner choose.
    VtaStartProvision {
        context_id: String,
        transport: Option<vta_sdk::provision_client::Protocol>,
    },
    /// Work out what recovering the chosen Trust Context would restore.
    ///
    /// Read-only: builds a plan and the account it would produce, and shows
    /// them. Nothing is written until the operator confirms (D5).
    RecoverPlanContext,

    // ************************************************************************
    // PGP Hardware token Specific Actions
    /// Fetches PGP Hardware Tokens that are connected
    #[cfg(feature = "openpgp-card")]
    GetTokens,

    /// Set the Admin PIN Code for the Hardware Token
    /// Token ID, Admin PIN
    #[cfg(feature = "openpgp-card")]
    SetAdminPin(String, SecretString),

    /// Set the Touch Policy
    #[cfg(feature = "openpgp-card")]
    SetTouchPolicy(Option<Arc<Mutex<Card<Open>>>>),

    /// Set the Cardholdername
    #[cfg(feature = "openpgp-card")]
    SetTokenName(Option<Arc<Mutex<Card<Open>>>>, String),

    /// Factory Reset Hardware Token
    #[cfg(feature = "openpgp-card")]
    FactoryReset(Option<Arc<Mutex<Card<Open>>>>),

    /// Write Keys
    #[cfg(feature = "openpgp-card")]
    TokenWriteKeys(Option<Arc<Mutex<Card<Open>>>>),

    /// Final setup step completed, sends the whole setup flow
    SetupCompleted(Box<SetupFlow>),
}

/// What [`Action::QuickStartProvision`] carries: everything the quick start
/// asked for. `Debug` is written by hand — the invite is a bearer credential.
#[derive(Clone)]
pub struct QuickStartRequest {
    /// The domain on the hosting service.
    pub domain: String,
    /// The path prefix the host requires, if any.
    pub prefix: Option<String>,
    /// The VTA's name — the last path segment of its DID.
    pub name: String,
    pub invite_token: secrecy::SecretString,
    pub claim_code: secrecy::SecretString,
    /// The mediator peers reach the VTA through.
    pub mediator_did: Option<String>,
}

impl std::fmt::Debug for QuickStartRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickStartRequest")
            .field("domain", &self.domain)
            .field("prefix", &self.prefix)
            .field("name", &self.name)
            .field("mediator_did", &self.mediator_did)
            .finish_non_exhaustive()
    }
}
