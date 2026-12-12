//! The Firmware tab: what the node runs, and a way to install a signed update.
//!
//! The one router tab the TUI has no equivalent of — a terminal operator uses
//! `wayfinderctl firmware push` — and the one that *acts*, which is why it sits
//! last. Two panels, in the order somebody arrives asking about them.
//!
//! # Running firmware is fetched, not polled
//!
//! An image's state changes when somebody installs one and when the node
//! resets, not once a second. So the panel rides a `Resource` the tab
//! refetches after its own pushes and on a Refresh button, as
//! [`crate::components::provider::accounts`] does for its roster, rather than
//! the dashboard's snapshot poll.
//!
//! # Installing is driven from here, a step at a time
//!
//! The browser takes two files — the manifest `wayfinderctl firmware sign`
//! wrote and the raw image it was signed over — and walks the push through
//! `firmware_stage`, `firmware_step` until the node holds every byte, and
//! `firmware_finish`. Why it is not one call is in [`crate::firmware`]: a
//! single long request would hold the node connection's lock and freeze every
//! other tab for the duration.
//!
//! A failure is retryable as it stands: the same two files are still chosen,
//! and staging them again resumes from whatever the node holds.
//!
//! # The form survives the poll
//!
//! Every signal the install form holds is created in [`Firmware`] or
//! [`InstallPanel`]'s own body and never inside a `move ||` over the snapshot,
//! so the once-a-second poll cannot rebuild it and wipe the chosen files.

use leptos::prelude::*;

use crate::api::firmware_finish;
use crate::api::firmware_stage;
use crate::api::firmware_status;
use crate::api::firmware_step;
use crate::components::dashboard::use_dashboard;
use crate::components::provider::confirmation;
use crate::components::widgets::Empty;
use crate::components::widgets::Field;
use crate::components::widgets::Panel;
use crate::components::widgets::Pending;
use crate::filepicker::read_chosen_bytes;
use crate::firmware::FirmwareStatusView;
use crate::format;

/// Render the Firmware tab.
#[component]
pub fn Firmware() -> impl IntoView {
    let status = Resource::new(|| (), |()| async move { firmware_status().await });
    let refresh = Callback::new(move |()| status.refetch());

    // Whether this node can be updated this way at all, mirrored out of the
    // resource into a plain signal for the same reason the dashboard mirrors
    // its viewer: the install form must not be built (or torn down) inside the
    // `Suspense` below, whose closure re-runs on every refetch and would wipe
    // the files somebody had chosen. `None` until the first answer, which
    // leaves the form drawn — the node refuses an unsupported push in words,
    // and a form that flashed away on load would be worse.
    let supported = RwSignal::new(None::<bool>);
    Effect::new(move |_| {
        if let Some(Ok(view)) = status.get() {
            supported.set(Some(view != FirmwareStatusView::Unsupported));
        }
    });

    view! {
        <div class="wf-stack">
            <Suspense fallback=|| {
                view! {
                    <Panel title="Running firmware">
                        <Empty message="Reading the node's firmware…" />
                    </Panel>
                }
            }>
                {move || {
                    status
                        .get()
                        .map(|result| match result {
                            Ok(view) => {
                                view! { <StatusPanel status=view on_refresh=refresh /> }.into_any()
                            }
                            Err(e) => {
                                view! {
                                    <Panel title="Running firmware">
                                        <Empty message=format!(
                                            "The node's firmware could not be read: {e}",
                                        ) />
                                        <RefreshButton on_refresh=refresh />
                                    </Panel>
                                }
                                    .into_any()
                            }
                        })
                }}
            </Suspense>
            <Show when=move || supported.get() != Some(false)>
                <InstallPanel on_done=refresh />
            </Show>
        </div>
    }
}

/// The Refresh button both the status and its error state carry.
#[component]
fn RefreshButton(
    /// Refetch the node's firmware status.
    on_refresh: Callback<()>,
) -> impl IntoView {
    view! {
        <p class="wf-note">
            <button class="wf-button" on:click=move |_| on_refresh.run(())>
                "Refresh"
            </button>
        </p>
    }
}

/// What the node runs, and where an update stands.
///
/// A pure function of the status it is given, so each state — a host, a
/// confirmed build, a build on probation — renders from a seeded value.
#[component]
pub fn StatusPanel(
    /// What the node reported.
    status: FirmwareStatusView,
    /// Refetch the status. Absent where a panel is drawn without a source to
    /// refetch from.
    #[prop(optional)]
    on_refresh: Option<Callback<()>>,
) -> impl IntoView {
    let body = match status {
        FirmwareStatusView::Unsupported => view! {
            <Empty message="This node cannot be updated over the management API. It has no firmware slot: a host node updates through its package or Nix, not from here." />
        }
        .into_any(),
        FirmwareStatusView::Status(status) => {
            let running = status.running.unwrap_or_default();
            let state = status.image_state;
            let probation = state == 2;
            let staged = status.staged.as_ref().map(|manifest| {
                let build = manifest.build.clone().unwrap_or_default();
                (
                    format::firmware_build(&build.version, &build.commit, build.dirty),
                    format::firmware_staged(status.staged_len, manifest.image_len, status.armed),
                )
            });
            let attempt = format::firmware_attempt(status.last_attempt, &status.last_rejection);
            let reverted = status.last_attempt == 2 || status.last_attempt == 3;
            view! {
                <div>
                    <Field
                        label="Running build"
                        value=format::firmware_build(
                            &running.version,
                            &running.commit,
                            running.dirty,
                        )
                        mono=true
                    />
                    <div class="wf-field">
                        <span class="wf-field-label">"Image"</span>
                        <span
                            class="wf-field-value"
                            class:wf-firmware-probation=probation
                        >
                            {format::firmware_state(state)}
                        </span>
                    </div>
                    {probation
                        .then(|| {
                            view! {
                                <p class="wf-note wf-note-strong">
                                    {format::firmware_state_note(state)}
                                </p>
                            }
                        })}
                    {match staged {
                        Some((build, progress)) => {
                            view! {
                                <Field label="Staged update" value=build mono=true />
                                <Field label="Staged" value=progress />
                            }
                                .into_any()
                        }
                        None => {
                            view! { <Field label="Staged update" value="None" /> }.into_any()
                        }
                    }}
                    <div class="wf-field">
                        <span class="wf-field-label">"Last attempt"</span>
                        <span
                            class="wf-field-value"
                            class:wf-firmware-probation=reverted
                        >
                            {attempt}
                        </span>
                    </div>
                </div>
            }
            .into_any()
        }
    };

    view! {
        <Panel title="Running firmware">
            {body} {on_refresh.map(|on_refresh| view! { <RefreshButton on_refresh=on_refresh /> })}
        </Panel>
    }
}

/// Where an install has got to.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Install {
    /// Nothing started: files being chosen.
    Idle,
    /// The files are being checked and the node's session opened.
    Staging,
    /// Chunks are going to the node.
    Sending {
        /// Bytes the node reports staged.
        staged: u32,
        /// The image's length.
        image_len: u32,
        /// Bytes the node already held when this attempt began.
        resumed_from: u32,
    },
    /// Every byte is staged and the node is verifying and arming it.
    Finishing,
    /// The node armed the image.
    Done {
        /// The installed build's version, as signed.
        version: String,
    },
    /// Something stopped it, with the reason, for a retry.
    Failed(String),
}

/// The two-file form that installs a signed update.
///
/// An administrator's control: a read-only viewer is told so instead of being
/// offered a button the node would refuse, and the node refuses regardless.
#[component]
fn InstallPanel(
    /// Run when an install ends, either way, so the status panel above can
    /// show what the node now says.
    on_done: Callback<()>,
) -> impl IntoView {
    let dash = use_dashboard();
    // `(file name, bytes)`: held here, created once, so nothing re-renders
    // them away.
    let manifest = RwSignal::new(None::<(String, Vec<u8>)>);
    let image = RwSignal::new(None::<(String, Vec<u8>)>);
    let install = RwSignal::new(Install::Idle);
    let read_error = RwSignal::new(None::<String>);
    let pending = RwSignal::new(None::<Pending<()>>);

    let busy = move || {
        matches!(
            install.get(),
            Install::Staging | Install::Sending { .. } | Install::Finishing
        )
    };
    let ready = move || manifest.with(Option::is_some) && image.with(Option::is_some) && !busy();

    // Pick a file into one of the two slots. The slot is cleared first, so a
    // `change` that cleared the selection leaves it empty rather than holding
    // the file the input no longer shows.
    let choose = move |slot: RwSignal<Option<(String, Vec<u8>)>>, ev: leptos::ev::Event| {
        slot.set(None);
        read_error.set(None);
        install.set(Install::Idle);
        read_chosen_bytes(&ev, move |result| match result {
            Ok(file) => slot.set(Some(file)),
            Err(message) => read_error.set(Some(message)),
        });
    };

    let run = move || {
        let (Some((_, manifest)), Some((_, image))) =
            (manifest.get_untracked(), image.get_untracked())
        else {
            return;
        };
        leptos::task::spawn_local(async move {
            install.set(Install::Staging);
            let result = drive(manifest, image, install).await;
            install.set(match result {
                Ok(version) => Install::Done { version },
                Err(message) => Install::Failed(message),
            });
            on_done.run(());
        });
    };

    let on_confirm = move |()| run();

    let ask = move |_| {
        pending.set(Some(Pending {
            prompt: "Install this firmware? The node checks it, and about half a second \
                     after the transfer completes it resets into the new image. The new \
                     image runs on probation: if the node resets before it confirms \
                     itself, it reverts to the one it runs now."
                .to_string(),
            verb: "Install",
            destructive: true,
            kind: (),
        }));
    };

    view! {
        <Panel title="Install an update">
            {move || {
                if !dash.admin.get() {
                    return view! {
                        <Empty message="Only an administrator can install firmware. What the node runs is shown above." />
                    }
                        .into_any();
                }
                view! {
                    <div>
                        <p class="wf-note">
                            "Choose the manifest that "
                            <code>"wayfinderctl firmware sign"</code>
                            " wrote and the raw image it was signed over. The node checks the signature, board and version before it erases anything."
                        </p>
                        <div class="wf-setting-row">
                            <label class="wf-setting-label" for="wf-fw-manifest">
                                "Manifest"
                            </label>
                            <input
                                id="wf-fw-manifest"
                                class="wf-input"
                                type="file"
                                disabled=busy
                                on:change=move |ev| choose(manifest, ev)
                            />
                        </div>
                        <div class="wf-setting-row">
                            <label class="wf-setting-label" for="wf-fw-image">
                                "Image"
                            </label>
                            <input
                                id="wf-fw-image"
                                class="wf-input"
                                type="file"
                                disabled=busy
                                on:change=move |ev| choose(image, ev)
                            />
                        </div>
                        {move || {
                            read_error
                                .get()
                                .map(|message| view! { <p class="wf-note wf-note-strong">{message}</p> })
                        }}
                        <div class="wf-setting-row">
                            <button
                                class="wf-button wf-button-primary"
                                disabled=move || !ready()
                                on:click=ask
                            >
                                "Install"
                            </button>
                        </div>
                    </div>
                }
                    .into_any()
            }}
            {move || progress_view(install.get(), Callback::new(move |()| run()))}
            {confirmation(pending, on_confirm)}
        </Panel>
    }
}

/// What the install's state looks like: a bar while it sends, then a plain
/// statement of how it ended.
fn progress_view(state: Install, retry: Callback<()>) -> impl IntoView {
    match state {
        Install::Idle => ().into_any(),
        Install::Staging => view! {
            <p class="wf-note" role="status">
                "Checking the files and asking the node to begin…"
            </p>
        }
        .into_any(),
        Install::Sending {
            staged,
            image_len,
            resumed_from,
        } => {
            let percent = format::firmware_percent(staged, image_len);
            view! {
                <div class="wf-firmware-progress" role="status">
                    <progress class="wf-progress" max=image_len value=staged>
                        {format!("{percent}%")}
                    </progress>
                    <span class="wf-bar-text">{format!("{percent}%")}</span>
                </div>
                <p class="wf-note">
                    {format!(
                        "Sent {} of {}.",
                        format::firmware_bytes(staged),
                        format::firmware_bytes(image_len),
                    )}
                    {(resumed_from > 0)
                        .then(|| {
                            format!(
                                " Resuming from {} the node already held.",
                                format::firmware_bytes(resumed_from),
                            )
                        })}
                </p>
            }
            .into_any()
        }
        Install::Finishing => view! {
            <p class="wf-note" role="status">
                "Every byte is staged. The node is verifying the image and arming it…"
            </p>
        }
        .into_any(),
        Install::Done { version } => view! {
            <p class="wf-note wf-note-strong" role="status">
                {format!(
                    "Verified and armed {version}. The node is restarting into it and runs it on \
                     probation until it confirms itself.",
                )}
            </p>
        }
        .into_any(),
        Install::Failed(message) => view! {
            <div class="wf-note wf-note-strong" role="alert">
                <p>{format!("The update did not complete: {message}")}</p>
                <p>
                    "Trying again resumes from what the node has already staged."
                </p>
                <button class="wf-button" on:click=move |_| retry.run(())>
                    "Try again"
                </button>
            </div>
        }
        .into_any(),
    }
}

/// Walk a push to its end: stage, step until whole, finish.
///
/// Returns the installed build's version, or the message to show. Progress is
/// published through `install` between steps, which is also where each step
/// hands the node connection back to the dashboard's poll.
async fn drive(
    manifest: Vec<u8>,
    image: Vec<u8>,
    install: RwSignal<Install>,
) -> Result<String, String> {
    let summary = firmware_stage(manifest, image)
        .await
        .map_err(|e| e.to_string())?;
    let mut staged = summary.resumed_from;
    let sending = |staged| Install::Sending {
        staged,
        image_len: summary.image_len,
        resumed_from: summary.resumed_from,
    };
    install.set(sending(staged));
    while staged < summary.image_len {
        staged = firmware_step().await.map_err(|e| e.to_string())?.staged;
        install.set(sending(staged));
    }
    install.set(Install::Finishing);
    firmware_finish().await.map_err(|e| e.to_string())?;
    Ok(summary.version)
}
