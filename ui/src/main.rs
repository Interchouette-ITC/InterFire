//! `InterFire` GPUI desktop client (`interfire-ui`).
//!
//! GPUI kits expose large prelude surfaces; clippy wildcard bans fight that API.
#![allow(clippy::wildcard_imports)]
#![forbid(unsafe_code)]

mod alert;
mod alert_view;
mod app;
mod applications_view;
mod audit_host;
mod brand;
mod chrome;
mod confirm_queue;
mod filter;
mod instance_lock;
mod ipc_poll;
mod log_buf;
mod network_view;
mod proc_sample;
#[cfg(target_os = "linux")]
mod renderer;
mod rss_probe;
mod rules;
mod rules_view;
mod section;
mod service;
mod shell_chrome;
mod stats_view;
mod theme;
mod tray;
#[cfg(target_os = "linux")]
mod tray_host;
mod window_state;
#[cfg(target_os = "linux")]
mod window_x11;

use std::env;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use gpui_kit::component::*;
use gpui_kit::*;
use interfire_proto::DEFAULT_SOCKET_PATH;

use crate::app::App;
use crate::rss_probe::RssProbeMode;
#[cfg(target_os = "linux")]
use crate::tray::TrayState;
#[cfg(target_os = "linux")]
use crate::tray_host::{TrayAction, TrayHost};

#[global_allocator]
static ALLOC: hotpath::CountingAllocator = hotpath::CountingAllocator::new();

fn main() {
    let (socket, probe) = parse_args(env::args().skip(1));
    let instance_lock = match instance_lock::acquire() {
        Ok(Some(lock)) => Some(lock),
        Ok(None) => {
            eprintln!("InterFire is already running");
            if probe.is_some() {
                std::process::exit(1);
            }
            return;
        }
        Err(error) => {
            eprintln!("Could not acquire InterFire instance lock: {error}; continuing without it");
            None
        }
    };
    let can_save_window_state = instance_lock.is_some();
    #[cfg(target_os = "linux")]
    renderer::init();

    // When built with `--features hotpath` (and optionally `hotpath-alloc`), print a
    // report after `HOTPATH_SHUTDOWN_MS` (default off; `make profile-ui` sets 8s).
    hotpath::HotpathGuardBuilder::new(concat!(module_path!(), "::main"))
        .build_with_shutdown(Duration::from_millis(profile_shutdown_ms()));

    gpui_kit::application().run(move |cx| {
        gpui_kit::init(cx);
        window_state::register_shortcuts(cx);
        theme::apply_phoenix_theme(
            theme::ChromeMode::from_appearance(cx.window_appearance()),
            None,
            cx,
        );
        cx.set_app_identity("net.interchouette.InterFire", "InterFire");

        let restore = window_state::load(cx, can_save_window_state);
        let options = main_window_options(cx, &restore);
        cx.spawn(async move |cx| {
            let result = cx.open_window(options, |window, cx| {
                #[cfg(target_os = "linux")]
                let tray_host = {
                    renderer::startup_finished();
                    match TrayHost::try_spawn(TrayState::Unavailable) {
                        Some((host, actions)) => {
                            // Tray owns process life: closing the last window must not quit.
                            cx.set_quit_mode(QuitMode::Explicit);
                            spawn_tray_action_loop(
                                socket.clone(),
                                probe,
                                can_save_window_state,
                                Some(host.clone()),
                                actions,
                                cx,
                            );
                            Some(host)
                        }
                        None => None,
                    }
                };
                build_root(
                    socket.clone(),
                    probe,
                    restore,
                    #[cfg(target_os = "linux")]
                    tray_host,
                    window,
                    cx,
                )
            });
            if let Err(error) = result {
                eprintln!("Could not open InterFire window: {error}");
                #[cfg(target_os = "linux")]
                renderer::retry_after_window_error();
                cx.update(|app| app.quit());
            }
        })
        .detach();
    });
}

#[cfg(target_os = "linux")]
fn spawn_tray_action_loop(
    socket: String,
    probe: Option<RssProbeMode>,
    can_save_window_state: bool,
    tray_host: Option<TrayHost>,
    actions: Receiver<TrayAction>,
    cx: &gpui_kit::App,
) {
    cx.spawn(async move |cx| {
        loop {
            cx.background_executor()
                .timer(Duration::from_millis(200))
                .await;
            let mut pending = Vec::new();
            while let Ok(action) = actions.try_recv() {
                pending.push(action);
            }
            if pending.is_empty() {
                continue;
            }
            let quit = cx.update(|cx| {
                let mut need_show = false;
                for action in pending {
                    match action {
                        TrayAction::Show => {
                            need_show = true;
                        }
                        TrayAction::Quit => {
                            cx.quit();
                            return true;
                        }
                        TrayAction::Pause => {
                            confirm_queue::push(confirm_queue::ConfirmKind::RulesPause);
                            need_show = true;
                        }
                        TrayAction::Resume => {
                            confirm_queue::push(confirm_queue::ConfirmKind::RulesResume);
                            need_show = true;
                        }
                        TrayAction::OpenTraffic => {
                            confirm_queue::push(confirm_queue::ConfirmKind::OpenTraffic);
                            need_show = true;
                        }
                        TrayAction::DaemonStop => {
                            confirm_queue::push(confirm_queue::ConfirmKind::DaemonStop);
                            need_show = true;
                        }
                        TrayAction::DaemonStart => {
                            confirm_queue::push(confirm_queue::ConfirmKind::DaemonStart);
                            need_show = true;
                        }
                    }
                }
                if need_show {
                    if cx.windows().is_empty() {
                        let socket = socket.clone();
                        let tray = tray_host.clone();
                        let restore = window_state::load(cx, can_save_window_state);
                        let options = main_window_options(cx, &restore);
                        let _ = cx.open_window(options, move |window, cx| {
                            build_root(socket.clone(), probe, restore, tray, window, cx)
                        });
                    } else if let Some(handle) = cx.windows().into_iter().next() {
                        let _ = handle.update(cx, |_, window, _| {
                            window.activate_window();
                        });
                    }
                }
                false
            });
            if quit {
                break;
            }
        }
    })
    .detach();
}

fn build_root(
    socket: String,
    probe: Option<RssProbeMode>,
    restore: window_state::WindowRestore,
    #[cfg(target_os = "linux")] tray: Option<TrayHost>,
    window: &mut Window,
    cx: &mut impl AppContext,
) -> Entity<Root> {
    let view = cx.new(|cx| {
        restore.observe(window, cx);
        let mut app = App::new(
            socket,
            #[cfg(target_os = "linux")]
            tray,
        );
        app.attach_filter_input(window, cx);
        if let Some(mode) = probe {
            app.apply_rss_probe(mode);
        }
        App::start_watchers(cx);
        app
    });
    view.update(cx, |app, cx| {
        let mode = app.chrome_preference().resolve(window.appearance());
        theme::apply_phoenix_theme(mode, Some(window), cx);
    });
    cx.new(|cx| Root::new(view, window, cx).bg(cx.theme().background))
}

fn main_window_options(cx: &gpui_kit::App, restore: &window_state::WindowRestore) -> WindowOptions {
    WindowOptions {
        window_bounds: Some(restore.window_bounds().unwrap_or_else(|| {
            WindowBounds::Maximized(Bounds::centered(None, size(px(1000.0), px(760.0)), cx))
        })),
        titlebar: Some(TitlebarOptions {
            title: Some("InterFire".into()),
            ..TitlebarOptions::default()
        }),
        window_background: WindowBackgroundAppearance::Opaque,
        ..WindowOptions::default()
    }
}

fn profile_shutdown_ms() -> u64 {
    env::var("HOTPATH_SHUTDOWN_MS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn parse_args(args: impl IntoIterator<Item = String>) -> (String, Option<RssProbeMode>) {
    let mut socket = DEFAULT_SOCKET_PATH.to_owned();
    let mut probe = None;
    for argument in args {
        if let Some(value) = argument.strip_prefix("--socket=") {
            value.clone_into(&mut socket);
        } else if let Some(value) = argument.strip_prefix("--rss-probe=") {
            probe = RssProbeMode::parse(value);
        }
    }
    (socket, probe)
}

#[cfg(test)]
mod tests {
    use super::parse_args;
    use crate::rss_probe::RssProbeMode;
    use interfire_proto::DEFAULT_SOCKET_PATH;

    #[test]
    fn parse_args_defaults_and_overrides() {
        let (socket, probe) = parse_args(Vec::<String>::new());
        assert_eq!(socket, DEFAULT_SOCKET_PATH);
        assert_eq!(probe, None);
        let (socket, probe) = parse_args(vec![
            "--socket=/tmp/interfire.sock".into(),
            "--rss-probe=prompt-load".into(),
        ]);
        assert_eq!(socket, "/tmp/interfire.sock");
        assert_eq!(probe, Some(RssProbeMode::PromptLoad));
    }
}
