use std::{
    fs,
    path::{Path, PathBuf},
};

use gpui_kit::{App, Bounds, Context, Modifiers, Pixels, Window, WindowBounds, point, px, size};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use std::{cell::Cell, rc::Rc};

#[cfg(target_os = "linux")]
use crate::window_x11::X11Window;

const APPLICATION_NAME: &str = "InterFire";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Windowed,
    Maximized,
    Fullscreen,
}

impl Mode {
    fn current(window: &Window) -> Self {
        if window.is_fullscreen() {
            Self::Fullscreen
        } else {
            match window.window_bounds() {
                WindowBounds::Windowed(_) => Self::Windowed,
                WindowBounds::Maximized(_) => Self::Maximized,
                WindowBounds::Fullscreen(_) => Self::Fullscreen,
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
struct WindowState {
    x: f32,
    y: f32,
    width: f32,
    height: f32,
    mode: Mode,
}

impl WindowState {
    fn new(bounds: Bounds<Pixels>, mode: Mode) -> Self {
        Self {
            x: bounds.origin.x.into(),
            y: bounds.origin.y.into(),
            width: bounds.size.width.into(),
            height: bounds.size.height.into(),
            mode,
        }
    }

    fn valid(self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
            && self.width > 0.0
            && self.height > 0.0
    }

    fn bounds(self) -> Bounds<Pixels> {
        Bounds::new(
            point(px(self.x), px(self.y)),
            size(px(self.width), px(self.height)),
        )
    }

    fn same_geometry(self, other: Self) -> bool {
        [self.x, self.y, self.width, self.height].map(f32::to_bits)
            == [other.x, other.y, other.width, other.height].map(f32::to_bits)
    }
}

fn state_path() -> Result<PathBuf, String> {
    dirs::config_dir()
        .map(|path| path.join(APPLICATION_NAME).join("window-state.json"))
        .ok_or_else(|| "Could not locate the configuration directory".to_owned())
}

fn read_state(path: &Path) -> Result<Option<WindowState>, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Could not read window state: {error}")),
    };
    let state: WindowState = serde_json::from_slice(&bytes)
        .map_err(|error| format!("Could not parse window state: {error}"))?;
    if !state.valid() {
        return Err("Saved window state has invalid bounds".to_owned());
    }
    Ok(Some(state))
}

fn visible(bounds: Bounds<Pixels>, displays: &[Bounds<Pixels>]) -> bool {
    displays.is_empty()
        || displays.iter().any(|display| {
            let left = f32::from(bounds.origin.x).max(display.origin.x.into());
            let top = f32::from(bounds.origin.y).max(display.origin.y.into());
            let right = f32::from(bounds.origin.x + bounds.size.width)
                .min((display.origin.x + display.size.width).into());
            let bottom = f32::from(bounds.origin.y + bounds.size.height)
                .min((display.origin.y + display.size.height).into());
            right - left >= 64.0 && bottom - top >= 64.0
        })
}

pub struct WindowRestore {
    // Saving is disabled when the initial read fails.
    path: Option<PathBuf>,
    saved: Option<WindowState>,
}

pub fn load(cx: &App) -> WindowRestore {
    let result = state_path().and_then(|path| Ok((read_state(&path)?, path)));
    match result {
        Ok((saved, path)) => WindowRestore {
            path: Some(path),
            saved: saved.map(|state| {
                let bounds = state.bounds();
                let displays: Vec<_> = cx
                    .displays()
                    .iter()
                    .map(|display| display.bounds())
                    .collect();
                if visible(bounds, &displays) {
                    state
                } else {
                    WindowState::new(Bounds::centered(None, bounds.size, cx), state.mode)
                }
            }),
        },
        Err(error) => {
            eprintln!("{error}");
            WindowRestore {
                path: None,
                saved: None,
            }
        }
    }
}

pub fn register_shortcuts(cx: &mut App) {
    cx.intercept_keystrokes(|event, window, cx| {
        if event.keystroke.key == "f11" && event.keystroke.modifiers == Modifiers::default() {
            window.toggle_fullscreen();
            cx.stop_propagation();
        }
    })
    .detach();
}

impl WindowRestore {
    pub fn window_bounds(&self) -> Option<WindowBounds> {
        self.saved.map(|state| {
            let bounds = state.bounds();
            #[cfg(target_os = "linux")]
            return WindowBounds::Windowed(bounds);
            #[cfg(not(target_os = "linux"))]
            match state.mode {
                Mode::Windowed => WindowBounds::Windowed(bounds),
                Mode::Maximized => WindowBounds::Maximized(bounds),
                Mode::Fullscreen => WindowBounds::Fullscreen(bounds),
            }
        })
    }

    pub fn observe<T: 'static>(self, window: &mut Window, cx: &Context<T>) {
        #[cfg(target_os = "linux")]
        let x11 = match X11Window::new(window) {
            Ok(x11) => x11.map(Rc::new),
            Err(error) => {
                eprintln!("Could not access X11 window: {error}");
                None
            }
        };
        #[cfg(target_os = "linux")]
        if self.saved.is_none()
            && let Some(x11) = &x11
            && let Err(error) = x11.maximize()
        {
            eprintln!("Could not maximize X11 window: {error}");
        }

        let Some(path) = self.path else {
            return;
        };
        let mut normal = self
            .saved
            .map_or_else(|| window.window_bounds().get_bounds(), WindowState::bounds);
        #[cfg(target_os = "linux")]
        let ready = Rc::new(Cell::new(self.saved.is_none()));
        #[cfg(target_os = "linux")]
        if let Some(saved) = self.saved {
            restore_linux(window, saved, x11.clone(), ready.clone());
        }

        let mut previous = self.saved;
        let mut previous_local = previous;
        cx.observe_window_bounds(window, move |_, window, _| {
            #[cfg(target_os = "linux")]
            if !ready.get() {
                return;
            }
            let mode = Mode::current(window);
            if mode == Mode::Windowed {
                let bounds = window.window_bounds().get_bounds();
                #[cfg(target_os = "linux")]
                let bounds = if let Some(x11) = &x11 {
                    match x11.bounds(bounds, window.scale_factor()) {
                        Ok(actual) => actual,
                        Err(error) => {
                            eprintln!("Could not read X11 window position: {error}");
                            return;
                        }
                    }
                } else {
                    bounds
                };
                if WindowState::new(bounds, mode).valid() {
                    normal = bounds;
                }
            }
            let state = WindowState::new(normal, mode);
            if state.valid() && previous != Some(state) {
                let merged = match merge_unchanged_geometry(&path, previous_local, state) {
                    Ok(merged) => merged,
                    Err(error) => {
                        eprintln!("{error}");
                        return;
                    }
                };
                if let Err(error) = write_state(&path, merged) {
                    eprintln!("{error}");
                } else {
                    previous = Some(merged);
                    previous_local = Some(state);
                }
            }
        })
        .detach();
    }
}

fn merge_unchanged_geometry(
    path: &Path,
    previous_local: Option<WindowState>,
    mut state: WindowState,
) -> Result<WindowState, String> {
    if previous_local.is_some_and(|previous| previous.same_geometry(state))
        && let Some(disk) = read_state(path)?
    {
        state.x = disk.x;
        state.y = disk.y;
        state.width = disk.width;
        state.height = disk.height;
    }
    Ok(state)
}

#[cfg(target_os = "linux")]
fn restore_linux(
    window: &Window,
    saved: WindowState,
    x11: Option<Rc<X11Window>>,
    ready: Rc<Cell<bool>>,
) {
    window.on_next_frame(move |window, _| {
        if let Some(x11) = &x11
            && let Err(error) = x11.move_to(saved.bounds(), window.scale_factor())
        {
            eprintln!("Could not restore X11 window position: {error}");
        }
        window.on_next_frame(move |window, _| {
            match saved.mode {
                Mode::Maximized if !window.is_maximized() => window.zoom_window(),
                Mode::Fullscreen if !window.is_fullscreen() => window.toggle_fullscreen(),
                _ => {}
            }
            window.on_next_frame(move |_, _| ready.set(true));
        });
    });
}

fn write_state(path: &Path, state: WindowState) -> Result<(), String> {
    let parent = path.parent().ok_or("Window state path has no parent")?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("Could not create window state directory: {error}"))?;
    let bytes = serde_json::to_vec(&state)
        .map_err(|error| format!("Could not encode window state: {error}"))?;
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    fs::write(&temporary, bytes)
        .map_err(|error| format!("Could not write window state: {error}"))?;
    fs::rename(&temporary, path).map_err(|error| format!("Could not replace window state: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trips_and_rejects_invalid_size() {
        let state = WindowState::new(
            Bounds::new(point(px(-200.0), px(120.0)), size(px(800.0), px(600.0))),
            Mode::Maximized,
        );
        let json = serde_json::to_vec(&state).unwrap();
        assert_eq!(serde_json::from_slice::<WindowState>(&json).unwrap(), state);
        assert!(
            !WindowState {
                width: 0.0,
                ..state
            }
            .valid()
        );
    }

    #[test]
    fn detects_disconnected_displays() {
        let display = Bounds::new(point(px(0.0), px(0.0)), size(px(1920.0), px(1080.0)));
        let on_screen = Bounds::new(point(px(-200.0), px(120.0)), size(px(800.0), px(600.0)));
        let off_screen = Bounds::new(point(px(-1200.0), px(120.0)), size(px(800.0), px(600.0)));
        assert!(visible(on_screen, &[display]));
        assert!(!visible(off_screen, &[display]));
    }

    #[test]
    fn mode_change_preserves_newer_geometry_from_another_instance() {
        let path = std::env::temp_dir().join(format!(
            "interfire-window-merge-{}-{:?}.json",
            std::process::id(),
            std::thread::current().id()
        ));
        let old = WindowState::new(
            Bounds::new(point(px(10.0), px(20.0)), size(px(800.0), px(600.0))),
            Mode::Windowed,
        );
        let newer = WindowState::new(
            Bounds::new(point(px(30.0), px(40.0)), size(px(900.0), px(700.0))),
            Mode::Windowed,
        );
        write_state(&path, newer).unwrap();
        let merged = merge_unchanged_geometry(
            &path,
            Some(old),
            WindowState {
                mode: Mode::Maximized,
                ..old
            },
        )
        .unwrap();
        assert!(merged.same_geometry(newer));
        assert_eq!(merged.mode, Mode::Maximized);
        let moved = WindowState { x: 50.0, ..old };
        assert_eq!(
            merge_unchanged_geometry(&path, Some(old), moved).unwrap(),
            moved
        );
        fs::remove_file(path).unwrap();
    }
}
