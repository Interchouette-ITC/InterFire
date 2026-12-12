use std::{fs, path::PathBuf};

use gpui_kit::{App, Bounds, Context, Modifiers, Pixels, Window, WindowBounds, point, px, size};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use std::{cell::Cell, rc::Rc};

const APPLICATION_NAME: &str = "InterFire";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Windowed,
    Maximized,
    Fullscreen,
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

    #[cfg(not(target_os = "linux"))]
    const fn window_bounds(self, bounds: Bounds<Pixels>) -> WindowBounds {
        match self.mode {
            Mode::Windowed => WindowBounds::Windowed(bounds),
            Mode::Maximized => WindowBounds::Maximized(bounds),
            Mode::Fullscreen => WindowBounds::Fullscreen(bounds),
        }
    }
}

fn state_path() -> Result<PathBuf, String> {
    dirs::config_dir()
        .map(|path| path.join(APPLICATION_NAME).join("window-state.json"))
        .ok_or_else(|| "Could not locate the configuration directory".to_owned())
}

fn read_state(path: &PathBuf) -> Result<Option<WindowState>, String> {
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

pub fn load(cx: &App) -> Option<WindowBounds> {
    let result = state_path().and_then(|path| read_state(&path));
    match result {
        Ok(Some(state)) => {
            let bounds = state.bounds();
            let displays: Vec<_> = cx
                .displays()
                .iter()
                .map(|display| display.bounds())
                .collect();
            let bounds = if visible(bounds, &displays) {
                bounds
            } else {
                Bounds::centered(None, bounds.size, cx)
            };
            #[cfg(target_os = "linux")]
            return Some(WindowBounds::Windowed(bounds));
            #[cfg(not(target_os = "linux"))]
            Some(state.window_bounds(bounds))
        }
        Ok(None) => None,
        Err(error) => {
            eprintln!("{error}");
            None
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

pub fn observe<T: 'static>(window: &mut Window, cx: &Context<T>) {
    let path = match state_path() {
        Ok(path) => path,
        Err(error) => {
            eprintln!("{error}");
            return;
        }
    };
    let restored = load(cx);
    let mut normal = restored
        .unwrap_or_else(|| window.window_bounds())
        .get_bounds();
    #[cfg(target_os = "linux")]
    let x11 = match crate::window_x11::X11Window::new(window) {
        Ok(x11) => x11.map(Rc::new),
        Err(error) => {
            eprintln!("Could not access X11 window: {error}");
            None
        }
    };
    #[cfg(target_os = "linux")]
    let ready = Rc::new(Cell::new(restored.is_none()));
    #[cfg(target_os = "linux")]
    if restored.is_none()
        && let Some(x11) = &x11
        && let Err(error) = x11.maximize()
    {
        eprintln!("Could not maximize X11 window: {error}");
    }
    #[cfg(target_os = "linux")]
    if let Some(bounds) = restored {
        let mode = match read_state(&path) {
            Ok(Some(state)) => state.mode,
            Ok(None) => Mode::Windowed,
            Err(error) => {
                eprintln!("{error}");
                Mode::Windowed
            }
        };
        if let Some(x11) = &x11
            && let Err(error) = x11.move_to(bounds.get_bounds(), window.scale_factor())
        {
            eprintln!("Could not restore X11 window position: {error}");
        }
        let ready = ready.clone();
        window.on_next_frame(move |window, _| {
            match mode {
                Mode::Windowed => {}
                Mode::Maximized => window.zoom_window(),
                Mode::Fullscreen => window.toggle_fullscreen(),
            }
            window.on_next_frame(move |_, _| ready.set(true));
        });
    }
    let mut previous = None;
    cx.observe_window_bounds(window, move |_, window, _| {
        #[cfg(target_os = "linux")]
        if !ready.get() {
            return;
        }
        let current = window.window_bounds();
        let mode = if window.is_fullscreen() {
            Mode::Fullscreen
        } else {
            match current {
                WindowBounds::Windowed(bounds) => {
                    #[cfg(target_os = "linux")]
                    let bounds = x11.as_ref().map_or(bounds, |x11| {
                        match x11.bounds(bounds, window.scale_factor()) {
                            Ok(actual) => actual,
                            Err(error) => {
                                eprintln!("Could not read X11 window position: {error}");
                                bounds
                            }
                        }
                    });
                    if WindowState::new(bounds, Mode::Windowed).valid() {
                        normal = bounds;
                    }
                    Mode::Windowed
                }
                WindowBounds::Maximized(_) => Mode::Maximized,
                WindowBounds::Fullscreen(_) => Mode::Fullscreen,
            }
        };
        let state = WindowState::new(normal, mode);
        if state.valid() && previous != Some(state) {
            if let Err(error) = write_state(&path, state) {
                eprintln!("{error}");
            } else {
                previous = Some(state);
            }
        }
    })
    .detach();
}

fn write_state(path: &PathBuf, state: WindowState) -> Result<(), String> {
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
}
