use gpui_kit::{Bounds, Pixels, Window, point, px};
use num_traits::ToPrimitive;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use x11rb::{
    connection::Connection,
    protocol::xproto::{ClientMessageEvent, ConnectionExt, EventMask},
    rust_connection::RustConnection,
};

const STATIC_GRAVITY: u32 = 10;
const X_POSITION: u32 = 1 << 8;
const Y_POSITION: u32 = 1 << 9;
const SOURCE_APPLICATION: u32 = 1 << 12;

pub struct X11Window {
    connection: RustConnection,
    root: u32,
    window: u32,
}

impl X11Window {
    pub fn new(window: &Window) -> Result<Option<Self>, String> {
        let handle = HasWindowHandle::window_handle(window).map_err(|error| error.to_string())?;
        let RawWindowHandle::Xcb(handle) = handle.as_raw() else {
            return Ok(None);
        };
        let (connection, screen) = x11rb::connect(None).map_err(|error| error.to_string())?;
        let root = connection.setup().roots[screen].root;
        Ok(Some(Self {
            connection,
            root,
            window: handle.window.get(),
        }))
    }

    pub fn bounds(&self, mut bounds: Bounds<Pixels>, scale: f32) -> Result<Bounds<Pixels>, String> {
        let position = self
            .connection
            .translate_coordinates(self.window, self.root, 0, 0)
            .map_err(|error| error.to_string())?
            .reply()
            .map_err(|error| error.to_string())?;
        bounds.origin = point(
            px(f32::from(position.dst_x) / scale),
            px(f32::from(position.dst_y) / scale),
        );
        Ok(bounds)
    }

    pub fn move_to(&self, bounds: Bounds<Pixels>, scale: f32) -> Result<(), String> {
        let x = (f32::from(bounds.origin.x) * scale)
            .round()
            .to_i32()
            .ok_or("Invalid X11 window x coordinate")?;
        let y = (f32::from(bounds.origin.y) * scale)
            .round()
            .to_i32()
            .ok_or("Invalid X11 window y coordinate")?;
        let atom = self
            .connection
            .intern_atom(false, b"_NET_MOVERESIZE_WINDOW")
            .map_err(|error| error.to_string())?
            .reply()
            .map_err(|error| error.to_string())?
            .atom;
        let message = ClientMessageEvent::new(
            32,
            self.window,
            atom,
            [
                STATIC_GRAVITY | X_POSITION | Y_POSITION | SOURCE_APPLICATION,
                u32::from_ne_bytes(x.to_ne_bytes()),
                u32::from_ne_bytes(y.to_ne_bytes()),
                0,
                0,
            ],
        );
        self.connection
            .send_event(
                false,
                self.root,
                EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                message,
            )
            .map_err(|error| error.to_string())?
            .check()
            .map_err(|error| error.to_string())?;
        self.connection.flush().map_err(|error| error.to_string())
    }

    pub fn maximize(&self) -> Result<(), String> {
        let atom = |name| -> Result<u32, String> {
            Ok(self
                .connection
                .intern_atom(false, name)
                .map_err(|error| error.to_string())?
                .reply()
                .map_err(|error| error.to_string())?
                .atom)
        };
        let message = ClientMessageEvent::new(
            32,
            self.window,
            atom(b"_NET_WM_STATE")?,
            [
                1,
                atom(b"_NET_WM_STATE_MAXIMIZED_VERT")?,
                atom(b"_NET_WM_STATE_MAXIMIZED_HORZ")?,
                1,
                0,
            ],
        );
        self.connection
            .send_event(
                false,
                self.root,
                EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                message,
            )
            .map_err(|error| error.to_string())?
            .check()
            .map_err(|error| error.to_string())?;
        self.connection.flush().map_err(|error| error.to_string())
    }
}
