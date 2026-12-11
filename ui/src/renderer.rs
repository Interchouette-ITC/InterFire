use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{env, ffi::OsStr};

const GRAPHICS_OVERRIDES: &[&str] = &[
    "INTERFIRE_UI_NATIVE_GPU",
    "INTERFIRE_UI_SOFTWARE_RETRY",
    "DRI_PRIME",
    "GALLIUM_DRIVER",
    "LIBGL_ALWAYS_SOFTWARE",
    "MESA_LOADER_DRIVER_OVERRIDE",
    "MESA_VK_DEVICE_SELECT",
    "VK_ADD_DRIVER_FILES",
    "VK_DRIVER_FILES",
    "VK_ICD_FILENAMES",
    "VK_LOADER_DRIVERS_DISABLE",
    "VK_LOADER_DRIVERS_SELECT",
    "WGPU_ADAPTER_NAME",
    "WGPU_BACKEND",
    "ZED_DEVICE_ID",
];

static LOGGER: RendererLogger = RendererLogger {
    retry_during_startup: AtomicBool::new(false),
    backend_error_during_startup: AtomicBool::new(false),
};

struct RendererLogger {
    retry_during_startup: AtomicBool,
    backend_error_during_startup: AtomicBool,
}

impl RendererLogger {
    fn observe_backend_error(&self, target: &str) {
        if self.retry_during_startup.load(Ordering::Relaxed) && is_backend_target(target) {
            self.backend_error_during_startup
                .store(true, Ordering::Relaxed);
        }
    }

    fn should_retry_window_error(&self) -> bool {
        self.retry_during_startup.load(Ordering::Relaxed)
            && self.backend_error_during_startup.load(Ordering::Relaxed)
    }
}

impl log::Log for RendererLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Error
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        eprintln!("{}: {}", record.target(), record.args());
        self.observe_backend_error(record.target());
        if should_retry(
            record.target(),
            self.retry_during_startup.load(Ordering::Relaxed),
        ) {
            eprintln!("GPU initialization failed; restarting InterFire with software rendering.");
            reexec_with_software();
        }
    }

    fn flush(&self) {}
}

fn should_retry(target: &str, retry_during_startup: bool) -> bool {
    retry_during_startup && target.starts_with("wgpu::backend::")
}

fn is_backend_target(target: &str) -> bool {
    target == "wgpu_hal"
        || target.starts_with("wgpu_hal::")
        || target == "wgpu_core"
        || target.starts_with("wgpu_core::")
}

fn software_requested(native_gpu: Option<&str>, backend_set: bool, is_retry: bool) -> bool {
    native_gpu.is_some_and(|value| value != "1") && !backend_set && !is_retry
}

fn software_conflict(
    vulkan_filter: Option<&OsStr>,
    software_gl: Option<&OsStr>,
) -> Option<&'static str> {
    if vulkan_filter.is_some_and(|value| !value.eq_ignore_ascii_case(OsStr::new("*lvp*"))) {
        return Some("VK_LOADER_DRIVERS_SELECT");
    }
    if software_gl.is_some_and(|value| value != "1" && value != "true") {
        return Some("LIBGL_ALWAYS_SOFTWARE");
    }
    None
}

fn reexec_with_software() -> ! {
    let executable = match std::env::current_exe() {
        Ok(executable) => executable,
        Err(error) => {
            eprintln!("Could not locate InterFire for software rendering: {error}");
            std::process::exit(1);
        }
    };
    let error = Command::new(executable)
        .args(std::env::args_os().skip(1))
        .env("INTERFIRE_UI_SOFTWARE_RETRY", "1")
        .env("LIBGL_ALWAYS_SOFTWARE", "1")
        // GPUI can also select Vulkan, which is unaffected by LIBGL_ALWAYS_SOFTWARE.
        .env("VK_LOADER_DRIVERS_SELECT", "*lvp*")
        .exec();
    eprintln!("Could not restart InterFire with software rendering: {error}");
    std::process::exit(1);
}

pub fn init() {
    let native_gpu = std::env::var("INTERFIRE_UI_NATIVE_GPU").ok();
    if software_requested(
        native_gpu.as_deref(),
        std::env::var_os("WGPU_BACKEND").is_some(),
        std::env::var_os("INTERFIRE_UI_SOFTWARE_RETRY").is_some(),
    ) {
        if let Some(name) = software_conflict(
            env::var_os("VK_LOADER_DRIVERS_SELECT").as_deref(),
            env::var_os("LIBGL_ALWAYS_SOFTWARE").as_deref(),
        ) {
            eprintln!(
                "Cannot select software rendering: {name} conflicts with INTERFIRE_UI_NATIVE_GPU=0; unset or change it."
            );
            std::process::exit(1);
        }
        reexec_with_software();
    }

    LOGGER.retry_during_startup.store(
        !GRAPHICS_OVERRIDES
            .iter()
            .any(|name| std::env::var_os(name).is_some()),
        Ordering::Relaxed,
    );
    if let Err(error) = log::set_logger(&LOGGER) {
        eprintln!("Could not initialize GPU error reporting: {error}");
        std::process::exit(1);
    }
    log::set_max_level(log::LevelFilter::Error);
}

pub fn startup_finished() {
    LOGGER.retry_during_startup.store(false, Ordering::Relaxed);
}

pub fn retry_after_window_error() {
    if LOGGER.should_retry_window_error() {
        eprintln!("GPU initialization failed; restarting InterFire with software rendering.");
        reexec_with_software();
    }
}

#[cfg(test)]
mod tests {
    use super::{RendererLogger, should_retry, software_conflict, software_requested};
    use std::ffi::OsStr;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn retries_wgpu_backend_errors_only_during_startup() {
        assert!(should_retry("wgpu::backend::wgpu_core", true));
        assert!(!should_retry("wgpu::backend::wgpu_core", false));
        assert!(!should_retry("gpui::other", true));
    }

    #[test]
    fn preserves_legacy_renderer_overrides_without_retry_loops() {
        assert!(!software_requested(None, false, false));
        assert!(!software_requested(Some("1"), false, false));
        assert!(software_requested(Some("0"), false, false));
        assert!(!software_requested(Some("0"), true, false));
        assert!(!software_requested(Some("0"), false, true));
    }

    #[test]
    fn reports_conflicting_explicit_software_settings() {
        assert_eq!(
            software_conflict(Some(OsStr::new("other-driver")), None),
            Some("VK_LOADER_DRIVERS_SELECT")
        );
        assert_eq!(
            software_conflict(None, Some(OsStr::new("0"))),
            Some("LIBGL_ALWAYS_SOFTWARE")
        );
        assert_eq!(
            software_conflict(Some(OsStr::new("*lvp*")), Some(OsStr::new("1"))),
            None
        );
        assert_eq!(
            software_conflict(Some(OsStr::new("*LVP*")), Some(OsStr::new("true"))),
            None
        );
        assert_eq!(software_conflict(Some(OsStr::new("*LvP*")), None), None);
    }

    #[test]
    fn retries_backend_error_only_if_window_open_fails() {
        let logger = RendererLogger {
            retry_during_startup: AtomicBool::new(true),
            backend_error_during_startup: AtomicBool::new(false),
        };
        logger.observe_backend_error("other");
        assert!(!logger.should_retry_window_error());
        log::Log::log(
            &logger,
            &log::Record::builder()
                .level(log::Level::Error)
                .target("wgpu_hal::vulkan::instance")
                .args(format_args!("enumerate_adapters failed"))
                .build(),
        );
        assert!(!should_retry("wgpu_hal::vulkan::instance", true));
        assert!(logger.should_retry_window_error());
        logger.retry_during_startup.store(false, Ordering::Relaxed);
        assert!(!logger.should_retry_window_error());
    }

    #[test]
    fn core_errors_are_recorded_and_respect_renderer_overrides() {
        let enabled = RendererLogger {
            retry_during_startup: AtomicBool::new(true),
            backend_error_during_startup: AtomicBool::new(false),
        };
        enabled.observe_backend_error("wgpu_core::instance");
        assert!(enabled.should_retry_window_error());

        let logger = RendererLogger {
            retry_during_startup: AtomicBool::new(false),
            backend_error_during_startup: AtomicBool::new(false),
        };
        logger.observe_backend_error("wgpu_hal::vulkan");
        assert!(!logger.should_retry_window_error());
    }
}
