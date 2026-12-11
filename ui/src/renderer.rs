use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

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

static RETRY_DURING_STARTUP: AtomicBool = AtomicBool::new(false);

struct RendererLogger;

impl log::Log for RendererLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Error
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        eprintln!("{}: {}", record.target(), record.args());
        if should_retry(
            record.target(),
            RETRY_DURING_STARTUP.load(Ordering::Relaxed),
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

fn software_requested(native_gpu: Option<&str>, backend_set: bool, is_retry: bool) -> bool {
    native_gpu.is_some_and(|value| value != "1") && !backend_set && !is_retry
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
        reexec_with_software();
    }

    RETRY_DURING_STARTUP.store(
        !GRAPHICS_OVERRIDES
            .iter()
            .any(|name| std::env::var_os(name).is_some()),
        Ordering::Relaxed,
    );
    if let Err(error) = log::set_logger(&RendererLogger) {
        eprintln!("Could not initialize GPU error reporting: {error}");
        std::process::exit(1);
    }
    log::set_max_level(log::LevelFilter::Error);
}

pub fn startup_finished() {
    RETRY_DURING_STARTUP.store(false, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::{should_retry, software_requested};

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
}
