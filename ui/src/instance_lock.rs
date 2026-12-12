use std::{
    fs::{self, File, OpenOptions},
    io,
    path::Path,
};

use fs2::FileExt;

pub fn acquire() -> io::Result<Option<File>> {
    let config = dirs::config_dir()
        .ok_or_else(|| io::Error::other("Could not locate the configuration directory"))?;
    acquire_at(&config.join("InterFire").join("ui.lock"))
}

fn acquire_at(path: &Path) -> io::Result<Option<File>> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("Instance lock path has no parent"))?;
    fs::create_dir_all(parent)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    match FileExt::try_lock_exclusive(&file) {
        Ok(()) => Ok(Some(file)),
        Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_handle_holds_the_lock() {
        let directory = std::env::temp_dir().join(format!(
            "interfire-instance-lock-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let path = directory.join("ui.lock");
        let first = acquire_at(&path).unwrap().unwrap();
        assert!(acquire_at(&path).unwrap().is_none());
        drop(first);
        assert!(acquire_at(&path).unwrap().is_some());
        fs::remove_dir_all(directory).unwrap();
    }
}
