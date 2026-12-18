pub mod audit;
#[cfg(windows)]
pub mod env_monitor;
#[cfg(windows)]
pub mod usb;
#[cfg(windows)]
pub mod windows;

#[derive(Debug, Clone)]
pub enum TrayEvent {
    SwitchProfile(String),
    Deactivate,
    OpenWindow,
    ExitApp,
}

#[derive(Debug, Clone)]
pub struct TrayProfileItem {
    pub id: String,
    pub name: String,
    pub is_active: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TrayStateSnapshot {
    pub status_text: String,
    pub profiles: Vec<TrayProfileItem>,
    pub has_active: bool,
}
