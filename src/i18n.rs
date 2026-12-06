use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU8, Ordering};

/// Supported UI / CLI display languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Language {
    #[serde(rename = "zh-CN", alias = "ZhCn")]
    ZhCn,
    #[serde(rename = "en", alias = "En")]
    En,
}

impl Language {
    pub fn code(self) -> &'static str {
        match self {
            Language::ZhCn => "zh-CN",
            Language::En => "en",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Language::ZhCn => "简体中文",
            Language::En => "English",
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Language::ZhCn => 0,
            Language::En => 1,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => Language::En,
            _ => Language::ZhCn,
        }
    }
}

static ACTIVE_LANGUAGE: AtomicU8 = AtomicU8::new(0);

/// Get the currently active application language.
pub fn current_language() -> Language {
    Language::from_u8(ACTIVE_LANGUAGE.load(Ordering::Relaxed))
}

/// Set the currently active application language.
pub fn set_language(lang: Language) {
    ACTIVE_LANGUAGE.store(lang.to_u8(), Ordering::Relaxed);
}

/// Returns `true` when English is active.
pub fn is_en() -> bool {
    current_language() == Language::En
}

/// Pick the localized static string for the active language.
#[inline]
pub fn tr(zh: &'static str, en: &'static str) -> &'static str {
    match current_language() {
        Language::ZhCn => zh,
        Language::En => en,
    }
}

/// Pick the localized static string for a specific language.
#[inline]
pub fn tr_lang(lang: Language, zh: &'static str, en: &'static str) -> &'static str {
    match lang {
        Language::ZhCn => zh,
        Language::En => en,
    }
}

/// Determine initial language from OS locale name (e.g. `zh-CN`, `en-US`),
/// country/region ISO code (e.g. `CN`, `TW`, `HK`, `MO`, `US`), and optional Windows UI LANGID.
pub fn language_from_system_hints(
    locale_name: Option<&str>,
    geo_name: Option<&str>,
    ui_lang_id: Option<u16>,
) -> Language {
    // 1. Check Windows regional format / locale name (e.g. "zh-CN", "zh-Hans-CN", "zh-TW", "en-CN")
    if let Some(loc) = locale_name {
        let lower = loc.trim().to_ascii_lowercase().replace('_', "-");
        if !lower.is_empty() {
            let parts: Vec<&str> = lower.split('-').collect();
            if parts.first() == Some(&"zh") {
                return Language::ZhCn;
            }
            if parts
                .iter()
                .skip(1)
                .any(|p| matches!(*p, "cn" | "tw" | "hk" | "mo"))
            {
                return Language::ZhCn;
            }
        }
    }

    // 2. Check Windows Country/Region setting (ISO 3166-1 alpha-2 via GetUserDefaultGeoName)
    if let Some(geo) = geo_name {
        let upper = geo.trim().to_ascii_uppercase();
        if matches!(upper.as_str(), "CN" | "TW" | "HK" | "MO") {
            return Language::ZhCn;
        }
    }

    // 3. Fallback to Windows UI primary language ID (LANG_CHINESE == 0x04)
    if let Some(lang_id) = ui_lang_id {
        if (lang_id & 0x03FF) == 0x04 {
            return Language::ZhCn;
        }
    }

    Language::En
}

/// Detect the initial language from the current operating system's region/locale settings.
pub fn detect_system_language() -> Language {
    #[cfg(windows)]
    {
        let (locale, geo, ui_lang) = query_windows_locale_and_region();
        language_from_system_hints(locale.as_deref(), geo.as_deref(), ui_lang)
    }
    #[cfg(not(windows))]
    {
        let env_loc = std::env::var("LC_ALL")
            .or_else(|_| std::env::var("LANG"))
            .ok();
        let cleaned = env_loc
            .as_deref()
            .map(|s| s.split('.').next().unwrap_or(s));
        language_from_system_hints(cleaned, None, None)
    }
}

#[cfg(windows)]
fn query_windows_locale_and_region() -> (Option<String>, Option<String>, Option<u16>) {
    use windows::Win32::Globalization::{
        GetUserDefaultGeoName, GetUserDefaultLocaleName, GetUserDefaultUILanguage,
    };

    const LOCALE_NAME_MAX_LEN: usize = 85;

    unsafe {
        let mut loc_buf = vec![0u16; LOCALE_NAME_MAX_LEN];
        let loc_len = GetUserDefaultLocaleName(&mut loc_buf);
        let locale = if loc_len > 1 {
            let s = String::from_utf16_lossy(&loc_buf[..(loc_len as usize - 1)]);
            let trimmed = s.trim_end_matches('\0').to_string();
            (!trimmed.is_empty()).then_some(trimmed)
        } else {
            None
        };

        let mut geo_buf = vec![0u16; 16];
        let geo_len = GetUserDefaultGeoName(&mut geo_buf);
        let geo = if geo_len > 1 {
            let s = String::from_utf16_lossy(&geo_buf[..(geo_len as usize - 1)]);
            let trimmed = s.trim_end_matches('\0').to_string();
            (!trimmed.is_empty()).then_some(trimmed)
        } else {
            None
        };

        let ui_lang = GetUserDefaultUILanguage();
        let ui_lang_opt = (ui_lang != 0).then_some(ui_lang);

        (locale, geo, ui_lang_opt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_chinese_from_locale_or_region() {
        assert_eq!(
            language_from_system_hints(Some("zh-CN"), Some("CN"), Some(0x0804)),
            Language::ZhCn
        );
        assert_eq!(
            language_from_system_hints(Some("zh-Hans-SG"), Some("SG"), Some(0x0409)),
            Language::ZhCn
        );
        assert_eq!(
            language_from_system_hints(Some("zh-TW"), Some("TW"), Some(0x0404)),
            Language::ZhCn
        );
        // English UI but system region is China -> Chinese
        assert_eq!(
            language_from_system_hints(Some("en-US"), Some("CN"), Some(0x0409)),
            Language::ZhCn
        );
        assert_eq!(
            language_from_system_hints(Some("en-CN"), Some("US"), Some(0x0409)),
            Language::ZhCn
        );
        // Fallback to Chinese UI LANGID
        assert_eq!(
            language_from_system_hints(None, None, Some(0x0804)),
            Language::ZhCn
        );
    }

    #[test]
    fn defaults_to_english_for_non_chinese_regions() {
        assert_eq!(
            language_from_system_hints(Some("en-US"), Some("US"), Some(0x0409)),
            Language::En
        );
        assert_eq!(
            language_from_system_hints(Some("ja-JP"), Some("JP"), Some(0x0411)),
            Language::En
        );
        assert_eq!(
            language_from_system_hints(Some("de-DE"), Some("DE"), Some(0x0407)),
            Language::En
        );
        assert_eq!(language_from_system_hints(None, None, None), Language::En);
    }
}
