//! Compiled locale catalog shared across `openlogi-desktop`, `openlogi-overlay`,
//! and `openlogi-agent`.
//!
//! `build.rs` compiles `crates/openlogi-ui/locales/*.toml` once into sorted
//! static slices in `.rodata`. Lookups run via binary search with zero heap
//! allocation and avoid `rust_i18n::i18n!`'s monolithic `HashMap::insert`
//! initializer, which otherwise explodes LLVM compile time and memory.

use std::borrow::Cow;

use rust_i18n::Backend;

include!(concat!(env!("OUT_DIR"), "/i18n_catalog.rs"));

/// Zero-allocation [`rust_i18n::Backend`] backed by sorted static slices.
pub struct SharedCatalog;

impl SharedCatalog {
    fn locale_entries(locale: &str) -> Option<&'static [(&'static str, &'static str)]> {
        let index = CATALOG
            .binary_search_by_key(&locale, |&(code, _)| code)
            .ok()?;
        CATALOG.get(index).map(|&(_, entries)| entries)
    }
}

impl Backend for SharedCatalog {
    fn available_locales(&self) -> Vec<Cow<'_, str>> {
        CATALOG
            .iter()
            .map(|&(locale, _)| Cow::Borrowed(locale))
            .collect()
    }

    fn translate(&self, locale: &str, key: &str) -> Option<Cow<'_, str>> {
        let entries = Self::locale_entries(locale)?;
        let index = entries.binary_search_by_key(&key, |&(k, _)| k).ok()?;
        entries.get(index).map(|&(_, value)| Cow::Borrowed(value))
    }

    fn messages_for_locale(&self, locale: &str) -> Option<Vec<(Cow<'_, str>, Cow<'_, str>)>> {
        let entries = Self::locale_entries(locale)?;
        Some(
            entries
                .iter()
                .map(|&(k, v)| (Cow::Borrowed(k), Cow::Borrowed(v)))
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::collections::BTreeSet;

    use openlogi_core::locale::SUPPORTED;
    use rust_i18n::Backend as _;

    use super::SharedCatalog;

    #[test]
    fn available_locales_match_supported_catalogs() {
        let available: BTreeSet<String> = SharedCatalog
            .available_locales()
            .into_iter()
            .map(Cow::into_owned)
            .collect();
        let supported: BTreeSet<String> =
            SUPPORTED.iter().map(|&(code, _)| code.to_owned()).collect();
        assert_eq!(available, supported);
    }

    #[test]
    fn lookup_returns_borrowed_static_entries_and_misses_cleanly() {
        assert!(matches!(
            SharedCatalog.translate("en", "app.settings"),
            Some(Cow::Borrowed(text)) if !text.is_empty()
        ));
        assert_eq!(
            SharedCatalog.translate("cs", "pairing.add_device"),
            Some(Cow::Borrowed("Přidat zařízení"))
        );
        assert_eq!(SharedCatalog.translate("xx-ZZ", "app.settings"), None);
        assert_eq!(SharedCatalog.translate("en", "nonexistent.key"), None);
    }
}
