//! Built-in templates. Each one is a TOML file under `templates/`,
//! compiled in behind its own cargo feature, so a build can leave out rules it
//! must not carry.

use crate::{ConfigError, RawTemplate};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Template {
    pub name: &'static str,
    /// The template's TOML text, for showing or copying into a config file.
    pub source: &'static str,
}

const BUILT_IN: &[Template] = &[
    #[cfg(feature = "template-pairing")]
    Template { name: "pairing", source: include_str!("../../../templates/pairing.toml") },
    #[cfg(feature = "template-sideinstall")]
    Template { name: "sideinstall", source: include_str!("../../../templates/sideinstall.toml") },
];

/// The templates this build carries.
pub fn templates() -> &'static [Template] {
    BUILT_IN
}

pub fn template(name: &str) -> Option<&'static Template> {
    BUILT_IN.iter().find(|t| t.name == name)
}

impl Template {
    /// One line saying what the template is for.
    pub fn description(&self) -> String {
        self.parse().map(|t| t.description).unwrap_or_default()
    }

    pub(crate) fn parse(&self) -> Result<RawTemplate, ConfigError> {
        toml::from_str(self.source).map_err(|e| ConfigError::Syntax(e.to_string()))
    }
}
