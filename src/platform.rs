//! The node platforms that package the service (umbrelOS, StartOS), and
//! what their packages declare about where it runs.
//!
//! None of this is guessed. An Electrum server on a private address may be
//! the platform's own, on the same machine, or a server across the LAN; a
//! port next to the service may be the platform's dashboard or anything
//! else. Only the package knows, so it says so in `DEADHOP_PLATFORM` and the
//! settings below, and the service then speaks of that platform's settings
//! instead of a host's environment. Each of them is refused without
//! `DEADHOP_PLATFORM`, so that no other host sets one by accident.

use rmcp::schemars::{self, JsonSchema};
use serde::Serialize;

use crate::error::{Error, Result};
use deadhop_netengine::privacy::PlatformFacts;

/// A node platform the service is packaged for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Umbrel,
    Startos,
}

/// The Electrum servers a platform runs, which its package may declare on
/// the same machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Indexer {
    Electrs,
    Fulcrum,
}

impl Indexer {
    fn label(self) -> &'static str {
        match self {
            Indexer::Electrs => "electrs",
            Indexer::Fulcrum => "Fulcrum",
        }
    }
}

/// What the package declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    pub kind: Kind,
    /// `DEADHOP_ELECTRUM_ON_DEVICE`: the Electrum server is the platform's
    /// own, on this machine. Never set for a server the operator entered.
    pub electrum_on_device: Option<Indexer>,
    /// `DEADHOP_TOR_PROXY`: the platform's Tor SOCKS proxy, when it has one.
    pub tor_proxy: Option<String>,
    /// `DEADHOP_USE_TOR`: every relay goes through that proxy, and the
    /// proxies are locked (Relays through Tor, in the package's settings).
    pub use_tor: bool,
    /// `DEADHOP_EXPECTED_LISTENERS`: ports the package runs next to the
    /// service on purpose, as `8080:dashboard`.
    pub expected_listeners: Vec<(u16, String)>,
}

/// The settings that only a platform's package may set.
const PACKAGE_SETTINGS: [&str; 4] = [
    "DEADHOP_ELECTRUM_ON_DEVICE",
    "DEADHOP_TOR_PROXY",
    "DEADHOP_USE_TOR",
    "DEADHOP_EXPECTED_LISTENERS",
];

impl Platform {
    /// The platform from the environment, or `None` on any other host.
    pub fn from_lookup(get: &dyn Fn(&str) -> Option<String>) -> Result<Option<Self>> {
        let kind = match get("DEADHOP_PLATFORM").as_deref() {
            None => {
                if let Some(k) = PACKAGE_SETTINGS.iter().find(|k| get(k).is_some()) {
                    return Err(Error::Config(format!(
                        "{k} is set by a node platform's package, together with DEADHOP_PLATFORM"
                    )));
                }
                return Ok(None);
            }
            Some("umbrel") => Kind::Umbrel,
            Some("startos") => Kind::Startos,
            Some(o) => {
                return Err(Error::Config(format!(
                    "DEADHOP_PLATFORM: '{o}' is not umbrel or startos"
                )))
            }
        };
        let electrum_on_device = match get("DEADHOP_ELECTRUM_ON_DEVICE").as_deref() {
            None => None,
            Some("electrs") => Some(Indexer::Electrs),
            Some("fulcrum") => Some(Indexer::Fulcrum),
            Some(o) => {
                return Err(Error::Config(format!(
                    "DEADHOP_ELECTRUM_ON_DEVICE: '{o}' is not electrs or fulcrum"
                )))
            }
        };
        let tor_proxy = get("DEADHOP_TOR_PROXY");
        if let Some(url) = &tor_proxy {
            match crate::relay::parse_proxy(url) {
                Ok(Some(spec)) if spec.kind == deadhop_net::relay::ProxyKind::Socks5 => {}
                _ => {
                    return Err(Error::Config(format!(
                        "DEADHOP_TOR_PROXY: '{url}' is not a socks5:// address"
                    )))
                }
            }
        }
        let use_tor = get("DEADHOP_USE_TOR").map_or(Ok(false), |v| crate::config::parse_bool("DEADHOP_USE_TOR", &v))?;
        if use_tor {
            if tor_proxy.is_none() {
                return Err(Error::Config(match kind {
                    Kind::Startos => "DEADHOP_USE_TOR needs the Tor service: install it from the Marketplace".into(),
                    Kind::Umbrel => "DEADHOP_USE_TOR needs DEADHOP_TOR_PROXY, which the package sets".into(),
                }));
            }
            if let Some(k) = ["DEADHOP_PROXY", "DEADHOP_PROXIES"].iter().find(|k| get(k).is_some()) {
                return Err(Error::Config(format!(
                    "DEADHOP_USE_TOR and {k} both name the relay proxy: set one"
                )));
            }
        }
        let mut expected_listeners = Vec::new();
        for item in get("DEADHOP_EXPECTED_LISTENERS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let bad = || Error::Config(format!("DEADHOP_EXPECTED_LISTENERS: '{item}' is not port:name"));
            let (port, name) = item.split_once(':').ok_or_else(bad)?;
            let port = port.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(bad)?;
            let plain = |c: char| c.is_ascii_lowercase() || c == ' ' || c == '-';
            if name.is_empty() || name.len() > 32 || !name.chars().all(plain) {
                return Err(bad());
            }
            expected_listeners.push((port, name.to_string()));
        }
        Ok(Some(Platform {
            kind,
            electrum_on_device,
            tor_proxy,
            use_tor,
            expected_listeners,
        }))
    }

    /// The proxy the environment names for relays, when Relays through Tor is on.
    pub fn relay_proxy(&self) -> Option<&str> {
        self.use_tor.then_some(self.tor_proxy.as_deref()).flatten()
    }

    fn name(&self) -> &'static str {
        match self.kind {
            Kind::Umbrel => "umbrelOS",
            Kind::Startos => "StartOS",
        }
    }

    fn machine(&self) -> &'static str {
        match self.kind {
            Kind::Umbrel => "device",
            Kind::Startos => "server",
        }
    }

    /// Where operators change the package's settings.
    fn settings_place(&self) -> &'static str {
        match self.kind {
            Kind::Umbrel => "the app's settings in umbrelOS (right-click its icon, then Settings)",
            Kind::Startos => "deadhop payments, Actions, Configure",
        }
    }

    /// Where operators choose the Electrum server, when the package has a form for it.
    pub fn indexer_place(&self) -> Option<&'static str> {
        match self.kind {
            Kind::Umbrel => None,
            Kind::Startos => Some("deadhop payments, Actions, Choose indexer"),
        }
    }

    /// What the privacy audit needs to know.
    pub fn facts(&self) -> PlatformFacts {
        PlatformFacts {
            name: self.name().into(),
            machine: self.machine().into(),
            settings_place: self.settings_place().into(),
            indexer_place: self.indexer_place().map(str::to_string),
            electrum_on_device: self.electrum_on_device.map(|i| i.label().to_string()),
            tor_proxy: self.tor_proxy.clone(),
            tor_missing: match self.kind {
                Kind::Startos => Some("Install the Tor service from the Marketplace".into()),
                Kind::Umbrel => None,
            },
            use_tor: self.use_tor,
            expected_listeners: self.expected_listeners.clone(),
            host_ports_fix: match self.kind {
                Kind::Umbrel => "umbrelOS serves the dashboard on your LAN through its app proxy. Check that your \
                                 router forwards no port to this device."
                    .into(),
                Kind::Startos => {
                    "The dashboard's interface page in StartOS lists every address it is reachable at.".into()
                }
            },
        }
    }

    /// What the dashboard is told.
    pub fn view(&self) -> PlatformView {
        PlatformView {
            id: self.kind,
            name: self.name().into(),
            machine: self.machine().into(),
            settings_place: self.settings_place().into(),
            indexer_place: self.indexer_place().map(str::to_string),
            electrum_on_device: self.electrum_on_device.map(|i| i.label().to_string()),
            tor_proxy: self.tor_proxy.clone(),
            use_tor: self.use_tor,
        }
    }
}

/// The node platform running the service, as the dashboard shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlatformView {
    /// `umbrel` or `startos`.
    pub id: Kind,
    /// As in "umbrelOS".
    pub name: String,
    /// What the machine is called there: `device` or `server`.
    pub machine: String,
    /// Where operators change the package's settings.
    pub settings_place: String,
    /// Where they choose the Electrum server, when the package has a form for it.
    pub indexer_place: Option<String>,
    /// The platform's own Electrum server on this machine, when the package declares one.
    pub electrum_on_device: Option<String>,
    /// The platform's Tor SOCKS proxy, when it has one.
    pub tor_proxy: Option<String>,
    /// Relays through Tor is on: the proxies are the platform's Tor and locked.
    pub use_tor: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn load(pairs: &[(&str, &str)]) -> Result<Option<Platform>> {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Platform::from_lookup(&|k| m.get(k).cloned())
    }

    fn err(pairs: &[(&str, &str)]) -> String {
        load(pairs).unwrap_err().to_string()
    }

    #[test]
    fn only_a_package_declares_a_platform_and_what_it_runs() {
        assert_eq!(load(&[]).unwrap(), None);
        assert!(err(&[("DEADHOP_USE_TOR", "true")]).contains("DEADHOP_USE_TOR is set by a node platform's package"));
        assert!(err(&[("DEADHOP_PLATFORM", "docker")]).contains("not umbrel or startos"));
        let p = load(&[
            ("DEADHOP_PLATFORM", "umbrel"),
            ("DEADHOP_ELECTRUM_ON_DEVICE", "electrs"),
            ("DEADHOP_TOR_PROXY", "socks5://10.21.21.11:9050"),
            ("DEADHOP_USE_TOR", "true"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(p.kind, Kind::Umbrel);
        assert_eq!(p.relay_proxy(), Some("socks5://10.21.21.11:9050"));
        let f = p.facts();
        assert_eq!((f.name.as_str(), f.machine.as_str()), ("umbrelOS", "device"));
        assert_eq!(f.electrum_on_device.as_deref(), Some("electrs"));
        assert_eq!((f.indexer_place, f.tor_missing), (None, None));
        assert!(f.host_ports_fix.contains("router"));
        let v = p.view();
        assert!(v.use_tor && v.settings_place.contains("umbrelOS"));

        let p = load(&[
            ("DEADHOP_PLATFORM", "startos"),
            ("DEADHOP_ELECTRUM_ON_DEVICE", "fulcrum"),
            ("DEADHOP_EXPECTED_LISTENERS", " 8080:dashboard , "),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(p.relay_proxy(), None);
        assert_eq!(p.expected_listeners, vec![(8080, "dashboard".to_string())]);
        let f = p.facts();
        assert_eq!(f.electrum_on_device.as_deref(), Some("Fulcrum"));
        assert_eq!(
            f.indexer_place.as_deref(),
            Some("deadhop payments, Actions, Choose indexer")
        );
        assert!(f.tor_missing.is_some() && f.host_ports_fix.contains("interface page"));
        assert_eq!(p.view().machine, "server");
    }

    #[test]
    fn what_a_package_declares_is_checked() {
        let on = |extra: &[(&'static str, &'static str)]| {
            let mut v = vec![("DEADHOP_PLATFORM", "startos")];
            v.extend_from_slice(extra);
            err(&v)
        };
        assert!(on(&[("DEADHOP_ELECTRUM_ON_DEVICE", "yes")]).contains("not electrs or fulcrum"));
        assert!(on(&[("DEADHOP_TOR_PROXY", "http://10.0.3.1:8080")]).contains("not a socks5://"));
        assert!(on(&[("DEADHOP_TOR_PROXY", "nonsense")]).contains("not a socks5://"));
        assert!(on(&[("DEADHOP_USE_TOR", "maybe")]).contains("not a boolean"));
        assert!(on(&[("DEADHOP_USE_TOR", "true")]).contains("install it from the Marketplace"));
        assert!(err(&[("DEADHOP_PLATFORM", "umbrel"), ("DEADHOP_USE_TOR", "true")]).contains("which the package sets"));
        assert!(on(&[
            ("DEADHOP_USE_TOR", "true"),
            ("DEADHOP_TOR_PROXY", "socks5://10.0.3.1:9050"),
            ("DEADHOP_PROXIES", "socks5://10.0.0.9:1080"),
        ])
        .contains("DEADHOP_USE_TOR and DEADHOP_PROXIES"));
        for bad in ["8080", "x:dashboard", "0:dashboard", "8080:", "8080:Dashboard!"] {
            assert!(
                on(&[("DEADHOP_EXPECTED_LISTENERS", bad)]).contains("is not port:name"),
                "{bad}"
            );
        }
        let long = "8080:".to_string() + &"a".repeat(33);
        let m: HashMap<String, String> = [
            ("DEADHOP_PLATFORM".to_string(), "startos".to_string()),
            ("DEADHOP_EXPECTED_LISTENERS".to_string(), long),
        ]
        .into();
        assert!(Platform::from_lookup(&|k| m.get(k).cloned()).is_err());
    }
}
