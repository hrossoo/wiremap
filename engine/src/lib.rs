//! Wiremap's engine: it reads packet captures and device configuration files and builds
//! a model of the network they describe.
//!
//! Dissection is delegated to Wireshark's `tshark`, which is why Wiremap understands as
//! many protocols as Wireshark does. The engine's own work is identity resolution
//! (which address belongs to which device), aggregation into flows, links and a
//! timeline, and the rules that flag misconfigurations.

pub mod api;
pub mod auth;
pub mod build;
pub mod capture;
pub mod configflags;
pub mod configmerge;
pub mod configs;
pub mod devicetype;
pub mod export;
pub mod extract;
pub mod fixtures;
pub mod flags;
pub mod geo;
pub mod hash;
pub mod ingest;
pub mod model;
pub mod objects;
pub mod paths;
pub mod protocols;
pub mod session;
pub mod tools;
pub mod util;
pub mod zones;

/// The steps that turn a freshly built model into the one the interface sees.
///
/// Geolocation, device kinds and configuration merging happen before this; these two are
/// last because they read everything else: the zones a host belongs to depend on what
/// kind of device it is, and the protocol groups depend on the finished flow list.
pub fn finish_model(model: &mut model::Model) {
    zones::annotate(model);
    protocols::annotate(model);
}
