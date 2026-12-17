//! P7 IDS 纯领域逻辑：FlowCollector、规则引擎与 ThreatFox IOC。

mod analyzer;
mod ioc;

pub use analyzer::{DnsObservation, FlowObservation, IdsAnalyzer, IdsFinding};
pub use ioc::{IocError, IocMatch, ThreatFoxIocStore};
