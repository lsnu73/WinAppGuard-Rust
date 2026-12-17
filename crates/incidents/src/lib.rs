//! P8 事件链纯领域逻辑：TelemetryBus、IncidentEngine 与导出。

mod bus;
mod engine;
mod export;

pub use bus::{TelemetryBus, TelemetryBusStats};
pub use engine::{
    IncidentEngine, IncidentEngineOptions, IncidentStats, ProcessIdentity, TelemetryEvent,
};
pub use export::{export_incident_json, export_incident_markdown, verdict_incident};

#[cfg(test)]
mod tests;
