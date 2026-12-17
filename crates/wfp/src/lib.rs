//! WFP 引擎封装：子层、过滤器、确定性 key、程序校验与 DACL 巡检。

pub mod block_events;
pub mod dacl;
pub mod engine;
pub mod error;
pub mod first_request;
pub mod guid;
pub mod naming;
pub mod protection;
pub mod strict;

pub use block_events::{normalize_process_path, subscribe_block_events, BlockEvent, BlockSubscription};
pub use engine::{
    inbound_ip_filter_key, ip_filter_key, program_filter_key, program_target_filter_key,
    FilterAction, FilterInfo, FilterSpec, SublayerInfo, WfpEngine, INBOUND_LAYERS, OUTBOUND_LAYERS,
};
pub use error::{describe_error_code, WfpError, WfpResult};
pub use first_request::{is_lan_address, lan_ipv4_ranges, lan_ipv6_ranges, FirstRequestSession};
pub use guid::{
    build_filter_key, format_guid, format_guid_braced, guid_eq, guid_is_zero, SUBLAYER_KEY,
    SUBLAYER_WEIGHT, WEIGHT_ALLOW, WEIGHT_ALLOW_TARGET, WEIGHT_BLOCK, WEIGHT_BLOCK_ALL,
};
pub use naming::{
    description_prefix, display_name, feature_of, filter_description, is_our_description,
};
pub use protection::validate_program_path;
pub use strict::{strict_any, StrictAllowItem, StrictAllowSource, StrictSession};
