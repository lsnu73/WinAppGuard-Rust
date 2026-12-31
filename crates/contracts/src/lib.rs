//! 跨进程契约：服务名、协议帧、命令目录与权限策略。
//!
//! 这一层只放纯数据和纯逻辑（外加一个最小的命名管道客户端），
//! 不依赖 `core` / `wfp` / 服务实现。

pub mod client;
pub mod commands;
pub mod dnsmon;
pub mod error;
pub mod features;
pub mod ids;
pub mod incidents;
pub mod iprange;
pub mod network;
pub mod policy;
pub mod process;
pub mod prompt;
pub mod protected;
pub mod protocol;
pub mod records;
pub mod rules;
pub mod security;
pub mod traffic;

pub use client::{ClientError, PipeClient};
pub use dnsmon::*;
pub use error::ErrorCode;
pub use features::*;
pub use ids::*;
pub use incidents::*;
pub use iprange::*;
pub use network::*;
pub use policy::{AccessLevel, CatalogError, CommandDecl, CommandPolicyTable, RegisteredCommand};
pub use process::*;
pub use prompt::*;
pub use protected::{
    global_signer, request_signing_bytes, set_global_signer, AuthChallengeResponse,
    AuthCheckResponse, RequestSigner,
};
pub use protocol::{
    read_frame, write_frame, AuthEnvelope, FrameError, ModuleState, ModuleStatus, ServiceRequest,
    ServiceResponse, StatusPayload,
};
pub use records::*;
pub use rules::{
    rule_invalid_program_paths, RuleAddRequest, RuleClearRequest, RuleConflictDto,
    RuleDeleteForGroupRequest, RuleDeleteForProgramRequest, RuleDeleteInvalidProgramRequest,
    RuleDeleteRequest, RuleDto,
    RuleExportRequest, RuleExportResult, RuleFolderRequest, RuleImportRequest, RulePolicyRequest,
    RuleSetEnabledRequest, RuleSetGroupRequest, RuleWriteResult, RulesView, StrictCommandRequest,
    StrictStatusResult,
};
pub use security::*;
pub use traffic::*;

/// 协议版本。Rust 重写作为新大版本，从 5 开始；命令名保持与原版语义一致。
pub const PROTOCOL_VERSION: u32 = 5;

/// 控制面命名管道。
pub const PIPE_NAME: &str = r"\\.\pipe\WinAppGuard.Control.v5";

/// Windows 服务名（与安装器/SCM 交互用）。
pub const SERVICE_NAME: &str = "WinAppGuardSvc";

/// 服务显示名。
pub const SERVICE_DISPLAY_NAME: &str = "WinAppGuard 防护服务";

/// 服务描述。
pub const SERVICE_DESCRIPTION: &str =
    "WinAppGuard 的核心后台防护服务，是 WinAppGuard 防火墙的正常组成部分，不是病毒或恶意软件，请勿禁用或删除。它负责把允许/阻止规则写入 Windows 过滤平台（WFP）并持续执行，提供默认拒绝的白名单防火墙、首次联网询问、进程联网权限管理、连接与流量统计、安全检测与日志记录等功能。停止该服务后，白名单默认拦截、首次联网询问、运行期封禁与记录统计将停止工作。";

/// 服务数据目录名（位于 `%ProgramData%` 下）与界面数据目录名（位于 `%LOCALAPPDATA%` 下）。
pub const DATA_DIR_NAME: &str = "WinAppGuard";

/// 界面程序自身版本。
pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");
