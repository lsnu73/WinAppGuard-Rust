use crate::commands::is_guard_new_program_command;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// 命令权限等级（对应原版 `CommandPolicy` 的 Read / Write / Alert / OwnerTemporaryWfp）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessLevel {
    /// 任意交互用户可读。
    Read,
    /// 需要提权客户端，或受保护模式所有者签名。
    Write,
    /// 告警元数据命令：提权客户端或受保护模式所有者可调用。
    Alert,
    /// 仅新程序隔离命令可用的特殊策略：允许所有者免提权创建动态 WFP 过滤器。
    OwnerTemporaryWfp,
}

/// 一条协议命令的声明：名字、归属模块、显式权限策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandDecl {
    pub name: &'static str,
    pub module: &'static str,
    pub policy: AccessLevel,
}

impl CommandDecl {
    pub const fn new(name: &'static str, module: &'static str, policy: AccessLevel) -> Self {
        Self {
            name,
            module,
            policy,
        }
    }
}

/// 服务端实际注册的 Handler（用于启动期对账）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredCommand {
    pub name: String,
    pub module: String,
}

impl RegisteredCommand {
    pub fn new(name: impl Into<String>, module: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            module: module.into(),
        }
    }
}

/// 调用方身份。P0 只区分“已连接到受限管道的交互用户”；
/// 提权 / 所有者判定在 P1/P9 接入真实令牌与签名后填充，未判定时保持 false（失败关闭）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientPermissions {
    pub interactive: bool,
    pub elevated: bool,
    pub owner: bool,
}

impl ClientPermissions {
    /// 管道 DACL 已限定为交互用户可连；读命令默认放行。
    pub const fn interactive_user() -> Self {
        Self {
            interactive: true,
            elevated: false,
            owner: false,
        }
    }

    pub const fn elevated_admin() -> Self {
        Self {
            interactive: true,
            elevated: true,
            owner: true,
        }
    }

    pub const fn owner_unelevated() -> Self {
        Self {
            interactive: true,
            elevated: false,
            owner: true,
        }
    }

    pub const fn allows(&self, level: AccessLevel) -> bool {
        match level {
            AccessLevel::Read => self.interactive,
            AccessLevel::Write => self.elevated || self.owner,
            AccessLevel::Alert => self.elevated || self.owner,
            AccessLevel::OwnerTemporaryWfp => self.owner,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    DuplicateDeclaration(String),
    InvalidOwnerTemporaryWfp(String),
    DuplicateRegistration(String),
    UnknownRegistration(String),
    MissingHandler(String),
    ModuleMismatch {
        command: String,
        declared: String,
        registered: String,
    },
    EmptyCommandName,
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateDeclaration(c) => write!(f, "命令 {c} 被重复声明"),
            Self::InvalidOwnerTemporaryWfp(c) => {
                write!(f, "命令 {c} 不允许使用 OwnerTemporaryWfp 策略")
            }
            Self::DuplicateRegistration(c) => write!(f, "命令 {c} 被重复注册"),
            Self::UnknownRegistration(c) => write!(f, "命令 {c} 未在协议中声明"),
            Self::MissingHandler(c) => write!(f, "命令 {c} 缺少 Handler"),
            Self::ModuleMismatch {
                command,
                declared,
                registered,
            } => write!(
                f,
                "命令 {command} 模块不一致：声明为 {declared}，注册为 {registered}"
            ),
            Self::EmptyCommandName => write!(f, "命令名不能为空"),
        }
    }
}

impl std::error::Error for CatalogError {}

/// 命令 → 策略表。唯一注册点，启动期校验。
#[derive(Debug, Clone, Default)]
pub struct CommandPolicyTable {
    entries: BTreeMap<String, CommandDecl>,
}

impl CommandPolicyTable {
    pub fn from_declared(declared: &[CommandDecl]) -> Result<Self, Vec<CatalogError>> {
        let mut errors = Vec::new();
        let mut entries = BTreeMap::new();

        for decl in declared {
            if decl.name.is_empty() {
                errors.push(CatalogError::EmptyCommandName);
                continue;
            }

            if decl.policy == AccessLevel::OwnerTemporaryWfp
                && !is_guard_new_program_command(decl.name)
            {
                errors.push(CatalogError::InvalidOwnerTemporaryWfp(
                    decl.name.to_string(),
                ));
            }

            if entries.insert(decl.name.to_string(), *decl).is_some() {
                errors.push(CatalogError::DuplicateDeclaration(decl.name.to_string()));
            }
        }

        if errors.is_empty() {
            Ok(Self { entries })
        } else {
            Err(errors)
        }
    }

    /// 对账：声明命令恰好一个 Handler、无协议外 Handler、模块一致、策略合法。
    pub fn validate_against(
        &self,
        registered: &[RegisteredCommand],
    ) -> Result<(), Vec<CatalogError>> {
        let mut errors = Vec::new();
        let mut seen: BTreeMap<&str, &str> = BTreeMap::new();

        for reg in registered {
            if seen
                .insert(reg.name.as_str(), reg.module.as_str())
                .is_some()
            {
                errors.push(CatalogError::DuplicateRegistration(reg.name.clone()));
                continue;
            }

            match self.entries.get(&reg.name) {
                None => errors.push(CatalogError::UnknownRegistration(reg.name.clone())),
                Some(decl) if decl.module != reg.module => {
                    errors.push(CatalogError::ModuleMismatch {
                        command: reg.name.clone(),
                        declared: decl.module.to_string(),
                        registered: reg.module.clone(),
                    })
                }
                Some(_) => {}
            }
        }

        for name in self.entries.keys() {
            if !seen.contains_key(name.as_str()) {
                errors.push(CatalogError::MissingHandler(name.clone()));
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    pub fn policy_for(&self, command: &str) -> Option<CommandDecl> {
        self.entries.get(command).copied()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::DECLARED_COMMANDS;

    fn decl(name: &'static str, module: &'static str, policy: AccessLevel) -> CommandDecl {
        CommandDecl::new(name, module, policy)
    }

    #[test]
    fn declared_commands_form_valid_table() {
        let table = CommandPolicyTable::from_declared(DECLARED_COMMANDS).unwrap();
        assert_eq!(table.len(), DECLARED_COMMANDS.len());
        assert_eq!(
            table.policy_for("status").unwrap().policy,
            AccessLevel::Read
        );
    }

    #[test]
    fn duplicate_declaration_rejected() {
        let errs = CommandPolicyTable::from_declared(&[
            decl("ping", "system", AccessLevel::Read),
            decl("ping", "system", AccessLevel::Read),
        ])
        .unwrap_err();
        assert!(errs
            .iter()
            .any(|e| matches!(e, CatalogError::DuplicateDeclaration(_))));
    }

    #[test]
    fn owner_temporary_only_for_guard_commands() {
        let errs = CommandPolicyTable::from_declared(&[decl(
            "write.rules.addProgram",
            "rules",
            AccessLevel::OwnerTemporaryWfp,
        )])
        .unwrap_err();
        assert!(errs
            .iter()
            .any(|e| matches!(e, CatalogError::InvalidOwnerTemporaryWfp(_))));

        let ok = CommandPolicyTable::from_declared(&[
            decl(
                "guard.new-program.block",
                "new-program-guard",
                AccessLevel::OwnerTemporaryWfp,
            ),
            decl(
                "guard.new-program.release",
                "new-program-guard",
                AccessLevel::OwnerTemporaryWfp,
            ),
        ])
        .unwrap();
        assert_eq!(ok.len(), 2);
    }

    #[test]
    fn validation_requires_exact_handlers_and_module_match() {
        let table = CommandPolicyTable::from_declared(&[
            decl("ping", "system", AccessLevel::Read),
            decl("status", "system", AccessLevel::Read),
        ])
        .unwrap();

        // 缺少 status、未知命令、模块不一致
        let errs = table
            .validate_against(&[
                RegisteredCommand::new("ping", "rules"),
                RegisteredCommand::new("bogus", "system"),
                RegisteredCommand::new("bogus", "system"),
            ])
            .unwrap_err();
        assert!(errs
            .iter()
            .any(|e| matches!(e, CatalogError::ModuleMismatch { .. })));
        assert!(errs
            .iter()
            .any(|e| matches!(e, CatalogError::UnknownRegistration(_))));
        assert!(errs
            .iter()
            .any(|e| matches!(e, CatalogError::DuplicateRegistration(_))));
        assert!(errs
            .iter()
            .any(|e| matches!(e, CatalogError::MissingHandler(n) if n == "status")));

        table
            .validate_against(&[
                RegisteredCommand::new("ping", "system"),
                RegisteredCommand::new("status", "system"),
            ])
            .unwrap();
    }

    #[test]
    fn access_level_decisions_fail_closed() {
        let user = ClientPermissions::interactive_user();
        assert!(user.allows(AccessLevel::Read));
        assert!(!user.allows(AccessLevel::Write));
        assert!(!user.allows(AccessLevel::Alert));
        assert!(!user.allows(AccessLevel::OwnerTemporaryWfp));

        let owner = ClientPermissions::owner_unelevated();
        assert!(owner.allows(AccessLevel::Write));
        assert!(owner.allows(AccessLevel::Alert));
        assert!(owner.allows(AccessLevel::OwnerTemporaryWfp));

        let admin = ClientPermissions::elevated_admin();
        assert!(admin.allows(AccessLevel::Write));
        assert!(admin.allows(AccessLevel::Alert));
        assert!(admin.allows(AccessLevel::OwnerTemporaryWfp));
    }
}
