use crate::policy::{AccessLevel, CommandDecl};

/// 握手命令（P9 受保护模式接入签名后真正实现；P0 防御性拒绝）。
pub const AUTH_CHALLENGE: &str = "auth.challenge";
pub const PING: &str = "ping";
pub const STATUS: &str = "status";

/// 新程序隔离命令：唯一允许 `OwnerTemporaryWfp` 策略的命令前缀（P4 实现）。
pub const GUARD_NEW_PROGRAM_BLOCK: &str = "guard.new-program.block";
pub const GUARD_NEW_PROGRAM_RELEASE: &str = "guard.new-program.release";

/// 当前协议版本声明的全部命令。`ServiceCatalog` 启动时会校验
/// “声明命令集合 == 已注册 Handler 集合”。
pub const DECLARED_COMMANDS: &[CommandDecl] = &[
    CommandDecl::new(AUTH_CHALLENGE, "control-plane", AccessLevel::Read),
    CommandDecl::new(PING, "system", AccessLevel::Read),
    CommandDecl::new(STATUS, "system", AccessLevel::Read),
];

pub fn declared_commands() -> &'static [CommandDecl] {
    DECLARED_COMMANDS
}

pub fn is_guard_new_program_command(name: &str) -> bool {
    name == GUARD_NEW_PROGRAM_BLOCK || name == GUARD_NEW_PROGRAM_RELEASE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_commands_are_exposed_verbatim() {
        assert_eq!(declared_commands(), DECLARED_COMMANDS);
        assert_eq!(declared_commands().len(), 3);
        assert!(declared_commands().iter().any(|c| c.name == STATUS));
        assert!(declared_commands().iter().all(|c| !c.name.is_empty()));
    }

    #[test]
    fn guard_new_program_predicate_matches_exact_names_only() {
        assert!(is_guard_new_program_command(GUARD_NEW_PROGRAM_BLOCK));
        assert!(is_guard_new_program_command(GUARD_NEW_PROGRAM_RELEASE));
        assert!(!is_guard_new_program_command("guard.new-program"));
        assert!(!is_guard_new_program_command(
            "guard.new-program.block.extra"
        ));
        assert!(!is_guard_new_program_command(""));
        assert!(!is_guard_new_program_command(STATUS));
    }
}
