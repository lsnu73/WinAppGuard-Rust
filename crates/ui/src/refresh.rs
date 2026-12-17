use std::collections::HashMap;

/// 界面后台刷新任务。每个任务独立节流，且同一任务不会并发重叠。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefreshTask {
    ServiceStatus,
    Connections,
    Rules,
    Audit,
    Dns,
    ConfigIntegrity,
    Traffic,
    AntiScan,
    Lan,
    Ids,
    NetworkDetection,
    Incidents,
    FirstRequestPrompt,
    Profiles,
    DnsMonitor,
}

impl RefreshTask {
    pub const fn interval_ms(self) -> u64 {
        match self {
            RefreshTask::ServiceStatus => 1500,
            RefreshTask::Connections => 1000,
            RefreshTask::Rules => 2000,
            RefreshTask::Audit => 1500,
            RefreshTask::Dns => 2000,
            RefreshTask::ConfigIntegrity => 3000,
            RefreshTask::Traffic => 2000,
            RefreshTask::AntiScan => 1500,
            RefreshTask::Lan => 2000,
            RefreshTask::Ids => 2000,
            RefreshTask::NetworkDetection => 2000,
            RefreshTask::Incidents => 3000,
            RefreshTask::FirstRequestPrompt => 1000,
            RefreshTask::Profiles => 3000,
            RefreshTask::DnsMonitor => 2000,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct TaskState {
    last_run_ms: Option<u64>,
    in_flight: bool,
}

/// 统一刷新调度器：界面每个页面/状态栏共享同一套节流与在途控制。
pub struct UiRefreshScheduler {
    auto_refresh: bool,
    states: HashMap<RefreshTask, TaskState>,
}

impl UiRefreshScheduler {
    pub fn new(auto_refresh: bool) -> Self {
        Self {
            auto_refresh,
            states: HashMap::new(),
        }
    }

    pub fn auto_refresh(&self) -> bool {
        self.auto_refresh
    }

    pub fn set_auto_refresh(&mut self, enabled: bool) {
        self.auto_refresh = enabled;
    }

    pub fn is_in_flight(&self, task: RefreshTask) -> bool {
        self.states
            .get(&task)
            .map(|state| state.in_flight)
            .unwrap_or(false)
    }

    pub fn last_run_ms(&self, task: RefreshTask) -> Option<u64> {
        self.states.get(&task).and_then(|state| state.last_run_ms)
    }

    pub fn should_start(&self, task: RefreshTask, now_ms: u64) -> bool {
        if !self.auto_refresh || self.is_in_flight(task) {
            return false;
        }
        match self.last_run_ms(task) {
            None => true,
            Some(last) => now_ms.saturating_sub(last) >= task.interval_ms(),
        }
    }

    pub fn try_start(&mut self, task: RefreshTask, now_ms: u64) -> bool {
        if !self.should_start(task, now_ms) {
            return false;
        }
        self.mark_started(task, now_ms);
        true
    }

    /// 忽略自动刷新开关的节流启动（用于首次联网请求弹窗等必须后台轮询的任务）。
    pub fn try_start_always(&mut self, task: RefreshTask, now_ms: u64) -> bool {
        if self.is_in_flight(task) {
            return false;
        }
        match self.last_run_ms(task) {
            None => {}
            Some(last) if now_ms.saturating_sub(last) >= task.interval_ms() => {}
            Some(_) => return false,
        }
        self.mark_started(task, now_ms);
        true
    }

    pub fn force_start(&mut self, task: RefreshTask, now_ms: u64) -> bool {
        if self.is_in_flight(task) {
            return false;
        }
        self.mark_started(task, now_ms);
        true
    }

    pub fn mark_started(&mut self, task: RefreshTask, now_ms: u64) {
        let state = self.states.entry(task).or_default();
        state.in_flight = true;
        state.last_run_ms = Some(now_ms);
    }

    pub fn mark_finished(&mut self, task: RefreshTask) {
        if let Some(state) = self.states.get_mut(&task) {
            state.in_flight = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_run_is_immediate_then_throttled() {
        let mut scheduler = UiRefreshScheduler::new(true);
        assert!(scheduler.try_start(RefreshTask::Connections, 0));
        scheduler.mark_finished(RefreshTask::Connections);

        assert!(!scheduler.try_start(RefreshTask::Connections, 500));
        assert!(scheduler.try_start(RefreshTask::Connections, 1000));
    }

    #[test]
    fn tasks_are_throttled_independently() {
        let mut scheduler = UiRefreshScheduler::new(true);
        assert!(scheduler.try_start(RefreshTask::ServiceStatus, 0));
        assert!(scheduler.try_start(RefreshTask::Connections, 0));
        scheduler.mark_finished(RefreshTask::ServiceStatus);
        scheduler.mark_finished(RefreshTask::Connections);

        assert!(scheduler.try_start(RefreshTask::Connections, 1000));
        assert!(!scheduler.try_start(RefreshTask::ServiceStatus, 1000));
        assert!(scheduler.try_start(RefreshTask::ServiceStatus, 1500));
    }

    #[test]
    fn in_flight_task_never_overlaps() {
        let mut scheduler = UiRefreshScheduler::new(true);
        assert!(scheduler.try_start(RefreshTask::Connections, 0));
        assert!(scheduler.is_in_flight(RefreshTask::Connections));
        assert!(!scheduler.try_start(RefreshTask::Connections, 5000));
        assert!(!scheduler.force_start(RefreshTask::Connections, 5000));

        scheduler.mark_finished(RefreshTask::Connections);
        assert!(!scheduler.is_in_flight(RefreshTask::Connections));
        assert!(scheduler.try_start(RefreshTask::Connections, 5000));
    }

    #[test]
    fn auto_refresh_off_blocks_scheduled_but_not_manual() {
        let mut scheduler = UiRefreshScheduler::new(false);
        assert!(!scheduler.try_start(RefreshTask::Connections, 0));
        assert!(scheduler.force_start(RefreshTask::Connections, 0));
        scheduler.mark_finished(RefreshTask::Connections);
        assert!(!scheduler.should_start(RefreshTask::Connections, 10_000));
    }

    #[test]
    fn reenabling_auto_refresh_respects_last_run() {
        let mut scheduler = UiRefreshScheduler::new(true);
        assert!(scheduler.try_start(RefreshTask::ServiceStatus, 100));
        scheduler.mark_finished(RefreshTask::ServiceStatus);

        scheduler.set_auto_refresh(false);
        assert!(!scheduler.should_start(RefreshTask::ServiceStatus, 5000));
        scheduler.set_auto_refresh(true);
        assert!(scheduler.should_start(RefreshTask::ServiceStatus, 1600));
    }

    #[test]
    fn p2_tasks_have_expected_intervals_and_throttle() {
        assert_eq!(RefreshTask::ServiceStatus.interval_ms(), 1500);
        assert_eq!(RefreshTask::Connections.interval_ms(), 1000);
        assert_eq!(RefreshTask::Rules.interval_ms(), 2000);
        assert_eq!(RefreshTask::Audit.interval_ms(), 1500);
        assert_eq!(RefreshTask::Dns.interval_ms(), 2000);
        assert_eq!(RefreshTask::ConfigIntegrity.interval_ms(), 3000);

        let p2 = [
            RefreshTask::Audit,
            RefreshTask::Dns,
            RefreshTask::ConfigIntegrity,
        ];
        let mut scheduler = UiRefreshScheduler::new(true);
        for task in p2 {
            assert!(scheduler.try_start(task, 0));
        }
        for task in p2 {
            assert!(scheduler.is_in_flight(task));
            scheduler.mark_finished(task);
        }
        for task in p2 {
            assert!(!scheduler.try_start(task, task.interval_ms() - 1));
        }
        for task in p2 {
            assert!(scheduler.try_start(task, task.interval_ms()));
        }

        assert_eq!(RefreshTask::Traffic.interval_ms(), 2000);
    }

    #[test]
    fn p3_traffic_task_is_throttled_to_interval() {
        let mut scheduler = UiRefreshScheduler::new(true);
        assert!(scheduler.try_start(RefreshTask::Traffic, 0));
        assert!(scheduler.is_in_flight(RefreshTask::Traffic));
        assert!(!scheduler.try_start(RefreshTask::Traffic, 1000));
        assert!(!scheduler.force_start(RefreshTask::Traffic, 1000));

        scheduler.mark_finished(RefreshTask::Traffic);
        assert!(!scheduler.try_start(RefreshTask::Traffic, 1999));
        assert!(scheduler.try_start(RefreshTask::Traffic, 2000));
        scheduler.mark_finished(RefreshTask::Traffic);

        // 手动刷新不受自动刷新开关与节流限制，但在途时仍不重叠。
        scheduler.set_auto_refresh(false);
        assert!(!scheduler.try_start(RefreshTask::Traffic, 10_000));
        assert!(scheduler.force_start(RefreshTask::Traffic, 2500));
        assert!(!scheduler.force_start(RefreshTask::Traffic, 2500));
    }

    #[test]
    fn p5_p6_tasks_have_expected_intervals_and_throttle() {
        assert_eq!(RefreshTask::AntiScan.interval_ms(), 1500);
        assert_eq!(RefreshTask::Lan.interval_ms(), 2000);

        let tasks = [RefreshTask::AntiScan, RefreshTask::Lan];
        let mut scheduler = UiRefreshScheduler::new(true);
        for task in tasks {
            assert!(scheduler.try_start(task, 0));
            assert!(scheduler.is_in_flight(task));
            scheduler.mark_finished(task);
        }
        for task in tasks {
            assert!(!scheduler.try_start(task, task.interval_ms() - 1));
            assert!(scheduler.try_start(task, task.interval_ms()));
        }
    }

    #[test]
    fn p7_p8_p9_tasks_have_expected_intervals_and_throttle() {
        assert_eq!(RefreshTask::Ids.interval_ms(), 2000);
        assert_eq!(RefreshTask::NetworkDetection.interval_ms(), 2000);
        assert_eq!(RefreshTask::Incidents.interval_ms(), 3000);
        assert_eq!(RefreshTask::FirstRequestPrompt.interval_ms(), 1000);
        assert_eq!(RefreshTask::Profiles.interval_ms(), 3000);
        assert_eq!(RefreshTask::DnsMonitor.interval_ms(), 2000);

        let tasks = [
            RefreshTask::Ids,
            RefreshTask::NetworkDetection,
            RefreshTask::Incidents,
            RefreshTask::FirstRequestPrompt,
        ];
        let mut scheduler = UiRefreshScheduler::new(true);
        for task in tasks {
            assert!(scheduler.try_start(task, 0));
            assert!(scheduler.is_in_flight(task));
            scheduler.mark_finished(task);
        }
        for task in tasks {
            assert!(!scheduler.try_start(task, task.interval_ms() - 1));
            assert!(scheduler.try_start(task, task.interval_ms()));
        }
    }

    #[test]
    fn try_start_always_ignores_auto_refresh_but_respects_interval_and_in_flight() {
        let mut scheduler = UiRefreshScheduler::new(false);
        assert!(!scheduler.try_start(RefreshTask::FirstRequestPrompt, 0));
        assert!(scheduler.try_start_always(RefreshTask::FirstRequestPrompt, 0));
        assert!(scheduler.is_in_flight(RefreshTask::FirstRequestPrompt));
        assert!(!scheduler.try_start_always(RefreshTask::FirstRequestPrompt, 1000));
        scheduler.mark_finished(RefreshTask::FirstRequestPrompt);
        assert!(!scheduler.try_start_always(RefreshTask::FirstRequestPrompt, 999));
        assert!(scheduler.try_start_always(RefreshTask::FirstRequestPrompt, 1000));
    }
}
