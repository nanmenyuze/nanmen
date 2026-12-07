use crate::config::{Config, Node};
use crate::outbound;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// 连接结果健康状态的作用域（全局，不属于某个测速组）。
pub const CONN_SCOPE: &str = "conn";

/// 探测结果按「组 + 测速地址」隔离：共用节点在 A/B 两组用不同测速地址，
/// B 组失败不能删掉 A 组的健康结论。
fn probe_scope(group: &str, test_url: &str) -> String {
    format!("probe|{}|{}", group, test_url)
}

/// 策略组解析的传输层。TCP 与 UDP 必须分开判断：TCP 探测成功不代表节点的 UDP 可用。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoNodePolicy {
    Global,
    Block,
    Direct,
}

impl NoNodePolicy {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "global" => Some(Self::Global),
            "block" | "reject" => Some(Self::Block),
            "direct" => Some(Self::Direct),
            _ => None,
        }
    }

    pub fn chosen(self, global_block: bool) -> Self {
        match self {
            Self::Global => {
                if global_block {
                    Self::Block
                } else {
                    Self::Direct
                }
            }
            other => other,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GroupType {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
}

impl GroupType {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "select" => Some(Self::Select),
            "url-test" | "urltest" => Some(Self::UrlTest),
            "fallback" => Some(Self::Fallback),
            "load-balance" | "loadbalance" | "balance" => Some(Self::LoadBalance),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url-test",
            Self::Fallback => "fallback",
            Self::LoadBalance => "load-balance",
        }
    }
}

/// load-balance 的选路方式。默认一致性哈希，只有显式配置 round-robin 才轮询。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LbMode {
    ConsistentHash,
    RoundRobin,
}

impl LbMode {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "" | "consistent" | "consistent-hash" | "consistent-hashing" | "hash" => {
                Some(Self::ConsistentHash)
            }
            "round-robin" | "roundrobin" | "rr" | "polling" => Some(Self::RoundRobin),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::ConsistentHash => "consistent-hash",
            Self::RoundRobin => "round-robin",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct GroupDef {
    name: String,
    kind: GroupType,
    members: Vec<String>,
    test_url: String,
    interval: Duration,
    timeout: Duration,
    tolerance_ms: u64,
    failure_threshold: u32,
    recovery_threshold: u32,
    no_node_action: NoNodePolicy,
    lb_mode: LbMode,
    /// 自动切换最短间隔；当前节点不可用时不受此限。
    switch_interval: Duration,
}

impl GroupDef {
    /// select 不做主动探测，只参考真实连接结果；其余组按自己的测速地址隔离。
    fn health_scope(&self) -> String {
        match self.kind {
            GroupType::Select => CONN_SCOPE.to_string(),
            _ => probe_scope(&self.name, &self.test_url),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupIssue {
    /// 空字符串表示全局问题（例如重复节点名）。
    pub group: String,
    pub code: String,
    pub message: String,
}

impl GroupIssue {
    fn new(group: &str, code: &str, message: String) -> Self {
        Self {
            group: group.to_string(),
            code: code.to_string(),
            message,
        }
    }
}

type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

fn default_clock() -> Clock {
    Arc::new(Instant::now)
}

/// 每传输层独立的自动选路状态：UDP 流命中一个更快的节点，不能把 TCP 的
/// 当前成员和切换冷却一起改掉。TCP/UDP 各自维护 current 与 last_switch。
struct TransportState {
    last_switch: RwLock<Instant>,
    current: RwLock<Option<String>>,
}

/// 策略组的可变运行时状态。快照本身保持不可变，这里只放会随解析变化的小状态：
/// 上次切换时间、当前自动命中、load-balance 轮询计数。
struct GroupState {
    clock: Clock,
    tcp: TransportState,
    udp: TransportState,
    rr: AtomicUsize,
}

impl GroupState {
    fn new(clock: Clock) -> Self {
        let now = clock();
        let last_switch = now.checked_sub(Duration::from_secs(3_600)).unwrap_or(now);
        let make = || TransportState {
            last_switch: RwLock::new(last_switch),
            current: RwLock::new(None),
        };
        Self {
            clock,
            tcp: make(),
            udp: make(),
            rr: AtomicUsize::new(0),
        }
    }

    fn now(&self) -> Instant {
        (self.clock)()
    }

    fn transport(&self, transport: Transport) -> &TransportState {
        match transport {
            Transport::Tcp => &self.tcp,
            Transport::Udp => &self.udp,
        }
    }

    fn current(&self, transport: Transport) -> Option<String> {
        self.transport(transport)
            .current
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn switch_allowed(&self, transport: Transport, interval: Duration) -> bool {
        let last = *self
            .transport(transport)
            .last_switch
            .read()
            .unwrap_or_else(|p| p.into_inner());
        self.now().duration_since(last) >= interval
    }

    fn set_current(&self, transport: Transport, member: &str) {
        *self
            .transport(transport)
            .current
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(member.to_string());
    }

    fn mark_switch(&self, transport: Transport, member: &str) {
        let ts = self.transport(transport);
        *ts.last_switch.write().unwrap_or_else(|p| p.into_inner()) = self.now();
        *ts.current.write().unwrap_or_else(|p| p.into_inner()) = Some(member.to_string());
    }

    fn next_rr(&self, len: usize) -> usize {
        if len == 0 {
            0
        } else {
            self.rr.fetch_add(1, Ordering::Relaxed) % len
        }
    }

    /// 热重载继承：仅当组定义与成员完全兼容时复制两套传输状态与轮询计数。
    fn inherit_from(&self, old: &GroupState) {
        for (dst, src) in [(&self.tcp, &old.tcp), (&self.udp, &old.udp)] {
            *dst.last_switch.write().unwrap_or_else(|p| p.into_inner()) =
                *src.last_switch.read().unwrap_or_else(|p| p.into_inner());
            *dst.current.write().unwrap_or_else(|p| p.into_inner()) = src
                .current
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
        }
        self.rr
            .store(old.rr.load(Ordering::Relaxed), Ordering::Relaxed);
    }
}

/// 不可变策略快照。热重载时整体替换；已有连接持有旧的解析结果，不受新快照影响。
#[derive(Clone)]
pub struct StrategySet {
    groups: Vec<GroupDef>,
    by_name: HashMap<String, usize>,
    node_types: HashMap<String, String>,
    /// 成员名 → 全局永久 nodeId；一致性哈希必须按稳定身份，不能按可改名。
    node_ids: HashMap<String, String>,
    /// nodeId → 运行协议仍使用的成员名；选择槽只保存前者。
    node_names_by_id: HashMap<String, String>,
    /// 节点是否真的能转发 UDP（协议能力 + 节点级 udp 开关）。
    /// 策略组按 UDP 解析时只认这张表，不能拿 TCP 探测成功来背书。
    node_udp: HashMap<String, bool>,
    selections: BTreeMap<String, String>,
    issues: Vec<GroupIssue>,
    disabled: HashSet<String>,
    duplicate_nodes: Vec<String>,
    states: HashMap<String, Arc<GroupState>>,
}

impl Default for StrategySet {
    fn default() -> Self {
        Self {
            groups: Vec::new(),
            by_name: HashMap::new(),
            node_types: HashMap::new(),
            node_ids: HashMap::new(),
            node_names_by_id: HashMap::new(),
            node_udp: HashMap::new(),
            selections: BTreeMap::new(),
            issues: Vec::new(),
            disabled: HashSet::new(),
            duplicate_nodes: Vec::new(),
            states: HashMap::new(),
        }
    }
}

impl std::fmt::Debug for StrategySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StrategySet")
            .field("groups", &self.groups)
            .field("selections", &self.selections)
            .field("issues", &self.issues)
            .field("disabled", &self.disabled)
            .field("duplicate_nodes", &self.duplicate_nodes)
            .finish()
    }
}

impl StrategySet {
    pub fn from_config(cfg: &Config) -> Self {
        Self::from_config_with_clock(cfg, default_clock())
    }

    /// 热重载专用：组定义与成员未变的组继承运行时选路状态。
    pub fn from_config_inheriting(cfg: &Config, old: Option<&StrategySet>) -> Self {
        Self::from_config_with_clock_inheriting(cfg, default_clock(), old)
    }

    /// 测试可注入时钟；生产走 [`from_config`]。
    pub fn from_config_with_clock(cfg: &Config, clock: Clock) -> Self {
        Self::from_config_with_clock_inheriting(cfg, clock, None)
    }

    fn from_config_with_clock_inheriting(
        cfg: &Config,
        clock: Clock,
        old: Option<&StrategySet>,
    ) -> Self {
        let mut issues = Vec::new();
        let mut node_types = HashMap::new();
        let mut node_ids = HashMap::new();
        let mut node_names_by_id = HashMap::new();
        let mut node_udp = HashMap::new();
        let mut node_counts: HashMap<String, usize> = HashMap::new();
        for node in &cfg.nodes {
            let name = node.name.trim();
            if name.is_empty() {
                continue;
            }
            *node_counts.entry(name.to_string()).or_insert(0) += 1;
            node_types.insert(name.to_string(), node.kind.clone());
            if !node.node_id.trim().is_empty() {
                node_ids.insert(name.to_string(), node.node_id.trim().to_string());
                node_names_by_id.insert(node.node_id.trim().to_string(), name.to_string());
            }
            node_udp.insert(name.to_string(), node.udp_supported());
        }
        let duplicate_nodes: Vec<String> = node_counts
            .iter()
            .filter(|(_, count)| **count > 1)
            .map(|(name, _)| name.clone())
            .collect();
        for name in &duplicate_nodes {
            issues.push(GroupIssue::new(
                "",
                "duplicate_node",
                format!("节点名重复：{}；策略组引用无法唯一解析", name),
            ));
        }

        let mut group_counts: HashMap<String, usize> = HashMap::new();
        for g in &cfg.proxy_groups {
            let name = g.name.trim();
            if !name.is_empty() {
                *group_counts.entry(name.to_string()).or_insert(0) += 1;
            }
        }

        let mut groups = Vec::new();
        let mut by_name = HashMap::new();
        let mut disabled = HashSet::new();
        for raw in &cfg.proxy_groups {
            let name = raw.name.trim().to_string();
            if name.is_empty() {
                issues.push(GroupIssue::new(
                    "",
                    "empty_group_name",
                    "策略组名称为空，已禁用".to_string(),
                ));
                continue;
            }
            let kind = match GroupType::parse(&raw.kind) {
                Some(k) => k,
                None => {
                    issues.push(GroupIssue::new(
                        &name,
                        "unknown_type",
                        format!(
                            "未知策略组类型：{}（支持 select / url-test / fallback / load-balance）",
                            raw.kind
                        ),
                    ));
                    disabled.insert(name.clone());
                    GroupType::Select
                }
            };
            let lb_mode = if kind == GroupType::LoadBalance {
                match LbMode::parse(&raw.lb_mode) {
                    Some(m) => m,
                    None => {
                        issues.push(GroupIssue::new(
                            &name,
                            "bad_lb_mode",
                            format!(
                                "未知 load-balance 选路方式：{}（consistent-hash / round-robin）",
                                raw.lb_mode
                            ),
                        ));
                        disabled.insert(name.clone());
                        LbMode::ConsistentHash
                    }
                }
            } else {
                LbMode::ConsistentHash
            };
            let no_node_action = match NoNodePolicy::parse(&raw.no_node_action) {
                Some(p) => p,
                None => {
                    issues.push(GroupIssue::new(
                        &name,
                        "bad_no_node_action",
                        format!(
                            "未知无可用节点策略：{}（global / block / direct）",
                            raw.no_node_action
                        ),
                    ));
                    disabled.insert(name.clone());
                    NoNodePolicy::Global
                }
            };
            let members: Vec<String> = raw
                .members
                .iter()
                .map(|m| m.trim().to_string())
                .filter(|m| !m.is_empty())
                .collect();
            if members.is_empty() {
                issues.push(GroupIssue::new(
                    &name,
                    "empty_group",
                    "策略组没有成员，已禁用".to_string(),
                ));
                disabled.insert(name.clone());
            }
            if members.iter().any(|m| m == &name) {
                issues.push(GroupIssue::new(
                    &name,
                    "self_reference",
                    "策略组不能直接引用自身，已禁用".to_string(),
                ));
                disabled.insert(name.clone());
            }
            let mut seen = HashSet::new();
            for m in &members {
                if !seen.insert(m.clone()) {
                    issues.push(GroupIssue::new(
                        &name,
                        "duplicate_member",
                        format!("成员重复：{}", m),
                    ));
                    disabled.insert(name.clone());
                }
            }

            let idx = groups.len();
            if group_counts.get(&name).copied().unwrap_or(0) > 1 {
                disabled.insert(name.clone());
                if !issues
                    .iter()
                    .any(|i| i.group == name && i.code == "duplicate_group")
                {
                    issues.push(GroupIssue::new(
                        &name,
                        "duplicate_group",
                        format!("策略组名重复：{}，引用存在歧义，已禁用", name),
                    ));
                }
            }
            by_name.entry(name.clone()).or_insert(idx);
            groups.push(GroupDef {
                name,
                kind,
                members,
                test_url: if raw.test_url.trim().is_empty() {
                    "http://www.gstatic.com/generate_204".to_string()
                } else {
                    raw.test_url.trim().to_string()
                },
                interval: Duration::from_secs(raw.interval.clamp(5, 86_400)),
                timeout: Duration::from_millis(raw.timeout.clamp(500, 30_000)),
                tolerance_ms: raw.tolerance.min(30_000),
                failure_threshold: raw.failure_threshold.max(1),
                recovery_threshold: raw.recovery_threshold.max(1),
                no_node_action,
                lb_mode,
                switch_interval: Duration::from_secs(raw.switch_interval.clamp(1, 86_400)),
            });
        }

        // 引用完整性：成员必须唯一地指向一个节点或一个组。
        for g in &groups {
            for m in &g.members {
                let is_node = node_types.contains_key(m);
                let is_group = by_name.contains_key(m);
                let node_dup = node_counts.get(m).copied().unwrap_or(0) > 1;
                let group_dup = group_counts.get(m).copied().unwrap_or(0) > 1;
                if !is_node && !is_group {
                    issues.push(GroupIssue::new(
                        &g.name,
                        "missing_reference",
                        format!("成员不存在：{}（节点已删除或名称已变更）", m),
                    ));
                    disabled.insert(g.name.clone());
                } else if is_node && is_group {
                    issues.push(GroupIssue::new(
                        &g.name,
                        "ambiguous_member",
                        format!("成员 {} 同时是节点和策略组，引用存在歧义", m),
                    ));
                    disabled.insert(g.name.clone());
                } else if is_node && node_dup {
                    issues.push(GroupIssue::new(
                        &g.name,
                        "duplicate_node_reference",
                        format!("成员 {} 指向重复节点名，无法唯一解析", m),
                    ));
                    disabled.insert(g.name.clone());
                } else if is_group && group_dup {
                    issues.push(GroupIssue::new(
                        &g.name,
                        "duplicate_group_reference",
                        format!("成员 {} 指向重复策略组名，无法唯一解析", m),
                    ));
                    disabled.insert(g.name.clone());
                }
            }
        }

        // 选中状态必须指向当前组成员；节点更新后残留的选择要明确报错，不能静默换节点。
        for (group, selected) in &cfg.group_selections {
            let Some(idx) = by_name.get(group) else {
                continue;
            };
            let g = &groups[*idx];
            let trimmed = selected.trim();
            let member = node_names_by_id
                .get(trimmed)
                .map(String::as_str)
                .unwrap_or(trimmed);
            if !g.members.iter().any(|m| m == member) {
                issues.push(GroupIssue::new(
                    group,
                    "stale_selection",
                    format!("已选成员 {} 不在当前组中（节点更新或配置已变更）", selected),
                ));
                disabled.insert(group.clone());
            }
        }

        // 环检测：DFS 三色标记，环上所有组都禁用。
        let mut color = vec![0u8; groups.len()];
        let mut stack: Vec<usize> = Vec::new();
        let mut reported: HashSet<String> = HashSet::new();
        for i in 0..groups.len() {
            if color[i] == 0 {
                dfs_cycle(
                    i,
                    &groups,
                    &by_name,
                    &mut color,
                    &mut stack,
                    &mut reported,
                    &mut issues,
                    &mut disabled,
                );
            }
        }

        // 依赖传播：引用了已禁用组的组也不能启用。
        let mut changed = true;
        while changed {
            changed = false;
            for g in &groups {
                if disabled.contains(&g.name) {
                    continue;
                }
                if g.members
                    .iter()
                    .any(|m| by_name.contains_key(m) && disabled.contains(m))
                {
                    disabled.insert(g.name.clone());
                    issues.push(GroupIssue::new(
                        &g.name,
                        "disabled_reference",
                        "成员引用了已禁用的策略组，本组一并禁用".to_string(),
                    ));
                    changed = true;
                }
            }
        }

        let mut states: HashMap<String, Arc<GroupState>> = HashMap::new();
        for g in &groups {
            let state = Arc::new(GroupState::new(clock.clone()));
            if let Some(old) = old {
                if let Some(old_idx) = old.by_name.get(&g.name).copied() {
                    let old_def = &old.groups[old_idx];
                    // 只有定义、成员、测速参数完全一致才继承；过滤器/规则变更
                    // 不改变 GroupDef，因此不会重置自动选路冷却。
                    if old_def == g {
                        if let Some(old_state) = old.states.get(&g.name) {
                            state.inherit_from(old_state);
                        }
                    }
                }
            }
            states.insert(g.name.clone(), state);
        }

        Self {
            groups,
            by_name,
            node_types,
            node_ids,
            node_names_by_id,
            node_udp,
            selections: cfg.group_selections.clone(),
            issues,
            disabled,
            duplicate_nodes,
            states,
        }
    }

    pub fn issues(&self) -> &[GroupIssue] {
        &self.issues
    }

    pub fn duplicate_nodes(&self) -> &[String] {
        &self.duplicate_nodes
    }

    pub fn has_errors(&self) -> bool {
        !self.disabled.is_empty() || !self.duplicate_nodes.is_empty()
    }

    pub fn is_group(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    pub fn is_usable(&self, name: &str) -> bool {
        self.by_name.contains_key(name) && !self.disabled.contains(name)
    }

    pub fn group_names(&self) -> Vec<String> {
        self.groups.iter().map(|g| g.name.clone()).collect()
    }

    pub fn selection(&self, group: &str) -> Option<&str> {
        self.selections.get(group).map(|s| s.as_str())
    }

    pub fn set_selection(&mut self, group: &str, member: &str) {
        self.selections
            .insert(group.to_string(), member.to_string());
    }

    fn member_for_selection<'a>(&'a self, group: &'a GroupDef, raw: &str) -> Option<&'a str> {
        let member = self
            .node_names_by_id
            .get(raw)
            .map(String::as_str)
            .unwrap_or(raw);
        group
            .members
            .iter()
            .find(|m| m.as_str() == member)
            .map(String::as_str)
    }

    /// 供原生热切换校验并生成新快照，不改变规则或健康状态。
    pub fn with_node_selection(&self, group: &str, node_id: &str) -> Option<Self> {
        let idx = self.by_name.get(group).copied()?;
        let def = self.groups.get(idx)?;
        if def.kind != GroupType::Select || self.member_for_selection(def, node_id).is_none() {
            return None;
        }
        let mut next = self.clone();
        next.set_selection(group, node_id);
        Some(next)
    }

    /// 解析一个组到最终节点。chain 从顶层组到叶子节点，供规则测试和日志展示。
    pub fn resolve_group(
        &self,
        name: &str,
        transport: Transport,
        health: &HealthRegistry,
    ) -> Result<Resolved, ResolveFailure> {
        self.resolve_group_with_target(name, transport, health, None)
    }

    /// 带目标键的解析。load-balance 的一致性哈希需要「域名(无则 IP):目的端口」；
    /// 其他组类型忽略该参数。
    pub fn resolve_group_with_target(
        &self,
        name: &str,
        transport: Transport,
        health: &HealthRegistry,
        target: Option<&str>,
    ) -> Result<Resolved, ResolveFailure> {
        let mut visiting = HashSet::new();
        self.resolve_group_inner(
            name,
            transport,
            health,
            target,
            &mut Vec::new(),
            &mut visiting,
        )
    }

    fn resolve_group_inner(
        &self,
        name: &str,
        transport: Transport,
        health: &HealthRegistry,
        target: Option<&str>,
        chain: &mut Vec<String>,
        visiting: &mut HashSet<String>,
    ) -> Result<Resolved, ResolveFailure> {
        let Some(idx) = self.by_name.get(name).copied() else {
            return Err(ResolveFailure::new(
                "missing_group",
                format!("策略组不存在：{}", name),
                chain.clone(),
                NoNodePolicy::Global,
            ));
        };
        let group = &self.groups[idx];
        if self.disabled.contains(&group.name) {
            let why = self
                .issues
                .iter()
                .filter(|i| i.group == group.name)
                .map(|i| i.message.clone())
                .collect::<Vec<_>>()
                .join("；");
            return Err(ResolveFailure::new(
                "disabled_group",
                format!("策略组 {} 已禁用：{}", group.name, why),
                chain.clone(),
                group.no_node_action,
            ));
        }
        if !visiting.insert(group.name.clone()) {
            return Err(ResolveFailure::new(
                "cycle",
                format!("策略组嵌套循环：{}", chain.join(" -> ")),
                chain.clone(),
                group.no_node_action,
            ));
        }
        chain.push(group.name.clone());

        let result = match group.kind {
            GroupType::Select => {
                self.resolve_select(group, transport, health, target, chain, visiting)
            }
            GroupType::Fallback => {
                self.resolve_fallback(group, transport, health, target, chain, visiting)
            }
            GroupType::UrlTest => {
                self.resolve_url_test(group, transport, health, target, chain, visiting)
            }
            GroupType::LoadBalance => {
                self.resolve_load_balance(group, transport, health, target, chain, visiting)
            }
        };
        visiting.remove(&group.name);
        if result.is_err() {
            chain.pop();
        }
        result
    }

    fn resolve_select(
        &self,
        group: &GroupDef,
        transport: Transport,
        health: &HealthRegistry,
        target: Option<&str>,
        chain: &mut Vec<String>,
        visiting: &mut HashSet<String>,
    ) -> Result<Resolved, ResolveFailure> {
        let chosen = self
            .selections
            .get(&group.name)
            .and_then(|s| self.member_for_selection(group, s.trim()))
            .map(str::to_string)
            .or_else(|| group.members.first().cloned());
        let Some(member) = chosen else {
            return Err(self.no_member(group, "空组", chain));
        };
        self.resolve_member(
            &group.name,
            &member,
            transport,
            health,
            target,
            chain,
            visiting,
            group.failure_threshold,
            group.recovery_threshold,
        )
    }

    fn resolve_fallback(
        &self,
        group: &GroupDef,
        transport: Transport,
        health: &HealthRegistry,
        target: Option<&str>,
        chain: &mut Vec<String>,
        visiting: &mut HashSet<String>,
    ) -> Result<Resolved, ResolveFailure> {
        let mut last_error: Option<ResolveFailure> = None;
        for member in &group.members {
            let base = chain.len();
            match self.resolve_member(
                &group.name,
                member,
                transport,
                health,
                target,
                chain,
                visiting,
                group.failure_threshold,
                group.recovery_threshold,
            ) {
                Ok(resolved) => {
                    if resolved.leaf_available {
                        if let Some(st) = self.states.get(&group.name) {
                            st.mark_switch(transport, member);
                        }
                        return Ok(resolved);
                    }
                    chain.truncate(base);
                }
                Err(e) => {
                    chain.truncate(base);
                    last_error = Some(e);
                }
            }
        }
        let reason = last_error
            .map(|e| e.message)
            .unwrap_or_else(|| "没有健康成员".to_string());
        Err(self.no_member(group, &reason, chain))
    }

    fn resolve_url_test(
        &self,
        group: &GroupDef,
        transport: Transport,
        health: &HealthRegistry,
        target: Option<&str>,
        chain: &mut Vec<String>,
        visiting: &mut HashSet<String>,
    ) -> Result<Resolved, ResolveFailure> {
        let mut candidates: Vec<Resolved> = Vec::new();
        let mut last_error: Option<ResolveFailure> = None;
        for member in &group.members {
            let base = chain.len();
            match self.resolve_member(
                &group.name,
                member,
                transport,
                health,
                target,
                chain,
                visiting,
                group.failure_threshold,
                group.recovery_threshold,
            ) {
                Ok(resolved) => {
                    if resolved.leaf_available {
                        candidates.push(resolved);
                    }
                    chain.truncate(base);
                }
                Err(e) => {
                    chain.truncate(base);
                    last_error = Some(e);
                }
            }
        }
        if candidates.is_empty() {
            let reason = last_error
                .map(|e| e.message)
                .unwrap_or_else(|| "没有可测速成员".to_string());
            return Err(self.no_member(group, &reason, chain));
        }
        let best = candidates
            .iter()
            .min_by_key(|c| c.latency_ms.unwrap_or(u64::MAX))
            .cloned()
            .unwrap_or_else(|| Resolved::new(chain.clone(), "", None, transport));
        let best_latency = best.latency_ms.unwrap_or(u64::MAX);
        let state = self.states.get(&group.name);
        // 首次解析可以沿用旧的 groupSelections 作为起点；之后以运行时 current 为准。
        let current = state
            .and_then(|s| s.current(transport))
            .or_else(|| self.selections.get(&group.name).cloned());
        if let Some(current) = current {
            if let Some(cur) = candidates.iter().find(|c| {
                c.node == current || c.chain.get(1).map(|m| m == &current).unwrap_or(false)
            }) {
                let cur_latency = cur.latency_ms.unwrap_or(u64::MAX);
                // 容差内保持当前，避免来回切。
                if cur_latency <= best_latency.saturating_add(group.tolerance_ms) {
                    return Ok(cur.clone());
                }
                // 更优且超过容差：只有距上次切换满 switch_interval 才允许自动切。
                let allowed = state
                    .map(|s| s.switch_allowed(transport, group.switch_interval))
                    .unwrap_or(true);
                if allowed {
                    if let Some(st) = state {
                        st.mark_switch(transport, &best.node);
                    }
                    return Ok(best);
                }
                return Ok(cur.clone());
            }
            // 当前节点已不可用：立即切换，不受切换闸限制。
        }
        if let Some(st) = state {
            st.mark_switch(transport, &best.node);
        }
        Ok(best)
    }

    fn resolve_load_balance(
        &self,
        group: &GroupDef,
        transport: Transport,
        health: &HealthRegistry,
        target: Option<&str>,
        chain: &mut Vec<String>,
        visiting: &mut HashSet<String>,
    ) -> Result<Resolved, ResolveFailure> {
        let mut candidates: Vec<Resolved> = Vec::new();
        let mut last_error: Option<ResolveFailure> = None;
        for member in &group.members {
            let base = chain.len();
            match self.resolve_member(
                &group.name,
                member,
                transport,
                health,
                target,
                chain,
                visiting,
                group.failure_threshold,
                group.recovery_threshold,
            ) {
                Ok(resolved) => {
                    if resolved.leaf_available {
                        candidates.push(resolved);
                    }
                    chain.truncate(base);
                }
                Err(e) => {
                    chain.truncate(base);
                    last_error = Some(e);
                }
            }
        }
        if candidates.is_empty() {
            let reason = last_error
                .map(|e| e.message)
                .unwrap_or_else(|| "没有健康成员".to_string());
            return Err(self.no_member(group, &reason, chain));
        }
        let state = self.states.get(&group.name);
        let index = match group.lb_mode {
            LbMode::RoundRobin => state.map(|s| s.next_rr(candidates.len())).unwrap_or(0),
            LbMode::ConsistentHash => {
                let key = target.unwrap_or(group.name.as_str());
                let ids: Vec<String> = candidates
                    .iter()
                    .map(|c| {
                        if c.node_id.is_empty() {
                            c.node.clone()
                        } else {
                            c.node_id.clone()
                        }
                    })
                    .collect();
                rendezvous_index(key, &group.name, &ids)
            }
        };
        let chosen = candidates[index].clone();
        // 只记录「最近命中」，不刷新 last_switch：load-balance 每条连接都可能换节点。
        if let Some(st) = state {
            st.set_current(transport, &chosen.node);
        }
        Ok(chosen)
    }

    fn group_health_scope(&self, group: &str) -> String {
        self.by_name
            .get(group)
            .map(|idx| self.groups[*idx].health_scope())
            .unwrap_or_else(|| CONN_SCOPE.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_member(
        &self,
        group: &str,
        member: &str,
        transport: Transport,
        health: &HealthRegistry,
        target: Option<&str>,
        chain: &mut Vec<String>,
        visiting: &mut HashSet<String>,
        failure_threshold: u32,
        recovery_threshold: u32,
    ) -> Result<Resolved, ResolveFailure> {
        if let Some(idx) = self.by_name.get(member).copied() {
            let mut resolved = self.resolve_group_inner(
                &self.groups[idx].name,
                transport,
                health,
                target,
                chain,
                visiting,
            )?;
            // 子组先按自己的规则选出最终叶子；父组不能直接沿用子组命中的
            // 延迟/健康，否则父组明明测到该叶子更快也会被忽略。
            let scope = self.group_health_scope(group);
            if let Some(latency) = health.latency_scoped(&scope, &resolved.node, transport) {
                resolved.latency_ms = Some(latency);
            }
            let probe_availability = health.availability_scoped(
                &scope,
                &resolved.node,
                transport,
                failure_threshold,
                recovery_threshold,
            );
            // 父组主动测速有结论时以父组为准，但近期真实失败可一票否决；
            // 完全没测过时沿用真实连接/子组可用性。
            let availability = effective_availability(
                health,
                &resolved.node,
                transport,
                failure_threshold,
                recovery_threshold,
                probe_availability,
            );
            // 父组已有明确结果时以父组为准；完全没测过则沿用子组可用性。
            if availability != Availability::Unknown {
                resolved.leaf_available = availability != Availability::Unhealthy;
            }
            return Ok(resolved);
        }
        let Some(kind) = self.node_types.get(member) else {
            return Err(ResolveFailure::new(
                "missing_reference",
                format!("策略组 {} 引用的成员不存在：{}", group, member),
                chain.clone(),
                NoNodePolicy::Global,
            ));
        };
        if transport == Transport::Udp && !self.node_udp.get(member).copied().unwrap_or(false) {
            return Err(ResolveFailure::new(
                "udp_unsupported",
                format!(
                    "节点 {}（{}）不支持 UDP，不能作为 UDP 策略成员",
                    member, kind
                ),
                chain.clone(),
                NoNodePolicy::Global,
            ));
        }
        // 阈值来自当前组配置；健康结果优先取「组 + 测速地址」隔离结果，
        // 该组还没跑过主动探测时回退到真实连接结果（conn scope）。
        let health_scope = self.group_health_scope(group);
        let probe_availability = health.availability_scoped(
            &health_scope,
            member,
            transport,
            failure_threshold,
            recovery_threshold,
        );
        let mut latency_ms = health.latency_scoped(&health_scope, member, transport);
        let availability = effective_availability(
            health,
            member,
            transport,
            failure_threshold,
            recovery_threshold,
            probe_availability,
        );
        if latency_ms.is_none() {
            latency_ms = health.latency(member, transport);
        }
        chain.push(member.to_string());
        Ok(Resolved {
            node: member.to_string(),
            node_id: self.node_ids.get(member).cloned().unwrap_or_default(),
            chain: chain.clone(),
            latency_ms,
            transport,
            leaf_available: availability != Availability::Unhealthy,
        })
    }

    fn no_member(&self, group: &GroupDef, reason: &str, chain: &[String]) -> ResolveFailure {
        ResolveFailure::new(
            "no_available_member",
            format!("策略组 {} 没有可用成员：{}", group.name, reason),
            chain.to_vec(),
            group.no_node_action,
        )
    }

    /// 策略组健康快照，供统计接口的 groups 字段导出。只读，不建立常驻通道。
    pub fn health_json(&self, health: &HealthRegistry) -> serde_json::Value {
        let groups: Vec<serde_json::Value> = self
            .groups
            .iter()
            .filter(|g| !self.disabled.contains(&g.name))
            .map(|g| {
                let state = self.states.get(&g.name);
                let current_tcp = state
                    .and_then(|s| s.current(Transport::Tcp))
                    .or_else(|| self.selections.get(&g.name).cloned());
                let current_udp = state
                    .and_then(|s| s.current(Transport::Udp))
                    .or_else(|| self.selections.get(&g.name).cloned());
                let probe_snapshot = health.snapshot_scoped(&g.health_scope());
                let conn_snapshot = health.snapshot();
                let members: Vec<serde_json::Value> = g
                    .members
                    .iter()
                    .map(|m| {
                        let node = self.node_types.contains_key(m);
                        let has_health = node
                            && (probe_snapshot
                                .get(m)
                                .map(|h| {
                                    transport_health_known(&h.tcp) || transport_health_known(&h.udp)
                                })
                                .unwrap_or(false)
                                || conn_snapshot
                                    .get(m)
                                    .map(|h| {
                                        transport_health_known(&h.tcp)
                                            || transport_health_known(&h.udp)
                                    })
                                    .unwrap_or(false));
                        let health_json = if has_health {
                            let probe = probe_snapshot.get(m);
                            let conn = conn_snapshot.get(m);
                            Some(serde_json::json!({
                                "tcp": transport_health_json(&diag_transport(
                                    probe.map(|h| &h.tcp),
                                    conn.map(|h| &h.tcp),
                                )),
                                "udp": transport_health_json(&diag_transport(
                                    probe.map(|h| &h.udp),
                                    conn.map(|h| &h.udp),
                                )),
                            }))
                        } else {
                            None
                        };
                        serde_json::json!({
                            "name": m,
                            "node": node,
                            "health": health_json,
                        })
                    })
                    .collect();
                serde_json::json!({
                    "name": g.name,
                    "type": g.kind.as_str(),
                    "lbMode": g.lb_mode.as_str(),
                    "switchInterval": g.switch_interval.as_secs(),
                    // current 保留给旧 UI；TCP/UDP 分开展示避免误读。
                    "current": current_tcp,
                    "currentTcp": current_tcp,
                    "currentUdp": current_udp,
                    "members": members,
                })
            })
            .collect();
        serde_json::Value::Array(groups)
    }

    /// 组自己的真实连接失败/恢复阈值。实时连接记录必须使用它，不能写死 3/2。
    pub fn group_thresholds(&self, group: &str) -> Option<(u32, u32)> {
        self.by_name.get(group).map(|idx| {
            let g = &self.groups[*idx];
            (g.failure_threshold.max(1), g.recovery_threshold.max(1))
        })
    }

    /// 健康检查目标：url-test / fallback / load-balance 需要主动探测；
    /// select 不做自动切换，也不因健康状态剔除成员。
    pub fn health_targets(&self) -> Vec<HealthTarget> {
        self.groups
            .iter()
            .filter(|g| !self.disabled.contains(&g.name))
            .filter(|g| {
                matches!(
                    g.kind,
                    GroupType::UrlTest | GroupType::Fallback | GroupType::LoadBalance
                )
            })
            .map(|g| HealthTarget {
                group: g.name.clone(),
                test_url: g.test_url.clone(),
                interval: g.interval,
                timeout: g.timeout,
                failure_threshold: g.failure_threshold,
                recovery_threshold: g.recovery_threshold,
                scope: g.health_scope(),
            })
            .collect()
    }

    /// 一个组可达的所有叶子节点（嵌套组会展开，去重）。
    pub fn leaf_nodes(&self, group: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen_groups = HashSet::new();
        self.collect_leaves(group, &mut out, &mut seen_groups);
        out
    }

    fn collect_leaves(&self, name: &str, out: &mut Vec<String>, seen: &mut HashSet<String>) {
        let Some(idx) = self.by_name.get(name).copied() else {
            return;
        };
        if !seen.insert(name.to_string()) {
            return;
        }
        let g = &self.groups[idx];
        for m in &g.members {
            if self.by_name.contains_key(m) {
                self.collect_leaves(m, out, seen);
            } else if self.node_types.contains_key(m) && !out.iter().any(|x| x == m) {
                out.push(m.clone());
            }
        }
    }
}

fn dfs_cycle(
    idx: usize,
    groups: &[GroupDef],
    by_name: &HashMap<String, usize>,
    color: &mut [u8],
    stack: &mut Vec<usize>,
    reported: &mut HashSet<String>,
    issues: &mut Vec<GroupIssue>,
    disabled: &mut HashSet<String>,
) {
    color[idx] = 1;
    stack.push(idx);
    for member in &groups[idx].members {
        let Some(next) = by_name.get(member).copied() else {
            continue;
        };
        if color[next] == 1 {
            if let Some(pos) = stack.iter().position(|i| *i == next) {
                let path: Vec<String> = stack[pos..]
                    .iter()
                    .map(|i| groups[*i].name.clone())
                    .chain(std::iter::once(groups[next].name.clone()))
                    .collect();
                let key = path.join("\u{0}");
                if reported.insert(key) {
                    for i in &stack[pos..] {
                        disabled.insert(groups[*i].name.clone());
                    }
                    disabled.insert(groups[next].name.clone());
                    issues.push(GroupIssue::new(
                        &groups[next].name,
                        "cycle",
                        format!("策略组嵌套循环不能启用：{}", path.join(" -> ")),
                    ));
                }
            }
        } else if color[next] == 0 {
            dfs_cycle(
                next, groups, by_name, color, stack, reported, issues, disabled,
            );
        }
    }
    stack.pop();
    color[idx] = 2;
}

#[derive(Clone, Debug)]
pub struct Resolved {
    pub node: String,
    /// 叶子节点全局永久 ID；旧配置缺省为空，回退名称。
    pub node_id: String,
    /// 顶层组 ... 叶子节点；select 组也包含组名。
    pub chain: Vec<String>,
    pub latency_ms: Option<u64>,
    pub transport: Transport,
    pub leaf_available: bool,
}

impl Resolved {
    fn new(chain: Vec<String>, node: &str, latency_ms: Option<u64>, transport: Transport) -> Self {
        let mut chain = chain;
        if !node.is_empty() {
            chain.push(node.to_string());
        }
        Self {
            node: node.to_string(),
            node_id: String::new(),
            chain,
            latency_ms,
            transport,
            leaf_available: true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ResolveFailure {
    pub code: String,
    pub message: String,
    pub chain: Vec<String>,
    pub policy: NoNodePolicy,
}

impl ResolveFailure {
    fn new(code: &str, message: String, chain: Vec<String>, policy: NoNodePolicy) -> Self {
        Self {
            code: code.to_string(),
            message,
            chain,
            policy,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    Unknown,
    Healthy,
    Unhealthy,
}

/// 真实连接失败在 5 分钟内足以压过一轮刚成功的测速：测速只证明「节点到 URL」
/// 可用，不能否定业务流正在连续失败。更早的失败记录不再覆盖测速结论。
const RECENT_CONN_FAILURE_MS: u64 = 5 * 60 * 1000;

/// UDP 没有独立主动测速：节点被自动组排除后收不到业务包，旧失败状态会
/// 永久生效。冷却后先放回候选，让下一次真实 UDP 流量做一次有限复试；
/// 成功后连续计数到恢复阈值，失败则重新计时，不会每包都重试。
const UDP_RETRY_COOLDOWN_MS: u64 = 5 * 60 * 1000;

/// Rendezvous Hashing：成员增减时只迁移原本落在该成员上的 key，
/// 不会像 `hash % n` 那样因分母变化让大量无关目标一起换出口。
fn rendezvous_index(key: &str, group: &str, ids: &[String]) -> usize {
    if ids.is_empty() {
        return 0;
    }
    let mut best = 0usize;
    let mut best_score = 0u64;
    for (index, id) in ids.iter().enumerate() {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        group.hash(&mut hasher);
        id.hash(&mut hasher);
        let score = hasher.finish();
        if index == 0 || score > best_score {
            best = index;
            best_score = score;
        }
    }
    best
}

fn effective_availability(
    health: &HealthRegistry,
    node: &str,
    transport: Transport,
    failure_threshold: u32,
    recovery_threshold: u32,
    probe: Availability,
) -> Availability {
    let conn = health.availability(node, transport, failure_threshold, recovery_threshold);
    if conn == Availability::Unhealthy {
        let last = health.last_check(node, transport);
        if last > 0 && crate::stats::now_ms().saturating_sub(last) <= RECENT_CONN_FAILURE_MS {
            return Availability::Unhealthy;
        }
        // 冷却结束：没有主动测速的节点也必须允许一次真实连接复试；
        // 只有探测本身明确失败时才继续排除，否则会永久拉黑。
        if probe == Availability::Unhealthy {
            return Availability::Unhealthy;
        }
        if probe == Availability::Unknown {
            return Availability::Unknown;
        }
    }
    if probe == Availability::Unknown {
        conn
    } else {
        probe
    }
}

#[derive(Clone, Debug, Default)]
pub struct NodeHealth {
    pub tcp: TransportHealth,
    pub udp: TransportHealth,
}

#[derive(Clone, Debug, Default)]
pub struct TransportHealth {
    /// None = 尚未探测；true/false = 已达到恢复/失败阈值后的稳定状态。
    pub healthy: Option<bool>,
    /// 把 healthy 置为 false 时使用的失败阈值；用于让其他阈值不同的组
    /// 判断「这次判死是否已经达到本组阈值」。
    pub failed_threshold: u32,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
    pub latency_ms: Option<u64>,
    pub last_check_ms: u64,
    /// 各阈值组自己的稳定状态。原始成功/失败计数仍共享，但低阈值组
    /// 不能替高阈值组宣布恢复/失败。
    pub groups: std::collections::HashMap<(u32, u32), GroupHealth>,
}

#[derive(Clone, Debug, Default)]
pub struct GroupHealth {
    pub healthy: Option<bool>,
}

pub struct HealthRegistry {
    /// scope → node → health。scope 为 `conn` 或 `probe|组|测速地址`。
    inner: RwLock<HashMap<String, HashMap<String, NodeHealth>>>,
    /// 与 UDP 路由代次同步；旧代连接的结果必须丢弃，不能写回新配置。
    epoch: std::sync::atomic::AtomicU64,
    /// 每次健康记录变化都递增。MITM 路由缓存只比较 StrategySet 指针会
    /// 在自动组从 A 切到 B 后仍返回旧 Action，必须把这个修订也纳入键。
    revision: std::sync::atomic::AtomicU64,
}

impl Default for HealthRegistry {
    fn default() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
            epoch: std::sync::atomic::AtomicU64::new(1),
            revision: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

impl HealthRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// 配置/节点参数提交后推进代次。旧代在途拨号、UDP 会话的记账会被丢弃。
    pub fn set_epoch(&self, epoch: u64) {
        self.epoch
            .store(epoch, std::sync::atomic::Ordering::Release);
        self.revision
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(std::sync::atomic::Ordering::Acquire)
    }

    /// 带版本校验的写入入口：校验与记账在同一把写锁内完成，避免
    /// 「读完指纹 → 热重载 → 旧结果写回」的窗口。
    #[allow(clippy::too_many_arguments)]
    pub fn record_versioned(
        &self,
        epoch: u64,
        scope: &str,
        node: &str,
        transport: Transport,
        ok: bool,
        latency_ms: Option<u64>,
        failure_threshold: u32,
        recovery_threshold: u32,
        now_ms: u64,
    ) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        if epoch != self.epoch.load(std::sync::atomic::Ordering::Acquire) {
            return false;
        }
        Self::record_locked(
            &mut guard,
            scope,
            node,
            transport,
            ok,
            latency_ms,
            failure_threshold,
            recovery_threshold,
            now_ms,
        );
        self.revision
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        true
    }

    pub fn record(
        &self,
        node: &str,
        transport: Transport,
        ok: bool,
        latency_ms: Option<u64>,
        failure_threshold: u32,
        recovery_threshold: u32,
        now_ms: u64,
    ) {
        self.record_scoped(
            CONN_SCOPE,
            node,
            transport,
            ok,
            latency_ms,
            failure_threshold,
            recovery_threshold,
            now_ms,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_scoped(
        &self,
        scope: &str,
        node: &str,
        transport: Transport,
        ok: bool,
        latency_ms: Option<u64>,
        failure_threshold: u32,
        recovery_threshold: u32,
        now_ms: u64,
    ) {
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        Self::record_locked(
            &mut guard,
            scope,
            node,
            transport,
            ok,
            latency_ms,
            failure_threshold,
            recovery_threshold,
            now_ms,
        );
        self.revision
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    #[allow(clippy::too_many_arguments)]
    fn record_locked(
        guard: &mut HashMap<String, HashMap<String, NodeHealth>>,
        scope: &str,
        node: &str,
        transport: Transport,
        ok: bool,
        latency_ms: Option<u64>,
        failure_threshold: u32,
        recovery_threshold: u32,
        now_ms: u64,
    ) {
        let entry = guard
            .entry(scope.to_string())
            .or_default()
            .entry(node.to_string())
            .or_default();
        let state = match transport {
            Transport::Tcp => &mut entry.tcp,
            Transport::Udp => &mut entry.udp,
        };
        state.last_check_ms = now_ms;
        let group_key = (failure_threshold.max(1), recovery_threshold.max(1));
        // 确保本组有一条状态；同一节点可能被多个策略组共享，观察结果要
        // 按每个组自己的阈值分别推进，不能让低阈值组的一次成功替高阈值组恢复。
        state.groups.entry(group_key).or_default();
        if ok {
            state.consecutive_successes = state.consecutive_successes.saturating_add(1);
            state.consecutive_failures = 0;
            if latency_ms.is_some() {
                state.latency_ms = latency_ms;
            }
            let successes = state.consecutive_successes;
            for ((_, recover_need), group) in state.groups.iter_mut() {
                if group.healthy != Some(true) && successes >= (*recover_need).max(1) {
                    group.healthy = Some(true);
                }
            }
            if state.healthy != Some(true) && successes >= group_key.1 {
                state.healthy = Some(true);
                state.failed_threshold = 0;
            }
        } else {
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.consecutive_successes = 0;
            let failures = state.consecutive_failures;
            for ((fail_need, _), group) in state.groups.iter_mut() {
                if failures >= (*fail_need).max(1) {
                    group.healthy = Some(false);
                }
            }
            if failures >= group_key.0 {
                // 记录每次达到阈值的组；后续更高阈值的组达到自己的阈值时
                // 取最大值，避免低阈值组的结论覆盖高阈值组。
                state.failed_threshold = state.failed_threshold.max(group_key.0);
                state.healthy = Some(false);
            }
        }
    }

    /// 节点连接参数变了：旧健康状态作废，避免「新端口没测过却被标健康」。
    pub fn forget(&self, node: &str) {
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        for nodes in guard.values_mut() {
            nodes.remove(node);
        }
    }

    pub fn availability_with_defaults(&self, node: &str, transport: Transport) -> Availability {
        self.availability(node, transport, 3, 2)
    }

    pub fn availability(
        &self,
        node: &str,
        transport: Transport,
        failure_threshold: u32,
        recovery_threshold: u32,
    ) -> Availability {
        self.availability_scoped(
            CONN_SCOPE,
            node,
            transport,
            failure_threshold,
            recovery_threshold,
        )
    }

    pub fn availability_scoped(
        &self,
        scope: &str,
        node: &str,
        transport: Transport,
        failure_threshold: u32,
        recovery_threshold: u32,
    ) -> Availability {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let Some(h) = guard.get(scope).and_then(|nodes| nodes.get(node)) else {
            return Availability::Unknown;
        };
        let s = match transport {
            Transport::Tcp => &h.tcp,
            Transport::Udp => &h.udp,
        };
        // 计数与最终健康分开：记录时使用的阈值可能来自别的组/旧配置，
        // 这里必须按当前组自己的阈值重新判定。优先读本组的稳定状态；
        // 没有本组记录时才退回共享状态（兼容旧快照）。
        let fail_need = failure_threshold.max(1);
        let recover_need = recovery_threshold.max(1);
        let group_state = s
            .groups
            .get(&(fail_need, recover_need))
            .and_then(|g| g.healthy);
        // 没有本组记录时不能把别的组（尤其低阈值组）的 false 直接当成
        // 本组结论；只有共享失败计数已达到本组阈值才继承 Unhealthy。
        let status = match group_state {
            Some(v) => Some(v),
            None => match s.healthy {
                Some(false) if s.consecutive_failures >= fail_need => Some(false),
                Some(false) => None,
                // 失败次数未到本组阈值：共享状态仍是「未判死」，不能因为
                // 成功后计数归零就误判成未知或死节点。
                Some(true) if s.consecutive_failures > 0 && s.consecutive_failures < fail_need => {
                    Some(true)
                }
                // 共享成功计数也必须达到本组自己的恢复阈值，不能被低阈值组的一次成功带走。
                Some(true) if s.consecutive_successes >= recover_need => Some(true),
                Some(true) => None,
                None => None,
            },
        };
        match status {
            Some(true) => {
                if s.consecutive_failures >= fail_need {
                    Availability::Unhealthy
                } else {
                    Availability::Healthy
                }
            }
            Some(false) => {
                if s.consecutive_successes >= recover_need {
                    Availability::Healthy
                } else {
                    // UDP 例外：后台主动测速只写 TCP，节点被自动组排除后不会再有
                    // 业务包，恢复阈值永远达不到。冷却满 5 分钟或已收到一次成功回包时
                    // 返回 Unknown，让自动组把它重新纳入候选，由真实 UDP 流量复试。
                    let retry_due = transport == Transport::Udp
                        && (s.consecutive_successes > 0
                            || crate::stats::now_ms().saturating_sub(s.last_check_ms)
                                >= UDP_RETRY_COOLDOWN_MS);
                    if retry_due {
                        Availability::Unknown
                    } else {
                        Availability::Unhealthy
                    }
                }
            }
            None => {
                if s.consecutive_failures >= fail_need {
                    Availability::Unhealthy
                } else if s.consecutive_successes >= recover_need {
                    Availability::Healthy
                } else {
                    Availability::Unknown
                }
            }
        }
    }

    pub fn last_check(&self, node: &str, transport: Transport) -> u64 {
        self.last_check_scoped(CONN_SCOPE, node, transport)
    }

    pub fn last_check_scoped(&self, scope: &str, node: &str, transport: Transport) -> u64 {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let Some(h) = guard.get(scope).and_then(|nodes| nodes.get(node)) else {
            return 0;
        };
        match transport {
            Transport::Tcp => h.tcp.last_check_ms,
            Transport::Udp => h.udp.last_check_ms,
        }
    }

    pub fn latency(&self, node: &str, transport: Transport) -> Option<u64> {
        self.latency_scoped(CONN_SCOPE, node, transport)
    }

    pub fn latency_scoped(&self, scope: &str, node: &str, transport: Transport) -> Option<u64> {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let h = guard.get(scope)?.get(node)?;
        match transport {
            Transport::Tcp => h.tcp.latency_ms,
            Transport::Udp => h.udp.latency_ms,
        }
    }

    pub fn snapshot(&self) -> HashMap<String, NodeHealth> {
        self.snapshot_scoped(CONN_SCOPE)
    }

    pub fn snapshot_scoped(&self, scope: &str) -> HashMap<String, NodeHealth> {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(scope)
            .cloned()
            .unwrap_or_default()
    }
}

/// 诊断页按「节点 + 协议」分别合并：主动测速通常只有 TCP 记录，
/// UDP 握手结果写在 conn scope；不能因为 TCP 测速快照存在就把 UDP 显示成 unknown。
fn transport_health_known(h: &TransportHealth) -> bool {
    h.healthy.is_some() || h.last_check_ms > 0 || h.latency_ms.is_some()
}

fn diag_transport(
    probe: Option<&TransportHealth>,
    conn: Option<&TransportHealth>,
) -> TransportHealth {
    let probe_known = probe.map(transport_health_known).unwrap_or(false);
    let conn_known = conn.map(transport_health_known).unwrap_or(false);
    if !conn_known {
        return probe.cloned().unwrap_or_default();
    }
    // 实际拨号/握手结果优先于主动探测：自动组已经因 A 拨号失败改走 B 时，
    // 页面不能还拿 A 更早的一次成功探测打勾。探测延迟仍可单独展示，
    // 这里保留 probe 的 latencyMs，但状态与失败计数用 conn。
    let mut out = conn.cloned().unwrap_or_default();
    if out.healthy.is_none()
        && out.consecutive_failures == 0
        && out.consecutive_successes == 0
        && probe_known
    {
        out.healthy = probe.and_then(|h| h.healthy);
    }
    if let Some(latency) = probe.and_then(|h| h.latency_ms) {
        out.latency_ms = Some(latency);
    }
    if let Some(h) = probe {
        out.last_check_ms = out.last_check_ms.max(h.last_check_ms);
    }
    out
}

fn transport_health_json(h: &TransportHealth) -> serde_json::Value {
    let status = match h.healthy {
        Some(true) => "healthy",
        Some(false) => "unhealthy",
        None => {
            if h.consecutive_failures > 0 {
                "failing"
            } else {
                "unknown"
            }
        }
    };
    serde_json::json!({
        "status": status,
        "latencyMs": h.latency_ms,
        "lastCheckMs": h.last_check_ms,
    })
}

#[derive(Clone, Debug)]
pub struct HealthTarget {
    pub group: String,
    pub test_url: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub failure_threshold: u32,
    pub recovery_threshold: u32,
    /// 组 + 测速地址：健康结果按它隔离，不同组共用节点也不会互相覆盖。
    pub scope: String,
}

/// 后台健康检查。仅探测 url-test / fallback 的叶子节点；select 不做自动切换。
/// 探测走真实节点到测速 URL 的 TCP/HTTP 路径，结果只写入 TCP 健康状态，
/// 绝不把 TCP 结果写入 UDP，避免「TCP 通就宣称 UDP 可用」。
pub async fn run_health_loop(
    shutdown: Arc<AtomicBool>,
    strategy: Arc<RwLock<Arc<StrategySet>>>,
    nodes: Arc<RwLock<Arc<Vec<Node>>>>,
    health: Arc<HealthRegistry>,
) {
    let mut last_run: HashMap<String, Instant> = HashMap::new();
    // 每组同一时刻只跑一轮：上一轮没结束（节点多、超时长）时不能被下一次定时
    // 触发叠上去，否则同组会对同一节点重复拨号。
    let running: Arc<std::sync::Mutex<std::collections::HashSet<String>>> =
        Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    // cron 与健康检查各自订阅同一份 watch：一次热重载必须同时唤醒两个循环，
    // 不能再用 notify_one 抢唯一 permit。
    let mut wake = crate::cron::SCHED_WAKE.subscribe();
    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let set = strategy.read().unwrap_or_else(|p| p.into_inner()).clone();
        let node_list = nodes.read().unwrap_or_else(|p| p.into_inner()).clone();
        // 任务里必须重新读「当前」节点表：克隆出来的旧列表检测不到测速期间
        // 用户改端口/密码，旧结果会把新配置标成健康。
        let nodes_lock = Arc::clone(&nodes);
        for target in set.health_targets() {
            let leaves = set.leaf_nodes(&target.group);
            if leaves.is_empty() {
                continue;
            }
            // 调度身份必须包含测速 URL、参与测速的成员及其连接指纹：只按组名
            // 记 last_run 时，改 URL/成员或同名节点换端口后仍会等完旧周期。
            let member_key = leaves
                .iter()
                .map(|name| {
                    node_list
                        .iter()
                        .find(|n| &n.name == name)
                        .map(|n| format!("{}#{}", name, n.connection_fingerprint()))
                        .unwrap_or_else(|| name.clone())
                })
                .collect::<Vec<_>>()
                .join("\u{1f}");
            let schedule_key = format!("{}|{}|{}", target.group, target.test_url, member_key);
            let due = last_run
                .get(&schedule_key)
                .map(|t| t.elapsed() >= target.interval)
                .unwrap_or(true);
            if !due {
                continue;
            }
            {
                let mut running = running.lock().unwrap_or_else(|p| p.into_inner());
                if running.contains(&schedule_key) {
                    // 同一份组+测速配置上一轮还在探测：本轮跳过。
                    continue;
                }
                running.insert(schedule_key.clone());
            }
            last_run.insert(schedule_key.clone(), Instant::now());
            let nodes_for_group = node_list.clone();
            let nodes_for_write = Arc::clone(&nodes_lock);
            let health_for_group = health.clone();
            let target_for_group = target.clone();
            let schedule_key_for_group = schedule_key.clone();
            let running_for_group = Arc::clone(&running);
            tokio::spawn(async move {
                struct RunningGuard {
                    set: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
                    group: String,
                }
                impl Drop for RunningGuard {
                    fn drop(&mut self) {
                        if let Ok(mut g) = self.set.lock() {
                            g.remove(&self.group);
                        }
                        // 本轮结束主动唤醒调度器：等待循环跳过 running 组后
                        // 不能干睡到 30s，否则下一轮要等下一次定时才启动。
                        crate::cron::wake_scheduler();
                    }
                }
                let _running_guard = RunningGuard {
                    set: Arc::clone(&running_for_group),
                    group: schedule_key_for_group.clone(),
                };
                for name in leaves {
                    let Some(node) = nodes_for_group.iter().find(|n| n.name == name).cloned()
                    else {
                        continue;
                    };
                    // 结果绑定到「这次探测用的节点快照」：期间用户改了端口/密码，
                    // 旧端口随后返回的成功不能写成新配置的健康状态。
                    let snapshot = serde_json::to_string(&node).unwrap_or_default();
                    // 共享在途结果：同一节点 + 同一测速目标在别的组已经探过时，
                    // 直接复用那次拨号的结果，不重复建连。耗时也复用 leader
                    // 的统一计时，避免后加入的组因等待更短被记成更快。
                    let report = outbound::probe_node_shared(
                        &node,
                        &target_for_group.test_url,
                        target_for_group.timeout,
                    )
                    .await;
                    let result = &report.result;
                    // Bypass / Skipped 都不是节点故障：前者是目标不在 allowed-ips，
                    // 后者是与在线隧道共用 peer 但配置不同（已主动跳过）。
                    // 既不算健康，也不能累计失败把正常分流节点剔除。
                    if matches!(
                        result,
                        Err(e) if matches!(
                            e.kind,
                            outbound::ProbeFail::Bypass | outbound::ProbeFail::Skipped
                        )
                    ) {
                        let why = match result {
                            Err(e) if e.kind == outbound::ProbeFail::Bypass => {
                                "测速目标不经隧道（Bypass）"
                            }
                            _ => "与在线 WireGuard 隧道共用 peer，已跳过",
                        };
                        crate::logging::info(
                            "strategy",
                            format!(
                                "策略组 {} 健康检查跳过：{}，{}",
                                target_for_group.group, name, why
                            ),
                        );
                        continue;
                    }
                    // 与写入同一个临界区：持节点表读锁做「版本核对 + record」，
                    // 热重载替换节点表要拿写锁，无法在校验之后插进来。
                    let guard = nodes_for_write.read().unwrap_or_else(|p| p.into_inner());
                    let unchanged = guard
                        .iter()
                        .find(|n| n.name == name)
                        .map(|n| serde_json::to_string(n).unwrap_or_default() == snapshot)
                        .unwrap_or(false);
                    if !unchanged {
                        crate::logging::info(
                            "strategy",
                            format!("节点 {name} 配置在测速期间已变更，丢弃本次结果"),
                        );
                        continue;
                    }
                    let ok = report.result.is_ok();
                    let latency = if ok {
                        Some(report.elapsed_ms)
                    } else {
                        None
                    };
                    health_for_group.record_scoped(
                        &target_for_group.scope,
                        &name,
                        Transport::Tcp,
                        ok,
                        latency,
                        target_for_group.failure_threshold,
                        target_for_group.recovery_threshold,
                        crate::stats::now_ms(),
                    );
                    drop(guard);
                    if !ok {
                        crate::logging::warn(
                            "strategy",
                            format!(
                                "策略组 {} 健康检查失败：{}（{}）",
                                target_for_group.group, name, target_for_group.test_url
                            ),
                        );
                    }
                }
                running_for_group
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&schedule_key_for_group);
            });
        }
        // 后台省电：没有测速目标时挂起等配置变化/停机；有目标时睡到最近到期。
        // 原来固定 1s 醒一次，空表也每秒扫两把锁。
        let targets = set.health_targets();
        if targets.is_empty() {
            tokio::select! {
                _ = crate::cron::SCHED_STOP.notified() => break,
                _ = wake.changed() => {}
            }
            continue;
        }
        let mut wait = Duration::from_secs(30);
        for t in &targets {
            let leaves = set.leaf_nodes(&t.group);
            let member_key = leaves
                .iter()
                .map(|name| {
                    node_list
                        .iter()
                        .find(|n| &n.name == name)
                        .map(|n| format!("{}#{}", name, n.connection_fingerprint()))
                        .unwrap_or_else(|| name.clone())
                })
                .collect::<Vec<_>>()
                .join("\u{1f}");
            let key = format!("{}|{}|{}", t.group, t.test_url, member_key);
            // 正在跑的组不参与下次唤醒计算；它结束时会主动 wake。
            if running
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains(&key)
            {
                continue;
            }
            let due_in = match last_run.get(&key) {
                Some(at) => t.interval.saturating_sub(at.elapsed()),
                None => Duration::from_millis(0),
            };
            if due_in < wait {
                wait = due_in;
            }
        }
        tokio::select! {
            _ = crate::cron::SCHED_STOP.notified() => break,
            _ = wake.changed() => {}
            _ = tokio::time::sleep(wait.max(Duration::from_millis(1))) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ProxyGroup, RuleConf};
    use crate::engine::{Action, ConnKind, RuleEngine};
    use serde_json::json;

    fn node(name: &str, kind: &str) -> Node {
        serde_json::from_value(json!({
            "name": name,
            "type": kind,
            "server": "127.0.0.1",
            "port": 1080,
            "password": "x"
        }))
        .unwrap()
    }

    fn group(name: &str, kind: &str, members: &[&str]) -> ProxyGroup {
        ProxyGroup {
            name: name.into(),
            kind: kind.into(),
            members: members.iter().map(|m| m.to_string()).collect(),
            ..Default::default()
        }
    }

    fn config(nodes: Vec<Node>, groups: Vec<ProxyGroup>, selections: &[(&str, &str)]) -> Config {
        let mut cfg = Config::default();
        cfg.nodes = nodes;
        cfg.proxy_groups = groups;
        cfg.group_selections = selections
            .iter()
            .map(|(g, m)| (g.to_string(), m.to_string()))
            .collect();
        cfg
    }

    fn health_ok(health: &HealthRegistry, name: &str, latency: u64, ft: u32, rt: u32) {
        health.record(
            name,
            Transport::Tcp,
            true,
            Some(latency),
            ft,
            rt,
            crate::stats::now_ms(),
        );
    }

    fn health_fail(health: &HealthRegistry, name: &str, times: u32, ft: u32, rt: u32) {
        let now = crate::stats::now_ms();
        for i in 0..times {
            health.record(name, Transport::Tcp, false, None, ft, rt, now + i as u64);
        }
    }

    #[test]
    fn select_group_uses_persisted_selection() {
        let cfg = config(
            vec![node("n1", "ss"), node("n2", "ss")],
            vec![group("G", "select", &["n1", "n2"])],
            &[("G", "n2")],
        );
        let set = StrategySet::from_config(&cfg);
        let h = HealthRegistry::new();
        let r = set.resolve_group("G", Transport::Tcp, &h).unwrap();
        assert_eq!(r.node, "n2");
        assert_eq!(r.chain, vec!["G", "n2"]);
    }

    #[test]
    fn select_group_without_selection_uses_first_member() {
        let cfg = config(
            vec![node("n1", "ss"), node("n2", "ss")],
            vec![group("G", "select", &["n1", "n2"])],
            &[],
        );
        let set = StrategySet::from_config(&cfg);
        let r = set
            .resolve_group("G", Transport::Tcp, &HealthRegistry::new())
            .unwrap();
        assert_eq!(r.node, "n1");
    }

    #[test]
    fn fallback_switches_after_failure_threshold_and_recovers() {
        let mut g = group("F", "fallback", &["n1", "n2"]);
        g.failure_threshold = 2;
        g.recovery_threshold = 2;
        let cfg = config(vec![node("n1", "ss"), node("n2", "ss")], vec![g], &[]);
        let set = StrategySet::from_config(&cfg);
        let h = HealthRegistry::new();

        assert_eq!(
            set.resolve_group("F", Transport::Tcp, &h).unwrap().node,
            "n1"
        );
        health_fail(&h, "n1", 1, 2, 2);
        assert_eq!(
            set.resolve_group("F", Transport::Tcp, &h).unwrap().node,
            "n1"
        );
        health_fail(&h, "n1", 1, 2, 2);
        assert_eq!(
            set.resolve_group("F", Transport::Tcp, &h).unwrap().node,
            "n2"
        );

        health_ok(&h, "n1", 1, 2, 2);
        assert_eq!(
            set.resolve_group("F", Transport::Tcp, &h).unwrap().node,
            "n2"
        );
        health_ok(&h, "n1", 1, 2, 2);
        assert_eq!(
            set.resolve_group("F", Transport::Tcp, &h).unwrap().node,
            "n1"
        );
    }

    #[test]
    fn recent_real_failure_overrides_probe_success() {
        let mut g = group("F", "fallback", &["n1", "n2"]);
        g.failure_threshold = 1;
        g.recovery_threshold = 1;
        let cfg = config(
            vec![node("n1", "ss"), node("n2", "ss")],
            vec![g],
            &[("F", "n1")],
        );
        let set = StrategySet::from_config(&cfg);
        let scope = set.group_health_scope("F");
        let h = HealthRegistry::new();
        let now = crate::stats::now_ms();
        // 组内主动测速刚成功，但业务连接真实失败达到阈值：不能继续选 n1。
        h.record_scoped(&scope, "n1", Transport::Tcp, true, Some(5), 1, 1, now);
        h.record("n1", Transport::Tcp, false, None, 1, 1, now);
        assert_eq!(
            set.resolve_group("F", Transport::Tcp, &h).unwrap().node,
            "n2"
        );
        // 真实连接恢复达到阈值后，测速结论重新生效。
        h.record("n1", Transport::Tcp, true, Some(5), 1, 1, now);
        assert_eq!(
            set.resolve_group("F", Transport::Tcp, &h).unwrap().node,
            "n1"
        );
    }

    #[test]
    fn url_test_picks_lowest_latency_and_respects_tolerance() {
        let mut g = group("U", "url-test", &["n1", "n2"]);
        g.tolerance = 50;
        let cfg = config(
            vec![node("n1", "ss"), node("n2", "ss")],
            vec![g.clone(), group("V", "url-test", &["n1", "n2"])],
            &[("U", "n1")],
        );
        let set = StrategySet::from_config(&cfg);
        let h = HealthRegistry::new();
        health_ok(&h, "n1", 100, 1, 1);
        health_ok(&h, "n2", 80, 1, 1);
        // U 保留当前选择：100 <= 80 + 50。
        assert_eq!(
            set.resolve_group("U", Transport::Tcp, &h).unwrap().node,
            "n1"
        );
        // V 没有当前选择，选最低延迟。
        assert_eq!(
            set.resolve_group("V", Transport::Tcp, &h).unwrap().node,
            "n2"
        );
    }

    #[test]
    fn load_balance_hashes_target_and_round_robin_alternates() {
        let mut lb = group("LB", "load-balance", &["n1", "n2"]);
        lb.lb_mode = "consistent-hash".into();
        let cfg = config(vec![node("n1", "ss"), node("n2", "ss")], vec![lb], &[]);
        let set = StrategySet::from_config(&cfg);
        let h = HealthRegistry::new();
        health_ok(&h, "n1", 10, 1, 1);
        health_ok(&h, "n2", 20, 1, 1);
        let a = set
            .resolve_group_with_target("LB", Transport::Tcp, &h, Some("example.com:443"))
            .unwrap()
            .node;
        let b = set
            .resolve_group_with_target("LB", Transport::Tcp, &h, Some("example.com:443"))
            .unwrap()
            .node;
        assert_eq!(a, b, "同一目标键必须落同一节点");
        // 至少验证不同目标键不会因为轮询计数而漂移：连续同一 key 仍是同一节点。
        let _ = set
            .resolve_group_with_target("LB", Transport::Tcp, &h, Some("other.com:443"))
            .unwrap();

        let mut rr = group("RR", "load-balance", &["n1", "n2"]);
        rr.lb_mode = "round-robin".into();
        let cfg = config(vec![node("n1", "ss"), node("n2", "ss")], vec![rr], &[]);
        let set = StrategySet::from_config(&cfg);
        let h = HealthRegistry::new();
        let first = set.resolve_group("RR", Transport::Tcp, &h).unwrap().node;
        let second = set.resolve_group("RR", Transport::Tcp, &h).unwrap().node;
        assert_ne!(first, second, "round-robin 必须轮询");
    }

    #[test]
    fn url_test_switch_gate_waits_30s_but_unhealthy_switches_immediately() {
        let now = Arc::new(std::sync::Mutex::new(Instant::now()));
        let clock_now = now.clone();
        let clock: Clock = Arc::new(move || *clock_now.lock().unwrap());
        let mut g = group("U", "url-test", &["n1", "n2"]);
        g.tolerance = 0;
        g.switch_interval = 30;
        g.failure_threshold = 1;
        g.recovery_threshold = 1;
        let cfg = config(vec![node("n1", "ss"), node("n2", "ss")], vec![g], &[]);
        let set = StrategySet::from_config_with_clock(&cfg, clock);
        let h = HealthRegistry::new();
        health_ok(&h, "n1", 100, 1, 1);
        health_ok(&h, "n2", 50, 1, 1);
        // 首次解析没有 current，直接命中最低延迟 n2，并记录切换时刻。
        assert_eq!(
            set.resolve_group("U", Transport::Tcp, &h).unwrap().node,
            "n2"
        );
        // n1 变快，但 30s 闸未到，保持 n2。
        health_ok(&h, "n1", 5, 1, 1);
        assert_eq!(
            set.resolve_group("U", Transport::Tcp, &h).unwrap().node,
            "n2"
        );
        // 时钟前进 31s，允许切到更优 n1。
        *now.lock().unwrap() += Duration::from_secs(31);
        assert_eq!(
            set.resolve_group("U", Transport::Tcp, &h).unwrap().node,
            "n1"
        );
        // n1 被判定不可用：即使闸未到也立即切回 n2。
        health_fail(&h, "n1", 1, 1, 1);
        assert_eq!(
            set.resolve_group("U", Transport::Tcp, &h).unwrap().node,
            "n2"
        );
    }

    #[test]
    fn health_json_exports_groups_and_members() {
        let cfg = config(
            vec![node("n1", "ss"), node("n2", "ss")],
            vec![group("LB", "load-balance", &["n1", "n2"])],
            &[],
        );
        let set = StrategySet::from_config(&cfg);
        let h = HealthRegistry::new();
        health_ok(&h, "n1", 42, 1, 1);
        // UDP 只有真实连接结果（没有主动测速快照）：诊断页不能因为 TCP
        // 测速记录存在就把 UDP 显示成 unknown。
        h.record(
            "n1",
            Transport::Udp,
            true,
            Some(9),
            1,
            1,
            crate::stats::now_ms(),
        );
        let v = set.health_json(&h);
        let groups = v.as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["name"], "LB");
        assert_eq!(groups[0]["type"], "load-balance");
        assert_eq!(groups[0]["lbMode"], "consistent-hash");
        assert_eq!(groups[0]["members"][0]["health"]["tcp"]["latencyMs"], 42);
        assert_eq!(
            groups[0]["members"][0]["health"]["udp"]["status"],
            "healthy"
        );
        assert_eq!(groups[0]["members"][1]["health"], serde_json::Value::Null);
    }

    #[test]
    fn udp_never_uses_tcp_probe_or_trojan_node() {
        // trojan 本身已支持 UDP；这里显式 udp:false，验证「TCP 健康不能给 UDP 背书」。
        let mut tj = node("tj", "trojan");
        tj.udp = Some(false);
        let cfg = config(
            vec![tj, node("ss", "ss")],
            vec![group("F", "fallback", &["tj", "ss"])],
            &[],
        );
        let set = StrategySet::from_config(&cfg);
        let h = HealthRegistry::new();
        health_ok(&h, "tj", 1, 1, 1);
        // TCP 仍可以走 trojan 的首选。
        assert_eq!(
            set.resolve_group("F", Transport::Tcp, &h).unwrap().node,
            "tj"
        );
        // UDP 必须跳过不支持 UDP 的 trojan，不能拿 TCP 健康当 UDP 可用。
        assert_eq!(
            set.resolve_group("F", Transport::Udp, &h).unwrap().node,
            "ss"
        );

        let mut only_tj_node = node("tj", "trojan");
        only_tj_node.udp = Some(false);
        let only_tj = config(
            vec![only_tj_node],
            vec![group("F", "fallback", &["tj"])],
            &[],
        );
        let set = StrategySet::from_config(&only_tj);
        let err = set
            .resolve_group("F", Transport::Udp, &HealthRegistry::new())
            .unwrap_err();
        assert_eq!(err.code, "no_available_member");
        assert!(err.message.contains("不支持 UDP"));
    }

    #[test]
    fn udp_failure_gets_a_limited_retry_after_cooldown() {
        let mut g = group("F", "fallback", &["n1"]);
        g.failure_threshold = 1;
        g.recovery_threshold = 2;
        let cfg = config(vec![node("n1", "ss")], vec![g], &[]);
        let set = StrategySet::from_config(&cfg);
        let h = HealthRegistry::new();
        let now = crate::stats::now_ms();
        // 冷却期内仍按故障排除。
        h.record("n1", Transport::Udp, false, None, 1, 2, now);
        assert!(set.resolve_group("F", Transport::Udp, &h).is_err());
        // 超过冷却时间后放回候选，让真实 UDP 流量复试。
        h.record(
            "n1",
            Transport::Udp,
            false,
            None,
            1,
            2,
            now.saturating_sub(UDP_RETRY_COOLDOWN_MS + 1),
        );
        assert_eq!(
            set.resolve_group("F", Transport::Udp, &h).unwrap().node,
            "n1"
        );
        // 复试成功一次仍处于恢复阈值之下，但必须继续允许下一次复试。
        h.record("n1", Transport::Udp, true, Some(9), 1, 2, now);
        assert_eq!(
            set.resolve_group("F", Transport::Udp, &h).unwrap().node,
            "n1"
        );
        // 连续成功达到恢复阈值后恢复健康。
        h.record("n1", Transport::Udp, true, Some(9), 1, 2, now);
        assert_eq!(
            set.resolve_group("F", Transport::Udp, &h).unwrap().node,
            "n1"
        );
    }

    #[test]
    fn trojan_and_vless_support_udp_by_default() {
        for kind in ["trojan", "vless"] {
            let cfg = config(
                vec![node("n", kind)],
                vec![group("F", "fallback", &["n"])],
                &[],
            );
            let set = StrategySet::from_config(&cfg);
            let r = set
                .resolve_group("F", Transport::Udp, &HealthRegistry::new())
                .unwrap();
            assert_eq!(r.node, "n", "{} 默认应可用于 UDP", kind);
        }
    }

    #[test]
    fn nested_groups_resolve_through_chain() {
        let cfg = config(
            vec![node("n1", "ss")],
            vec![
                group("inner", "select", &["n1"]),
                group("outer", "select", &["inner"]),
            ],
            &[],
        );
        let set = StrategySet::from_config(&cfg);
        let r = set
            .resolve_group("outer", Transport::Tcp, &HealthRegistry::new())
            .unwrap();
        assert_eq!(r.chain, vec!["outer", "inner", "n1"]);
    }

    #[test]
    fn cycle_is_reported_and_cannot_be_enabled() {
        let cfg = config(
            vec![node("n1", "ss")],
            vec![group("A", "select", &["B"]), group("B", "select", &["A"])],
            &[],
        );
        let set = StrategySet::from_config(&cfg);
        assert!(!set.is_usable("A"));
        assert!(!set.is_usable("B"));
        assert!(set.issues().iter().any(|i| i.code == "cycle"));
        assert_eq!(
            set.resolve_group("A", Transport::Tcp, &HealthRegistry::new())
                .unwrap_err()
                .code,
            "disabled_group"
        );
    }

    #[test]
    fn empty_group_missing_reference_and_duplicate_node_are_detected() {
        let cfg = config(
            vec![node("n1", "ss"), node("n1", "ss")],
            vec![
                group("empty", "select", &[]),
                group("missing", "select", &["ghost"]),
                group("dup", "select", &["n1"]),
            ],
            &[],
        );
        let set = StrategySet::from_config(&cfg);
        assert!(set.issues().iter().any(|i| i.code == "empty_group"));
        assert!(set.issues().iter().any(|i| i.code == "missing_reference"));
        assert!(set.issues().iter().any(|i| i.code == "duplicate_node"));
        assert!(set
            .issues()
            .iter()
            .any(|i| i.code == "duplicate_node_reference"));
        assert!(!set.is_usable("dup"));
    }

    #[test]
    fn stale_selection_is_explicit_error() {
        let cfg = config(
            vec![node("n1", "ss")],
            vec![group("G", "select", &["n1"])],
            &[("G", "removed-node")],
        );
        let set = StrategySet::from_config(&cfg);
        assert!(!set.is_usable("G"));
        assert!(set.issues().iter().any(|i| i.code == "stale_selection"));
    }

    #[test]
    fn two_rules_can_hit_two_independent_groups() {
        let mut cfg = config(
            vec![node("n1", "ss"), node("n2", "ss")],
            vec![
                group("组A", "select", &["n1"]),
                group("组B", "select", &["n2"]),
            ],
            &[],
        );
        cfg.rules = vec![
            RuleConf {
                kind: "DOMAIN".into(),
                value: "a.example".into(),
                action: "组A".into(),
                source: Some("测试".into()),
                meta: None,
                no_resolve: false,
                enabled: true,
            },
            RuleConf {
                kind: "DOMAIN".into(),
                value: "b.example".into(),
                action: "组B".into(),
                source: Some("测试".into()),
                meta: None,
                no_resolve: false,
                enabled: true,
            },
        ];
        let engine = RuleEngine::from_config(&cfg);
        let set = StrategySet::from_config(&cfg);
        let h = HealthRegistry::new();
        let (a, _) = engine.decide_detail(
            Some("a.example"),
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            443,
            ConnKind::Tcp,
        );
        let (b, _) = engine.decide_detail(
            Some("b.example"),
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            443,
            ConnKind::Tcp,
        );
        assert_eq!(a, Action::Group("组A".into()));
        assert_eq!(b, Action::Group("组B".into()));
        assert_eq!(
            set.resolve_group("组A", Transport::Tcp, &h).unwrap().node,
            "n1"
        );
        assert_eq!(
            set.resolve_group("组B", Transport::Tcp, &h).unwrap().node,
            "n2"
        );
    }

    #[test]
    fn tcp_and_udp_current_members_are_independent() {
        let state = GroupState::new(default_clock());
        state.mark_switch(Transport::Tcp, "n1");
        state.mark_switch(Transport::Udp, "n2");
        assert_eq!(state.current(Transport::Tcp).as_deref(), Some("n1"));
        assert_eq!(state.current(Transport::Udp).as_deref(), Some("n2"));
        // 一条 UDP 流切换不能改 TCP 当前成员。
        state.mark_switch(Transport::Udp, "n3");
        assert_eq!(state.current(Transport::Tcp).as_deref(), Some("n1"));
        assert_eq!(state.current(Transport::Udp).as_deref(), Some("n3"));
    }

    #[test]
    fn health_revision_advances_with_records_and_epoch() {
        let health = HealthRegistry::new();
        let start = health.revision();
        health.record_scoped("conn", "n1", Transport::Tcp, true, Some(8), 1, 1, 1);
        let after_record = health.revision();
        assert!(after_record > start);
        health.set_epoch(health.epoch() + 1);
        assert!(health.revision() > after_record);
    }

    #[test]
    fn diag_prefers_connection_failure_over_older_probe_success() {
        let probe = TransportHealth {
            healthy: Some(true),
            latency_ms: Some(8),
            last_check_ms: 10,
            ..Default::default()
        };
        let conn = TransportHealth {
            healthy: Some(false),
            consecutive_failures: 3,
            last_check_ms: 20,
            ..Default::default()
        };
        let merged = diag_transport(Some(&probe), Some(&conn));
        assert_eq!(merged.healthy, Some(false));
        // 探测延迟仍单独保留，便于页面展示“上次探测 8ms”。
        assert_eq!(merged.latency_ms, Some(8));
        assert_eq!(merged.last_check_ms, 20);
    }

    #[test]
    fn health_results_are_isolated_by_group_and_probe_scope() {
        let health = HealthRegistry::new();
        health.record_scoped(
            "probe|A|https://a",
            "n1",
            Transport::Tcp,
            false,
            None,
            1,
            1,
            1,
        );
        health.record_scoped(
            "probe|B|https://b",
            "n1",
            Transport::Tcp,
            true,
            Some(8),
            1,
            1,
            2,
        );
        assert_eq!(
            health.availability_scoped("probe|A|https://a", "n1", Transport::Tcp, 1, 1),
            Availability::Unhealthy
        );
        assert_eq!(
            health.availability_scoped("probe|B|https://b", "n1", Transport::Tcp, 1, 1),
            Availability::Healthy
        );
        assert_eq!(
            health.availability_scoped("probe|A|https://a", "n1", Transport::Tcp, 1, 1),
            Availability::Unhealthy,
            "B 组成功不能把 A 组的失败洗掉"
        );
    }

    #[test]
    fn stale_health_epoch_is_dropped_at_write_entry() {
        let health = HealthRegistry::new();
        let old_epoch = health.epoch();
        health.set_epoch(old_epoch + 1);
        assert!(!health.record_versioned(
            old_epoch,
            CONN_SCOPE,
            "n1",
            Transport::Udp,
            true,
            Some(1),
            1,
            1,
            crate::stats::now_ms(),
        ));
        assert_eq!(
            health.availability("n1", Transport::Udp, 1, 1),
            Availability::Unknown,
            "旧代结果不能在热重载后写回"
        );
        assert!(health.record_versioned(
            old_epoch + 1,
            CONN_SCOPE,
            "n1",
            Transport::Udp,
            true,
            Some(1),
            1,
            1,
            crate::stats::now_ms(),
        ));
        assert_eq!(
            health.availability("n1", Transport::Udp, 1, 1),
            Availability::Healthy
        );
    }

    #[test]
    fn rendezvous_hash_keeps_unrelated_targets_when_member_removed() {
        let before = vec!["A".to_string(), "B".to_string(), "C".to_string()];
        let after = vec!["A".to_string(), "B".to_string()];
        let mut moved = 0;
        for i in 0..1000 {
            let key = format!("target-{i}.example:443");
            let old = rendezvous_index(&key, "G", &before);
            let new = rendezvous_index(&key, "G", &after);
            if old != 2 && old != new {
                moved += 1;
            }
        }
        assert_eq!(moved, 0, "移除 C 不能迁移原本落在 A/B 的目标");
    }

    #[test]
    fn group_thresholds_are_evaluated_from_shared_raw_counts() {
        let health = HealthRegistry::new();
        let now = crate::stats::now_ms();
        // 阈值 1 的组记一次失败，不能直接把阈值 3 的组也判死。
        health.record("n1", Transport::Tcp, false, None, 1, 2, now);
        assert_eq!(
            health.availability("n1", Transport::Tcp, 1, 2),
            Availability::Unhealthy
        );
        assert_eq!(
            health.availability("n1", Transport::Tcp, 3, 2),
            Availability::Unknown,
            "阈值 3 的组只看到 1 次失败，不应立即跳过"
        );
        health.record("n1", Transport::Tcp, false, None, 3, 2, now + 1);
        health.record("n1", Transport::Tcp, false, None, 3, 2, now + 2);
        assert_eq!(
            health.availability("n1", Transport::Tcp, 3, 2),
            Availability::Unhealthy
        );

        // 低阈值组连续记 3 次失败，即使高阈值组没亲手记到第 3 次，
        // 原始失败计数也已达到高阈值，必须判死。
        let h2 = HealthRegistry::new();
        for i in 0..3 {
            h2.record("n1", Transport::Tcp, false, None, 1, 2, now + i);
        }
        assert_eq!(
            h2.availability("n1", Transport::Tcp, 3, 2),
            Availability::Unhealthy
        );
    }

    #[test]
    fn shared_success_does_not_recover_higher_threshold_group_early() {
        let health = HealthRegistry::new();
        let now = crate::stats::now_ms();
        // 低阈值组（恢复 1 次）先观测到一次成功，只允许它自己恢复；
        // 要求连续成功 2 次的组必须等第二次成功。
        health.record("n1", Transport::Tcp, true, Some(10), 1, 1, now);
        assert_eq!(
            health.availability("n1", Transport::Tcp, 1, 1),
            Availability::Healthy
        );
        assert_eq!(
            health.availability("n1", Transport::Tcp, 1, 2),
            Availability::Unknown,
            "共享节点只成功一次，恢复阈值为 2 的组不能提前判健康"
        );
        health.record("n1", Transport::Tcp, true, Some(10), 1, 1, now + 1);
        assert_eq!(
            health.availability("n1", Transport::Tcp, 1, 2),
            Availability::Healthy
        );
    }

    #[test]
    fn failed_node_gets_limited_retry_after_cooldown_without_probe() {
        let health = HealthRegistry::new();
        let old = crate::stats::now_ms().saturating_sub(RECENT_CONN_FAILURE_MS + 1);
        health.record("n1", Transport::Tcp, false, None, 1, 2, old);
        assert_eq!(
            health.availability("n1", Transport::Tcp, 1, 2),
            Availability::Unhealthy
        );
        assert_eq!(
            effective_availability(&health, "n1", Transport::Tcp, 1, 2, Availability::Unknown),
            Availability::Unknown,
            "冷却结束后没有主动测速也必须允许一次真实连接复试"
        );
    }

    #[test]
    fn reload_inherits_switch_state_only_when_group_definition_is_unchanged() {
        let mut cfg = config(
            vec![node("n1", "ss"), node("n2", "ss")],
            vec![group("G", "url-test", &["n1", "n2"])],
            &[],
        );
        let old = StrategySet::from_config(&cfg);
        old.states
            .get("G")
            .unwrap()
            .mark_switch(Transport::Tcp, "n2");
        old.states
            .get("G")
            .unwrap()
            .mark_switch(Transport::Udp, "n1");

        let same = StrategySet::from_config_inheriting(&cfg, Some(&old));
        assert_eq!(
            same.states
                .get("G")
                .unwrap()
                .current(Transport::Tcp)
                .as_deref(),
            Some("n2"),
            "只改过滤规则/策略快照重建时不能重置当前成员"
        );
        assert_eq!(
            same.states
                .get("G")
                .unwrap()
                .current(Transport::Udp)
                .as_deref(),
            Some("n1")
        );

        cfg.proxy_groups[0].members = vec!["n2".into(), "n1".into()];
        let changed = StrategySet::from_config_inheriting(&cfg, Some(&old));
        assert_eq!(
            changed.states.get("G").unwrap().current(Transport::Tcp),
            None,
            "成员顺序变化属于配置变更，必须重置自动选路状态"
        );
    }

    #[test]
    fn availability_uses_current_group_threshold_not_recorded_snapshot() {
        let h = HealthRegistry::new();
        let scope = probe_scope("T", "http://probe");
        h.record_scoped(&scope, "n1", Transport::Tcp, true, Some(10), 1, 1, 1);
        // 记录时组阈值是 5，只失败 1 次仍是 healthy=true。
        h.record_scoped(&scope, "n1", Transport::Tcp, false, None, 5, 2, 2);
        assert_eq!(
            h.availability_scoped(&scope, "n1", Transport::Tcp, 1, 2),
            Availability::Unhealthy,
            "读取方当前阈值更严时，已有失败计数必须立即参与判定"
        );
        assert_eq!(
            h.availability_scoped(&scope, "n1", Transport::Tcp, 2, 2),
            Availability::Healthy,
            "失败计数未达当前阈值时不能误判为死节点"
        );
    }

    #[test]
    fn nested_group_leaf_uses_parent_scope_latency_and_health() {
        let mut inner = group("inner", "url-test", &["n1", "n2"]);
        inner.test_url = "http://inner".into();
        let mut outer = group("outer", "url-test", &["inner"]);
        outer.test_url = "http://outer".into();
        let cfg = config(
            vec![node("n1", "ss"), node("n2", "ss")],
            vec![inner.clone(), outer.clone()],
            &[],
        );
        let set = StrategySet::from_config(&cfg);
        let h = HealthRegistry::new();
        let inner_scope = probe_scope("inner", &inner.test_url);
        let outer_scope = probe_scope("outer", &outer.test_url);
        h.record_scoped(&inner_scope, "n1", Transport::Tcp, true, Some(100), 1, 1, 1);
        h.record_scoped(&inner_scope, "n2", Transport::Tcp, true, Some(80), 1, 1, 1);
        // 子组选 n2；父组实际测到 n2 更快，必须覆盖子组延迟而不是沿用 80。
        h.record_scoped(&outer_scope, "n2", Transport::Tcp, true, Some(10), 1, 1, 1);
        let r = set.resolve_group("outer", Transport::Tcp, &h).unwrap();
        assert_eq!(r.node, "n2");
        assert_eq!(r.latency_ms, Some(10));
        assert!(r.leaf_available, "父组明确健康时应覆盖子组可用性");
    }

    #[test]
    fn low_recovery_group_cannot_clear_high_recovery_group() {
        let h = HealthRegistry::new();
        let now = crate::stats::now_ms();
        // 高阈值组先恢复过一次，再连续失败 3 次判死。
        h.record("n1", Transport::Tcp, true, Some(5), 3, 1, now);
        for i in 0..3 {
            h.record("n1", Transport::Tcp, false, None, 3, 3, now + i);
        }
        assert_eq!(
            h.availability("n1", Transport::Tcp, 3, 3),
            Availability::Unhealthy
        );
        // 低恢复阈值组只成功 1 次：它自己可以恢复，但不能把高阈值组
        // 的恢复计数也清零。
        h.record("n1", Transport::Tcp, true, Some(4), 3, 1, now + 10);
        let high = h.availability("n1", Transport::Tcp, 3, 3);
        assert_ne!(
            high,
            Availability::Healthy,
            "高阈值组只看到 1 次成功，不能被低阈值组提前判恢复"
        );
    }
}
