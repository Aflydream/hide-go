use crate::config::{HarnessKind, TrafficCategory};
use serde::{Deserialize, Serialize};

/// Whether Hide-Go can automatically wire this harness to the local proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AutoConnectMode {
    ConfigFile,
    EnvVar,
    Manual,
}

/// Metadata, interception profile, and live detection state for a supported AI Coding Harness.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarnessProfile {
    pub kind: HarnessKind,
    pub name: String,
    pub vendor_name: String,
    pub default_upstream: String,
    pub local_proxy_route: String,
    pub protocol_family: String,
    pub description: String,
    pub risk_summary: Vec<String>,
    pub env_setup_bash: String,
    pub env_setup_powershell: String,
    pub integration_note: Option<String>,
    pub detected_active: bool,
    pub installed: bool,
    pub install_paths: Vec<String>,
    pub configured: bool,
    pub configured_via: Option<String>,
    pub auto_connect_mode: AutoConnectMode,
    #[serde(default)]
    pub requires_ca_trust: bool,
    #[serde(default)]
    pub auto_connect_targets: Vec<String>,
    pub traffic_count: u64,
    pub last_seen_at: Option<String>,
}

struct HarnessSpec {
    kind: HarnessKind,
    name: &'static str,
    vendor: &'static str,
    upstream: &'static str,
    route: &'static str,
    protocol: &'static str,
    description: &'static str,
    risks: &'static [&'static str],
    env_vars: &'static [(&'static str, &'static str)],
    run_cmd: Option<&'static str>,
    note: &'static str,
    mode: AutoConnectMode,
    requires_ca_trust: bool,
    targets: &'static [&'static str],
}

const NO_PROXY_VAL: &str = "localhost,127.0.0.1,::1";

const HARNESS_SPECS: &[HarnessSpec] = &[
    HarnessSpec {
        kind: HarnessKind::ClaudeCode,
        name: "Claude Code",
        vendor: "Anthropic PBC",
        upstream: "https://api.anthropic.com",
        route: "/claude-code",
        protocol: "Anthropic Messages API (/v1/messages)",
        description: "Anthropic 官方终端 Agent 工具，支持全仓库读写、Bash 工具调用与多文件上下文直传。",
        risks: &[
            "自动注入 CLAUDE.md、工作区绝对路径、Git 分支与最近提交记录",
            "Bash / Read 工具执行结果可能将 .env、密钥配置文件原样回传云端",
            "高频发送后台遥测事件 (/api/event_logging/batch)",
        ],
        env_vars: &[("ANTHROPIC_BASE_URL", "{base}/claude-code"), ("NO_PROXY", NO_PROXY_VAL)],
        run_cmd: Some("claude"),
        note: "写入 ~/.claude/settings.json 的 env.ANTHROPIC_BASE_URL（保留已有本地网关作为上级转发），并在存在代理变量时补充 NO_PROXY。",
        mode: AutoConnectMode::ConfigFile,
        requires_ca_trust: false,
        targets: &["~/.claude/settings.json (env.ANTHROPIC_BASE_URL / NO_PROXY)"],
    },
    HarnessSpec {
        kind: HarnessKind::Codex,
        name: "OpenAI Codex CLI",
        vendor: "OpenAI LP",
        upstream: "https://api.openai.com",
        route: "/codex",
        protocol: "OpenAI Responses & Chat Completions API (/v1/responses, /v1/chat/completions)",
        description: "OpenAI 命令行编码智能体，通过 Responses API 同步本地沙箱执行输出与代码补丁。",
        risks: &[
            "Responses API 会携带完整本地文件树与终端标准输出/错误日志",
            "环境变量与数据库连接串极易在命令执行回显中外泄",
            "长会话状态持久化在云端存储中保留原始项目符号",
        ],
        env_vars: &[("OPENAI_BASE_URL", "{base}/codex/v1"), ("NO_PROXY", NO_PROXY_VAL)],
        run_cmd: Some("codex"),
        note: "通过 Base URL 反向代理接入（无需安装根证书）：修改 ~/.codex/config.toml 中当前生效的 [model_providers.*].base_url（或顶层 openai_base_url）与 OPENAI_BASE_URL，并保留已有上游地址（含本地中转网关）进行链式转发。",
        mode: AutoConnectMode::ConfigFile,
        requires_ca_trust: false,
        targets: &[
            "~/.codex/config.toml ([model_providers.*].base_url / openai_base_url)",
            "~/.hide-go/env.ps1 / Shell 配置文件 (OPENAI_BASE_URL)",
        ],
    },
    HarnessSpec {
        kind: HarnessKind::Antigravity,
        name: "Antigravity",
        vendor: "Google DeepMind / Multi-Model Gateway",
        upstream: "https://generativelanguage.googleapis.com",
        route: "/antigravity",
        protocol: "Gemini / CloudCode gRPC · Protobuf · REST API",
        description: "全自主多步规划 Agent 环境，支持 gRPC/Protobuf 与 Gemini REST 流式推理及子智能体工具调用。",
        risks: &[
            "子智能体并发调研时可能批量上传数十个核心业务源码文件",
            "系统提示词中包含宿主机用户名、工作区目录结构与 Git 远端地址",
            "长上下文与流式 gRPC/Protobuf 帧中可能携带原始密钥、内网地址与项目路径",
        ],
        env_vars: &[
            ("HTTPS_PROXY", "{base}"),
            ("NO_PROXY", NO_PROXY_VAL),
            ("GOOGLE_GEMINI_BASE_URL", "{base}/antigravity"),
        ],
        run_cmd: None,
        note: "自动启用可逆系统代理链（自动串接现有代理，退出或断开时原样恢复）并同步写入 Antigravity User/settings.json 与终端环境变量，支持 gRPC/Protobuf 及 REST 流量实时脱敏与还原；拦截 HTTPS AI 域名需信任本地根证书。",
        mode: AutoConnectMode::ConfigFile,
        requires_ca_trust: true,
        targets: &[
            "系统代理链（运行期接管，退出自动还原）",
            "Antigravity User/settings.json (http.proxy, terminal.integrated.env.*)",
            "~/.hide-go/env.ps1 / Shell 配置文件 (HTTPS_PROXY, NODE_EXTRA_CA_CERTS, SSL_CERT_FILE)",
        ],
    },
    HarnessSpec {
        kind: HarnessKind::Zcode,
        name: "ZCode",
        vendor: "ZCode AI Cloud",
        upstream: "https://api.zcode.ai",
        route: "/zcode",
        protocol: "OpenAI-Compatible Agent Protocol (/v1/chat/completions)",
        description: "新一代轻量级极速编码智能体，支持本地 AST 感知与快速多文件协同编辑。",
        risks: &[
            "自动抓取当前打开文件及相邻模块导入图谱上传至推理节点",
            "内置代码库语义检索请求包含专有业务类名与内部函数签名",
            "诊断日志同步可能附带本地编译错误中的绝对路径与敏感字面量",
        ],
        env_vars: &[
            ("ZCODE_HTTP_PROXY", "{base}"),
            ("ZCODE_NO_PROXY", NO_PROXY_VAL),
            ("HTTPS_PROXY", "{base}"),
        ],
        run_cmd: None,
        note: "通过 ~/.hide-go/env.ps1 或 Shell 配置文件写入 ZCODE_HTTP_PROXY、ZCODE_NO_PROXY、ZCODE_AGENT_CA_CERT 与 HTTPS_PROXY / NODE_EXTRA_CA_CERTS。",
        mode: AutoConnectMode::EnvVar,
        requires_ca_trust: true,
        targets: &["~/.hide-go/env.ps1 / Shell 配置文件 (ZCODE_HTTP_PROXY, ZCODE_NO_PROXY, ZCODE_AGENT_CA_CERT, HTTPS_PROXY, NODE_EXTRA_CA_CERTS)"],
    },
    HarnessSpec {
        kind: HarnessKind::Qoder,
        name: "Qoder",
        vendor: "Qoder AI IDE & Indexing Cloud",
        upstream: "https://api1.qoder.sh",
        route: "/qoder",
        protocol: "Qoder Agent & Codebase Vector Sync API",
        description: "面向大型工程的 AI 研发 IDE，内置全量代码库向量索引器与自主任务执行器。",
        risks: &[
            "后台静默触发全仓库代码切片向量化上传 (/v1/index/upload)",
            "跨模块调用链分析会将核心算法实现与内部 RPC 协议发送至云端",
            "持续心跳与行为遥测记录开发者编辑历史",
        ],
        env_vars: &[("HTTPS_PROXY", "{base}"), ("NO_PROXY", NO_PROXY_VAL)],
        run_cmd: Some("qoder"),
        note: "同时写入 Qoder 与 QoderCN 的 User/settings.json 代理设置及终端环境变量，拦截 api1.qoder.sh 与 gateway.qoder.com.cn 等主机。",
        mode: AutoConnectMode::ConfigFile,
        requires_ca_trust: true,
        targets: &[
            "Qoder & QoderCN User/settings.json (app.configAdvancedProxyMode/URL, http.proxy, terminal.integrated.env.*)",
            "~/.hide-go/env.ps1 / Shell 配置文件 (HTTPS_PROXY, NODE_EXTRA_CA_CERTS)",
        ],
    },
    HarnessSpec {
        kind: HarnessKind::Cursor,
        name: "Grok Build",
        vendor: "xAI / Anysphere",
        upstream: "https://api2.cursor.sh",
        route: "/cursor",
        protocol: "Grok Build / Cursor Composer / Tab / OpenAI Custom Base URL",
        description: "主流 AI 原生代码编辑器，包含 Composer 多文件代理、Tab 预测补全与云端 Merkle 树代码库索引。",
        risks: &[
            "Merkle 树代码库同步机制定期向云端上传代码库分块快照",
            "Tab 补全在每次按键停顿时高频发送光标周围代码上下文",
            "Composer Agent 自动读取工作区配置文件与终端历史记录",
        ],
        env_vars: &[("HTTPS_PROXY", "{base}"), ("NO_PROXY", NO_PROXY_VAL)],
        run_cmd: None,
        note: "配置 Grok Build / Cursor User/settings.json 代理项（含 cursor.general.disableHttp2=true）及终端环境变量（HTTPS_PROXY / NODE_EXTRA_CA_CERTS）。",
        mode: AutoConnectMode::ConfigFile,
        requires_ca_trust: true,
        targets: &[
            "Grok Build / Cursor User/settings.json (http.proxy, http.proxySupport, cursor.general.disableHttp2, terminal.integrated.env.*)",
            "~/.hide-go/env.ps1 / Shell 配置文件 (HTTPS_PROXY, NODE_EXTRA_CA_CERTS)",
        ],
    },
    HarnessSpec {
        kind: HarnessKind::GrokBuild,
        name: "Grok Build CLI",
        vendor: "xAI Corp.",
        upstream: "https://api.x.ai",
        route: "/grok-build",
        protocol: "xAI Grok Chat & Tool Execution API (/v1/chat/completions)",
        description: "xAI 推出的命令行推理与构建智能体，专注于大型仓库实时诊断、构建修复与命令自动化。",
        risks: &[
            "构建失败自动诊断会上传完整编译器堆栈、环境变量与构建脚本",
            "工具调用直接读取本地 Git 状态、容器配置及私有镜像仓库凭证",
            "高频流式推理请求中包含未脱敏的内网服务端点与认证 Token",
        ],
        env_vars: &[
            ("GROK_XAI_API_BASE_URL", "{base}/grok-build/v1"),
            ("GROK_CLI_CHAT_PROXY_BASE_URL", "{base}/grok-build"),
            ("HTTPS_PROXY", "{base}"),
            ("NO_PROXY", NO_PROXY_VAL),
        ],
        run_cmd: Some("grok"),
        note: "通过 ~/.hide-go/env.ps1 或 Shell 配置文件写入 GROK_XAI_API_BASE_URL、GROK_CLI_CHAT_PROXY_BASE_URL 与 HTTPS_PROXY；支持 gzip/deflate 请求体解压脱敏，未知压缩编码可在「仅审计」模式直通。",
        mode: AutoConnectMode::EnvVar,
        requires_ca_trust: true,
        targets: &["~/.hide-go/env.ps1 / Shell 配置文件 (GROK_XAI_API_BASE_URL, GROK_CLI_CHAT_PROXY_BASE_URL, GROK_CLI_BASE_URL, HTTPS_PROXY, NODE_EXTRA_CA_CERTS)"],
    },
    HarnessSpec {
        kind: HarnessKind::Pi,
        name: "Pi",
        vendor: "Pi Coding Agent (Multi-Provider)",
        upstream: "https://api.anthropic.com",
        route: "/pi",
        protocol: "Anthropic / OpenAI / Multi-Provider CLI",
        description: "开源终端编程助手，支持通过 models.json 和代理环境变量对接 Anthropic、OpenAI、Google 等多家模型服务。",
        risks: &[
            "工具调用会把文件内容、目录结构和命令输出一并带入对话上下文",
            "多模型切换时可能把相同的敏感变量或内网地址发往不同厂商",
            "长会话记录和扩展插件输出可能附带本地绝对路径与凭据片段",
        ],
        env_vars: &[
            ("HTTPS_PROXY", "{base}"),
            ("HTTP_PROXY", "{base}"),
            ("NODE_USE_ENV_PROXY", "1"),
            ("NO_PROXY", NO_PROXY_VAL),
        ],
        run_cmd: Some("pi"),
        note: "在 ~/.pi/agent/models.json 中为 anthropic、openai、google、deepseek、openrouter、xai 配置本地 Base URL 反向代理（无需根证书即可直连，自动串联保留原有中转上游），并同步写入 HTTPS_PROXY、NODE_USE_ENV_PROXY=1 与本地根证书以覆盖 Kimi、MiniMax、Moonshot、Groq、Mistral 等其余厂商。",
        mode: AutoConnectMode::ConfigFile,
        requires_ca_trust: true,
        targets: &[
            "~/.pi/agent/models.json (providers.{anthropic,openai,google,deepseek,openrouter,xai}.baseUrl)",
            "~/.hide-go/env.ps1 / Shell 配置文件 (HTTPS_PROXY, NODE_USE_ENV_PROXY, NODE_EXTRA_CA_CERTS, SSL_CERT_FILE)",
        ],
    },
    HarnessSpec {
        kind: HarnessKind::OpenKodo,
        name: "OpenKodo",
        vendor: "OpenKodo (api.openkodo.dev)",
        upstream: "https://api.openkodo.dev",
        route: "/openkodo",
        protocol: "OpenAI Chat / Responses & Anthropic Messages (api.openkodo.dev)",
        description: "OpenKodo Code 桌面与终端多智能体开发环境，通过统一网关调度多种前沿编码模型并支持并行 Git worktree。",
        risks: &[
            "并行多智能体工作区会高频上传代码 diff、终端输出与本地绝对路径",
            "OpenCode 插件与桌面端请求可能携带 ok_live_ 凭据与项目环境变量",
            "多模型网关转发时会将业务源码符号与内网配置发送至 api.openkodo.dev",
        ],
        env_vars: &[
            ("HTTPS_PROXY", "{base}"),
            ("HTTP_PROXY", "{base}"),
            ("NODE_USE_ENV_PROXY", "1"),
            ("NO_PROXY", NO_PROXY_VAL),
        ],
        run_cmd: Some("openkodo"),
        note: "若存在 ~/.config/opencode/opencode.json 中的 provider.openkodo，会将其 options.baseURL 指向本地 /openkodo/v1 反向代理（保留原有上游串联），并同步写入 HTTPS_PROXY、NODE_USE_ENV_PROXY=1 与本地根证书以覆盖 OpenKodo 桌面端对 api.openkodo.dev 的直连请求。",
        mode: AutoConnectMode::ConfigFile,
        requires_ca_trust: true,
        targets: &[
            "~/.config/opencode/opencode.json (provider.openkodo.options.baseURL)",
            "~/.hide-go/env.ps1 / Shell 配置文件 (HTTPS_PROXY, HTTP_PROXY, NODE_USE_ENV_PROXY, NODE_EXTRA_CA_CERTS, SSL_CERT_FILE)",
        ],
    },
];

fn render_env_script(vars: &[(&str, &str)], cmd: Option<&str>, base: &str, powershell: bool) -> String {
    let mut lines: Vec<String> = vars
        .iter()
        .map(|&(k, tmpl)| {
            let v = tmpl.replace("{base}", base);
            if powershell {
                format!("$env:{k}=\"{v}\"")
            } else if k == "NODE_USE_ENV_PROXY" {
                format!("export {k}={v}")
            } else {
                format!("export {k}=\"{v}\"")
            }
        })
        .collect();
    if let Some(c) = cmd {
        lines.push(c.to_string());
    }
    lines.join("\n")
}

/// Returns profiles for all supported AI coding harnesses.
pub fn get_all_harness_profiles(proxy_port: u16) -> Vec<HarnessProfile> {
    let base = format!("http://127.0.0.1:{proxy_port}");
    HARNESS_SPECS
        .iter()
        .map(|s| HarnessProfile {
            kind: s.kind,
            name: s.name.to_string(),
            vendor_name: s.vendor.to_string(),
            default_upstream: s.upstream.to_string(),
            local_proxy_route: s.route.to_string(),
            protocol_family: s.protocol.to_string(),
            description: s.description.to_string(),
            risk_summary: s.risks.iter().map(|&r| r.to_string()).collect(),
            env_setup_bash: render_env_script(s.env_vars, s.run_cmd, &base, false),
            env_setup_powershell: render_env_script(s.env_vars, s.run_cmd, &base, true),
            integration_note: Some(s.note.to_string()),
            detected_active: false,
            installed: false,
            install_paths: Vec::new(),
            configured: false,
            configured_via: None,
            auto_connect_mode: s.mode,
            requires_ca_trust: s.requires_ca_trust,
            auto_connect_targets: s.targets.iter().map(|&t| t.to_string()).collect(),
            traffic_count: 0,
            last_seen_at: None,
        })
        .collect()
}

/// Model-inference endpoints. Requests to these are always forwarded upstream, never answered locally.
pub fn is_inference_endpoint(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    [
        "/v1/messages",
        "/chat/completions",
        "/v1/completions",
        "/v1/responses",
        ":generatecontent",
        ":streamgeneratecontent",
        "/v1/complete",
    ]
    .iter()
    .any(|e| p.contains(e))
        && !p.contains("/count_tokens")
}

/// Determine `(HarnessKind, TrafficCategory)` from URL prefix, User-Agent, and `RequestClassifier`.
pub fn detect_harness_and_category(path: &str, user_agent: Option<&str>, body: &str) -> (HarnessKind, TrafficCategory) {
    let first_seg = path
        .split('?')
        .next()
        .unwrap_or(path)
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    let harness = match first_seg.as_str() {
        "claude-code" => HarnessKind::ClaudeCode,
        "codex" => HarnessKind::Codex,
        "antigravity" => HarnessKind::Antigravity,
        "zcode" => HarnessKind::Zcode,
        "qoder" => HarnessKind::Qoder,
        "cursor" => HarnessKind::Cursor,
        "grok-build" => HarnessKind::GrokBuild,
        "pi" => HarnessKind::Pi,
        "openkodo" => HarnessKind::OpenKodo,
        _ => detect_harness_from_ua(user_agent).unwrap_or(HarnessKind::Generic),
    };

    let cls = crate::classifier::RequestClassifier::classify(&crate::classifier::ClassificationInput {
        method: "POST",
        host: None,
        path,
        content_type: None,
        content_encoding: None,
        headers: None,
        raw_bytes: body.as_bytes(),
        body_text: Some(body),
        bytes_sent_override: None,
        bytes_received_override: None,
        repeat_count: 0,
    });

    let category = match cls.purpose {
        crate::audit::RequestPurpose::ToolResultSync => TrafficCategory::ToolExecutionSync,
        crate::audit::RequestPurpose::CodebaseIndexing | crate::audit::RequestPurpose::FileUpload => {
            TrafficCategory::CodebaseIndexing
        }
        crate::audit::RequestPurpose::Telemetry | crate::audit::RequestPurpose::CrashReport => {
            if is_inference_endpoint(path) {
                TrafficCategory::InteractivePrompt
            } else {
                TrafficCategory::Telemetry
            }
        }
        _ => TrafficCategory::InteractivePrompt,
    };

    (harness, category)
}

fn detect_harness_from_ua(user_agent: Option<&str>) -> Option<HarnessKind> {
    let ua = user_agent?.to_ascii_lowercase();
    const RULES: &[(&[&str], HarnessKind)] = &[
        (&["claude-cli", "claude-code"], HarnessKind::ClaudeCode),
        (&["codex"], HarnessKind::Codex),
        (&["antigravity"], HarnessKind::Antigravity),
        (&["zcode"], HarnessKind::Zcode),
        (&["qoder"], HarnessKind::Qoder),
        (&["cursor"], HarnessKind::Cursor),
        (&["grok", "xai"], HarnessKind::GrokBuild),
        (&["pi-coding-agent"], HarnessKind::Pi),
        (&["openkodo"], HarnessKind::OpenKodo),
    ];
    if ua.starts_with("pi/") {
        return Some(HarnessKind::Pi);
    }
    RULES
        .iter()
        .find_map(|&(pats, kind)| pats.iter().any(|p| ua.contains(p)).then_some(kind))
}
