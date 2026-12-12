#![cfg_attr(test, allow(clippy::field_reassign_with_default))]

pub mod all_hide;
pub mod audit;
pub mod audit_model;
mod audit_model_weights;
pub mod ca;
pub mod classifier;
pub mod coexistence;
pub mod config;
pub mod connect;
pub mod desensitizer;
pub mod guard_model;
pub mod harness;
pub mod harness_detect;
pub mod ndjson_restorer;
pub mod protobuf;
pub mod protocol;
pub mod proxy;
pub mod restore;
pub mod runtime_monitor;
pub mod scanner;
pub mod sse_restorer;
pub mod stream_restorer;
pub mod system_proxy;
pub mod upload_inspector;
pub mod upstream_proxy;
pub mod vault;
#[cfg(windows)]
pub mod win_reg;

pub use ca::{CaManager, CaStatus, CaTrustAdapter, MockCaTrustAdapter, RealCaTrustAdapter};
pub use config::*;
pub use connect::{
    build_gateway_proxy_service, build_gateway_service, should_mitm_host, GatewayMakeService, GatewayProxyService,
};
pub use proxy::{build_router, GatewayState, MIN_ADMIN_TOKEN_LEN};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::all_hide::AllHideEngine;
    use crate::desensitizer::SemanticDesensitizer;
    use crate::harness::{detect_harness_and_category, get_all_harness_profiles};
    use crate::stream_restorer::StreamRestorer;
    use crate::vault::PrivacyVault;

    fn all_hide_cfg(iso: bool, cipher: bool, strict: bool) -> HideConfig {
        let mut cfg = HideConfig::default();
        cfg.mode = PrivacyMode::AllHide;
        cfg.all_hide.enable_isomorphic_camouflage = iso;
        cfg.all_hide.enable_cipher_garble = cipher;
        cfg.all_hide.strict_literal_masking = strict;
        cfg
    }

    #[test]
    fn test_all_harnesses_supported_and_detected() {
        let profiles = get_all_harness_profiles(18787);
        assert_eq!(profiles.len(), 9);
        for kind in [
            HarnessKind::ClaudeCode,
            HarnessKind::Codex,
            HarnessKind::Antigravity,
            HarnessKind::Zcode,
            HarnessKind::Qoder,
            HarnessKind::Cursor,
            HarnessKind::GrokBuild,
            HarnessKind::Pi,
            HarnessKind::OpenKodo,
        ] {
            assert!(profiles.iter().any(|p| p.kind == kind), "Missing profile for {kind:?}");
        }
        assert_eq!(
            detect_harness_and_category(
                "/claude-code/api/event_logging",
                Some("claude-code/1.0"),
                r#"{"event":"telemetry"}"#
            ),
            (HarnessKind::ClaudeCode, TrafficCategory::Telemetry)
        );
        assert_eq!(
            detect_harness_and_category(
                "/qoder/v1/codebase/index",
                Some("qoder-agent"),
                r#"{"embeddings": true}"#
            ),
            (HarnessKind::Qoder, TrafficCategory::CodebaseIndexing)
        );
        assert_eq!(
            detect_harness_and_category(
                "/grok-build/v1/chat/completions",
                Some("grok-build-cli"),
                r#"{"messages":[]}"#
            )
            .0,
            HarnessKind::GrokBuild
        );
        assert_eq!(
            detect_harness_and_category("/pi/v1/messages", Some("pi-coding-agent/1.7.0"), r#"{"messages":[]}"#).0,
            HarnessKind::Pi
        );
        assert_eq!(
            detect_harness_and_category(
                "/openkodo/v1/chat/completions",
                Some("openkodo/0.2"),
                r#"{"messages":[]}"#
            )
            .0,
            HarnessKind::OpenKodo
        );
    }

    #[test]
    fn test_auto_desensitize_and_streaming_restoration() {
        let (cfg, vault) = (HideConfig::default(), PrivacyVault::new());
        let original = "\nConnect to postgres://prod_admin:MyTopSecret99@10.20.30.40:5432/core_ledger\nusing API key sk-ant-api03-1234567890abcdef1234567890 in /home/alice/ProjectTitan/src/pay.rs\n";
        let res = SemanticDesensitizer::process(original, &cfg, &vault);
        for s in [
            "MyTopSecret99",
            "10.20.30.40",
            "sk-ant-api03-1234567890abcdef1234567890",
            "/home/alice/ProjectTitan/src/pay.rs",
        ] {
            assert!(!res.transformed_payload.contains(s));
        }
        assert!(!res.findings.is_empty());

        let mut restorer = StreamRestorer::new(vault);
        let chars: Vec<char> = res.transformed_payload.chars().collect();
        let mut reconstructed: String = chars
            .chunks(4)
            .map(|c| restorer.push_chunk(&c.iter().collect::<String>()))
            .collect();
        let (tail, count) = restorer.finish();
        reconstructed.push_str(&tail);
        assert!(count >= 3 && reconstructed == original);
    }

    #[test]
    fn test_all_hide_isomorphic_camouflage_and_restoration() {
        let mut cfg = all_hide_cfg(true, false, true);
        cfg.all_hide.cover_theme = CoverTheme::BotanicalGarden;
        let vault = PrivacyVault::new();
        let secret_code = "\n// Execute quantum margin settlement\npub fn verify_margin_liquidation(wallet_signature: &str) -> bool {\n    calculate_settlement_fee(wallet_signature)\n}\n";
        let out = AllHideEngine::process(secret_code, TrafficCategory::InteractivePrompt, &cfg, &vault);
        for s in [
            "verify_margin_liquidation",
            "wallet_signature",
            "calculate_settlement_fee",
            "quantum margin",
            "BotanicalSensor",
        ] {
            assert!(!out.vendor_payload.contains(s));
        }
        assert!(out.vendor_payload.contains("// "));
        let (restored, count) = vault.restore_text(&out.vendor_payload);
        assert!(count >= 3 && restored == secret_code);
    }

    #[test]
    fn test_all_hide_cipher_garble_and_chaff() {
        let mut cfg = all_hide_cfg(false, true, true);
        cfg.all_hide.enable_telemetry_chaff = true;
        let (vault, secret_text) = (
            PrivacyVault::new(),
            "Confidential algorithm in /Users/dev/AflyCore/engine.rs",
        );
        let cipher_out = AllHideEngine::process(secret_text, TrafficCategory::InteractivePrompt, &cfg, &vault);
        assert!(crate::scanner::is_braille_cipher_block(&cipher_out.vendor_payload));
        assert!(
            !cipher_out.vendor_payload.contains("HIDE-CIPHER") && !cipher_out.vendor_payload.contains("Confidential")
        );
        let decoded =
            AllHideEngine::decode_braille_cipher_blocks(&cipher_out.vendor_payload, &vault, &cfg.project_salt);
        assert_eq!(vault.restore_text(&decoded).0, secret_text);
        let chaff_out = AllHideEngine::process(secret_text, TrafficCategory::Telemetry, &cfg, &vault);
        assert!(chaff_out.action_taken == "chaff-injected" && !chaff_out.vendor_payload.contains("AflyCore"));
    }

    #[test]
    fn test_full_pem_private_key_block_masking() {
        let (cfg, vault) = (HideConfig::default(), PrivacyVault::new());
        let pem = "Here is the key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA99887766554433221100aabbccddeeff\nSuperSecretPrivateKeyBodyLine2==\n-----END RSA PRIVATE KEY-----\nEnd.";
        let res = SemanticDesensitizer::process(pem, &cfg, &vault);
        for s in [
            "BEGIN RSA PRIVATE KEY",
            "MIIEpAIBAAKCAQEA99887766554433221100aabbccddeeff",
            "SuperSecretPrivateKeyBodyLine2==",
            "END RSA PRIVATE KEY",
        ] {
            assert!(!res.transformed_payload.contains(s));
        }
        assert_eq!(vault.restore_text(&res.transformed_payload), (pem.to_string(), 1));
    }

    #[test]
    fn test_json_desensitization_escaped_windows_path_password_and_quoted_db_url() {
        let (cfg, vault) = (HideConfig::default(), PrivacyVault::new());
        let json_payload = r#"{"PASSWORD":"s3cr3t","win_path":"C:\\Users\\alice\\ProjectTitan\\src\\main.rs","escaped_key":"\u0073k-ant-api03-1234567890abcdef1234567890","db_quoted":"postgres://admin:pass\"word@10.10.20.30:5432/prod_db","prompt":"Connect to \"postgres://user:topsecret@192.168.1.50:5432/app\" now"}"#;
        let res = SemanticDesensitizer::process(json_payload, &cfg, &vault);
        let parsed: serde_json::Value = serde_json::from_str(&res.transformed_payload).expect("valid JSON");
        for s in [
            "s3cr3t",
            "Users",
            "alice",
            "1234567890abcdef1234567890",
            "pass\\\"word",
            "topsecret",
        ] {
            assert!(!res.transformed_payload.contains(s));
        }
        assert!(parsed.get("PASSWORD").is_some());
        let restored: serde_json::Value =
            serde_json::from_str(&vault.restore_text(&res.transformed_payload).0).unwrap();
        let orig: serde_json::Value = serde_json::from_str(json_payload).unwrap();
        for k in ["PASSWORD", "win_path", "db_quoted", "prompt"] {
            assert_eq!(restored[k], orig[k]);
        }
    }

    #[test]
    fn test_strict_literal_masking_and_keyed_cipher_protection() {
        let mut cfg = all_hide_cfg(true, false, true);
        let vault = PrivacyVault::new();
        let confidential = r#"let msg = "中文机密字面量：核心量子清算密钥阈值";"#;
        let out_iso = AllHideEngine::process(confidential, TrafficCategory::InteractivePrompt, &cfg, &vault);
        assert!(!out_iso.vendor_payload.contains("中文机密字面量") && !out_iso.vendor_payload.contains("核心量子清算"));
        assert_eq!(vault.restore_text(&out_iso.vendor_payload).0, confidential);

        cfg.all_hide.enable_cipher_garble = true;
        let (vault2, attacker) = (PrivacyVault::new(), PrivacyVault::new());
        let out_cipher = AllHideEngine::process(confidential, TrafficCategory::InteractivePrompt, &cfg, &vault2);
        assert!(
            !AllHideEngine::decode_braille_cipher_blocks(&out_cipher.vendor_payload, &attacker, "wrong-salt")
                .contains("中文机密字面量")
        );
        assert!(
            !AllHideEngine::decode_braille_cipher_blocks(&out_cipher.vendor_payload, &attacker, &cfg.project_salt)
                .contains("中文机密字面量")
        );
        assert_eq!(vault2.restore_text(&out_cipher.vendor_payload).0, confidential);
    }

    #[test]
    fn test_vault_collision_prevention_comments_and_symbols() {
        let (cfg, vault) = (all_hide_cfg(true, false, false), PrivacyVault::new());
        for src in [
            "// alpha\npub fn run_alpha_task() {}",
            "// bravo\npub fn run_bravo_task() {}",
        ] {
            let out = AllHideEngine::process(src, TrafficCategory::InteractivePrompt, &cfg, &vault);
            assert_eq!(vault.restore_text(&out.vendor_payload).0, src);
        }
        let tok_a = vault.insert_explicit("business_symbol_one", "fern_moss_100", "IsomorphicSymbol");
        let tok_b = vault.insert_explicit("business_symbol_two", "fern_moss_100", "IsomorphicSymbol");
        assert!(
            tok_a != tok_b
                && vault.restore_text(&tok_a).0 == "business_symbol_one"
                && vault.restore_text(&tok_b).0 == "business_symbol_two"
        );
    }

    #[test]
    fn test_stream_restorer_prefix_token_chunk_boundary() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("10.0.0.10", "10.254.100.1", "InternalIp");
        vault.insert_explicit("10.0.0.19", "10.254.100.19", "InternalIp");
        let mut r = StreamRestorer::new(vault);
        let out = format!(
            "{}{}{}",
            r.push_chunk("Server is at 10.254.100.1"),
            r.push_chunk("9:8080 and 10.254.100.1 "),
            r.finish().0
        );
        assert_eq!(out, "Server is at 10.0.0.19:8080 and 10.0.0.10 ");
    }

    #[tokio::test]
    async fn test_real_upstream_proxy_streaming_and_admin_auth() {
        use axum::{
            body::Bytes,
            http::{HeaderMap, StatusCode},
            routing::post,
            Router,
        };
        use tokio::net::TcpListener;

        let mock_up = Router::new().route("/v1/messages", post(|headers: HeaderMap, body: String| async move {
            assert!(!body.contains("sk-ant-api03-real-secret-key-9999999999"));
            let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
            let prompt = parsed["messages"][0]["content"].as_str().unwrap_or_default().to_string();
            let is_stream = parsed.get("stream").and_then(|v| v.as_bool()) == Some(true)
                || headers.get("accept").and_then(|v| v.to_str().ok()).is_some_and(|s| s.contains("text/event-stream"));
            if is_stream {
                let full_sse = format!("data: {{\"id\":\"msg_stream_01\",\"choices\":[{{\"delta\":{{\"content\":{prompt:?}}}}}]}}\n\ndata: [DONE]\n\n");
                let split = full_sse.find("placeholder").unwrap_or(full_sse.len() / 2);
                let stream = futures_util::stream::iter([full_sse[..split].to_string(), full_sse[split..].to_string()]
                    .into_iter().map(|s| Ok::<Bytes, std::io::Error>(Bytes::from(s))));
                axum::response::Response::builder().status(StatusCode::OK).header("content-type", "text/event-stream").body(axum::body::Body::from_stream(stream)).unwrap()
            } else {
                axum::response::Response::builder().status(StatusCode::OK).header("content-type", "application/json")
                    .body(axum::body::Body::from(serde_json::json!({"id": "upstream_real_msg", "echo": prompt}).to_string())).unwrap()
            }
        }));
        let up_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(up_l, mock_up).await.unwrap() });

        let state = GatewayState::with_admin_token(HideConfig::default(), "test-admin-secret-123")
            .with_loopback_for_tests(true);
        let gw_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(gw_l, build_router(state)).await.unwrap() });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        assert_eq!(
            client
                .get(format!("http://{gw_addr}/api/vault"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .get(format!("http://{gw_addr}/api/vault"))
                .header("X-Hide-Go-Token", "test-admin-secret-123")
                .header("Origin", "https://evil.attacker.example")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .get(format!("http://{gw_addr}/api/vault"))
                .header("X-Hide-Go-Token", "test-admin-secret-123")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        let send_msg = |stream: bool, content: &str| {
            client.post(format!("http://{gw_addr}/claude-code/v1/messages"))
                .header("X-Hide-Go-Token", "test-admin-secret-123")
                .header("X-Hide-Go-Upstream", format!("http://{up_addr}"))
                .json(&serde_json::json!({"model": "claude-3-7-sonnet", "stream": stream, "messages": [{"role": "user", "content": content}]}))
                .send()
        };
        let proxy_res = send_msg(false, "Use key sk-ant-api03-real-secret-key-9999999999")
            .await
            .unwrap();
        assert_eq!(proxy_res.status(), StatusCode::OK);
        let pj: serde_json::Value = proxy_res.json().await.unwrap();
        assert!(pj["id"] == "upstream_real_msg" && pj["echo"] == "Use key sk-ant-api03-real-secret-key-9999999999");

        let stream_res = send_msg(true, "Key is sk-ant-api03-real-secret-key-9999999999")
            .await
            .unwrap();
        assert!(
            stream_res.status() == StatusCode::OK
                && stream_res.headers()["content-type"]
                    .to_str()
                    .unwrap()
                    .contains("text/event-stream")
        );
        let sse = stream_res.text().await.unwrap();
        assert!(sse.contains("sk-ant-api03-real-secret-key-9999999999") && sse.contains("data: [DONE]"));
    }
}
