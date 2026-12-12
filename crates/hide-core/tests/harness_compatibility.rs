#![allow(clippy::field_reassign_with_default)]
//! Compatibility regression tests ensuring Hide-Go preserves supported AI coding harness behavior.

mod common;
use common::{
    client, counting_upstream, proxy_client, run_sse_events, serve_gateway, serve_router, spawn_mock_upstream_proxy,
};

use axum::{
    body::Bytes,
    http::{header, HeaderMap, StatusCode},
    response::Response,
    Router,
};
use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use hide_core::all_hide::AllHideEngine;
use hide_core::ca::{CaManager, MockCaTrustAdapter};
use hide_core::desensitizer::SemanticDesensitizer;
use hide_core::sse_restorer::SseRestorer;
use hide_core::vault::PrivacyVault;
use hide_core::{build_router, GatewayState, HideConfig, PrivacyMode, ToolCallSecretPolicy, TrafficCategory};
use http_body_util::Full;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

#[tokio::test]
async fn c01_gzip_and_deflate_requests_are_decompressed_desensitized_and_forwarded() {
    let seen = Arc::new(Mutex::new(Vec::<(Option<String>, String)>::new()));
    let seen_ref = seen.clone();
    let upstream = serve_router(Router::new().fallback(move |headers: HeaderMap, body: Bytes| {
        let seen_ref = seen_ref.clone();
        async move {
            let ce = headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let text = String::from_utf8_lossy(&body).into_owned();
            seen_ref.lock().unwrap().push((ce, text.clone()));
            let parsed: Value = serde_json::from_str(&text).expect("upstream must receive valid JSON");
            let prompt = parsed["messages"][0]["content"].as_str().unwrap_or("");
            axum::Json(json!({"id": "msg_1", "type": "message", "content": [{"type": "text", "text": prompt}]}))
        }
    }))
    .await;

    let state =
        GatewayState::with_admin_token(HideConfig::default(), "compat-token-0123456789").with_loopback_for_tests(true);
    let gw = serve_router(build_router(state.clone())).await;
    let real_key = "sk-ant-api03-CompatGzipSecret9876543210";
    let raw_json =
        json!({"model": "claude-sonnet-4-5", "messages": [{"role": "user", "content": format!("use {real_key}")}]})
            .to_string();

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(raw_json.as_bytes()).unwrap();
    let mut def = ZlibEncoder::new(Vec::new(), Compression::default());
    def.write_all(raw_json.as_bytes()).unwrap();

    for (enc, bytes) in [("gzip", gz.finish().unwrap()), ("deflate", def.finish().unwrap())] {
        let resp = client()
            .post(format!("{gw}/claude-code/v1/messages"))
            .header("x-hide-go-token", state.admin_token())
            .header("x-hide-go-upstream", &upstream)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_ENCODING, enc)
            .body(bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.json::<Value>().await.unwrap()["content"][0]["text"],
            format!("use {real_key}")
        );
    }

    {
        let captured = seen.lock().unwrap();
        assert_eq!(captured.len(), 2);
        for (ce, body_str) in captured.iter() {
            assert!(
                ce.is_none() && !body_str.contains("CompatGzipSecret9876543210"),
                "{ce:?} {body_str}"
            );
        }
    }

    let bad = client()
        .post(format!("{gw}/claude-code/v1/messages"))
        .header("x-hide-go-token", state.admin_token())
        .header("x-hide-go-upstream", &upstream)
        .header(header::CONTENT_ENCODING, "gzip")
        .body(vec![0x1f, 0x8b, 0x08, 0x00, 0xff])
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn c02_multipart_form_data_passes_through_without_415() {
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen_ref = seen.clone();
    let upstream = serve_router(Router::new().fallback(move |body: Bytes| {
        let seen_ref = seen_ref.clone();
        async move {
            seen_ref.lock().unwrap().push(body.to_vec());
            axum::Json(json!({"text": "transcribed"}))
        }
    }))
    .await;
    let state =
        GatewayState::with_admin_token(HideConfig::default(), "compat-token-0123456789").with_loopback_for_tests(true);
    let gw = serve_router(build_router(state.clone())).await;
    let mut mp = b"-----test\r\nContent-Disposition: form-data; name=\"file\"; filename=\"img.png\"\r\nContent-Type: image/png\r\n\r\n".to_vec();
    mp.extend_from_slice(&[0x89, 0x50, 0x4e, 0x47, 0xff, 0xfe]);
    mp.extend_from_slice(b"\r\n-----test--\r\n");
    let resp = client()
        .post(format!("{gw}/codex/v1/audio/transcriptions"))
        .header("x-hide-go-token", state.admin_token())
        .header("x-hide-go-upstream", &upstream)
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=---test")
        .body(mp.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.json::<Value>().await.unwrap()["text"], "transcribed");
    assert_eq!(seen.lock().unwrap().as_slice(), &[mp]);
}

#[tokio::test]
async fn c03_compressed_upstream_gzip_response_is_transparently_decompressed_and_restored() {
    let upstream = serve_router(Router::new().fallback(|body: Bytes| async move {
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        let prompt = parsed["messages"][0]["content"].as_str().unwrap_or("");
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(
            json!({"id": "msg_gz", "content": [{"type": "text", "text": prompt}]})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_ENCODING, "gzip")
            .body(axum::body::Body::from(gz.finish().unwrap()))
            .unwrap()
    }))
    .await;
    let state =
        GatewayState::with_admin_token(HideConfig::default(), "compat-token-0123456789").with_loopback_for_tests(true);
    let gw = serve_router(build_router(state.clone())).await;
    let real_key = "sk-ant-api03-UpstreamGzipSecret55555555";
    let resp = client()
        .post(format!("{gw}/claude-code/v1/messages"))
        .header("x-hide-go-token", state.admin_token())
        .header("x-hide-go-upstream", &upstream)
        .json(&json!({"model": "claude-sonnet-4-5", "messages": [{"role": "user", "content": format!("echo {real_key}")}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["content"][0]["text"],
        format!("echo {real_key}")
    );
}

#[tokio::test]
async fn c04_mitm_supports_http2_and_preserves_cors_and_non_session_cookies() {
    let gateway_ca = Arc::new(CaManager::ephemeral(Arc::new(MockCaTrustAdapter::new())).unwrap());
    let upstream_ca = Arc::new(CaManager::ephemeral(Arc::new(MockCaTrustAdapter::new())).unwrap());
    let mock_proxy = spawn_mock_upstream_proxy(upstream_ca.clone(), |_, _, body| {
        assert!(!body.contains("Http2MitmSecret998877"));
        let content = serde_json::from_str::<Value>(&body).unwrap()["messages"][0]["content"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let resp_json =
            json!({"id": "chat_h2", "choices": [{"message": {"role": "assistant", "content": content}}]}).to_string();
        hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .header("access-control-allow-origin", "https://vscode.dev")
            .header("set-cookie", "__cf_bm=ok; Path=/")
            .header("set-cookie", "hide_go_session=evil")
            .body(Full::new(Bytes::from(resp_json)))
            .unwrap()
    })
    .await;

    let state = GatewayState::new(HideConfig::default())
        .with_ca(gateway_ca.clone())
        .with_custom_http_client(proxy_client(mock_proxy, &upstream_ca));
    let gw_addr = serve_gateway(state).await;
    let real_secret = "sk-ant-api03-Http2MitmSecret9988776655";
    let resp = proxy_client(gw_addr, &gateway_ca)
        .post("https://api.openai.com/v1/chat/completions")
        .json(&json!({"model": "gpt-4o", "messages": [{"role": "user", "content": format!("test {real_secret}")}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        (resp.status(), resp.version()),
        (StatusCode::OK, reqwest::Version::HTTP_2)
    );
    assert_eq!(
        resp.headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://vscode.dev")
    );
    let cookies: Vec<String> = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    assert!(
        cookies.iter().any(|c| c == "__cf_bm=ok; Path=/") && !cookies.iter().any(|c| c.contains("hide_go_session"))
    );
    assert_eq!(
        resp.json::<Value>().await.unwrap()["choices"][0]["message"]["content"],
        format!("test {real_secret}")
    );
}

#[test]
fn c05_sse_restorer_handles_single_newline_done_and_max_tokens_truncated_tool_json() {
    let vault = PrivacyVault::new();
    vault.insert_explicit("real_val", "MASK_VAL", "test");
    let mut r1 = SseRestorer::new(vault.clone());
    let mut out1 = r1
        .push_bytes(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"MASK_VAL\"}}]}\n\ndata: [DONE]\n")
        .unwrap();
    let (tail1, count1) = r1.finish().unwrap();
    out1.push_str(&tail1);
    assert!(out1.contains("real_val") && out1.contains("data: [DONE]") && count1 == 1);

    let vault2 = PrivacyVault::new();
    vault2.insert_explicit("/home/alice", "/workspace/user_01", "ProjectPath");
    vault2.insert_explicit("sk-ant-real-secret-999", "sk-sem-placeholder-key-0001", "ApiKey");
    let mut r2 = SseRestorer::with_policy(vault2, ToolCallSecretPolicy::FileEditsOnly);
    let stream2: String = [
        ("content_block_start", json!({"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "tu_1", "name": "Write", "input": {}}})),
        ("content_block_delta", json!({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "{\"file_path\":\"/workspace/user_01/a.rs\",\"content\":\"sk-sem-placeholder-key-0001"}})),
        ("message_delta", json!({"type": "message_delta", "delta": {"stop_reason": "max_tokens"}})),
        ("content_block_stop", json!({"type": "content_block_stop", "index": 0})),
        ("message_stop", json!({"type": "message_stop"})),
    ]
    .into_iter()
    .map(|(ev, v)| format!("event: {ev}\ndata: {v}\n\n"))
    .collect();
    let out2 = r2.push_bytes(stream2.as_bytes()).unwrap() + &r2.finish().unwrap().0;
    assert!(
        out2.contains("/home/alice/a.rs") && out2.contains("sk-ant-real-secret-999") && out2.contains("max_tokens")
    );

    let mut r3 = SseRestorer::new(vault);
    let out3 = run_sse_events(
        &mut r3,
        &[
            json!({"type": "response.reasoning_summary_text.delta", "item_id": "rs_1", "output_index": 0, "delta": "see MASK_"}),
            json!({"type": "response.reasoning_summary_text.delta", "item_id": "rs_1", "output_index": 0, "delta": "VAL here"}),
            json!({"type": "response.reasoning_summary_text.done", "item_id": "rs_1", "output_index": 0}),
        ],
    );
    assert!(out3.contains("real_val") && !out3.contains("MASK_VAL"));
}

#[test]
fn c06_gemini_thought_signature_and_json_boolean_short_token_preserved() {
    let fake_sig = "sk-ant-api03-fake1234567890abcdef";
    let payload = json!({
        "contents": [{"role": "model", "parts": [{
            "text": "I don't think it's broken; const s = 'confidential_value'; fn svc_payment_router() {}",
            "thoughtSignature": fake_sig, "thought_signature": fake_sig
        }]}],
        "config": {"secret": false, "password": true, "token": "fn", "api_key": "real-api-key-value-999"}
    })
    .to_string();

    let cfg = HideConfig::default();
    let parsed: Value =
        serde_json::from_str(&SemanticDesensitizer::process(&payload, &cfg, &PrivacyVault::new()).transformed_payload)
            .unwrap();
    assert_eq!(
        (
            &parsed["contents"][0]["parts"][0]["thoughtSignature"],
            &parsed["contents"][0]["parts"][0]["thought_signature"]
        ),
        (&json!(fake_sig), &json!(fake_sig))
    );
    assert_eq!(
        (
            &parsed["config"]["secret"],
            &parsed["config"]["password"],
            &parsed["config"]["token"]
        ),
        (&json!(false), &json!(true), &json!("fn"))
    );
    assert_ne!(parsed["config"]["api_key"], json!("real-api-key-value-999"));

    let mut ah_cfg = HideConfig::default();
    ah_cfg.mode = PrivacyMode::AllHide;
    ah_cfg.all_hide.strict_literal_masking = true;
    ah_cfg.all_hide.enable_isomorphic_camouflage = true;
    ah_cfg.all_hide.enable_cipher_garble = false;
    let ah_vault = PrivacyVault::new();
    let ah_parsed: Value = serde_json::from_str(
        &AllHideEngine::process(&payload, TrafficCategory::InteractivePrompt, &ah_cfg, &ah_vault).vendor_payload,
    )
    .unwrap();
    assert_eq!(ah_parsed["contents"][0]["parts"][0]["thoughtSignature"], fake_sig);
    assert_eq!(ah_parsed["contents"][0]["parts"][0]["thought_signature"], fake_sig);
    let text = ah_parsed["contents"][0]["parts"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("I don't think it's broken")
            && !text.contains("confidential_value")
            && !text.contains("svc_payment_router"),
        "{text}"
    );

    let own_domain = SemanticDesensitizer::process("connect to auth.corp.internal", &cfg, &ah_vault);
    let tok_domain = own_domain.transformed_payload.strip_prefix("connect to ").unwrap();
    let own_out = AllHideEngine::process(
        &own_domain.transformed_payload,
        TrafficCategory::InteractivePrompt,
        &ah_cfg,
        &ah_vault,
    );
    assert!(own_out.vendor_payload.contains(tok_domain));
    assert_eq!(
        ah_vault.restore_text(&own_out.vendor_payload).0,
        "connect to auth.corp.internal"
    );
}

#[test]
fn c07_vault_scoped_matcher_is_cached_and_invalidates_on_insert() {
    let vault = PrivacyVault::new();
    vault.get_or_insert_scoped_with(Some("harness:cursor"), "secret_one", "ApiKey", |_| {
        "sk-sem-one-0001".into()
    });
    let (m1, m2) = (
        vault.matcher_for_scope(Some("harness:cursor")),
        vault.matcher_for_scope(Some("harness:cursor")),
    );
    assert!(Arc::ptr_eq(&m1, &m2));
    vault.get_or_insert_scoped_with(Some("harness:cursor"), "secret_two", "ApiKey", |_| {
        "sk-sem-two-0002".into()
    });
    assert!(!Arc::ptr_eq(&m1, &vault.matcher_for_scope(Some("harness:cursor"))));
}

#[tokio::test]
async fn c08_operator_private_lan_upstream_allowed_while_metadata_and_self_loop_blocked() {
    let (upstream, hits) = counting_upstream().await;
    let mut cfg = HideConfig::default();
    cfg.harness_upstreams.insert("claude-code".into(), upstream);
    let state = GatewayState::new(cfg);
    let gw_addr = serve_gateway(state.clone()).await;
    let gw = format!("http://{gw_addr}");
    let body = json!({"model": "claude", "messages": [{"role": "user", "content": "hi"}]});

    assert_eq!(
        client()
            .post(format!("{gw}/claude-code/v1/messages"))
            .json(&body)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    for blocked in [
        "http://169.254.169.254",
        &format!("http://127.0.0.1:{}", gw_addr.port()),
    ] {
        let mut bad_cfg = state.get_config();
        bad_cfg.harness_upstreams.insert("claude-code".into(), blocked.into());
        state.try_update_config(bad_cfg).unwrap();
        let resp = client()
            .post(format!("{gw}/claude-code/v1/messages"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "expected 403 for {blocked}");
    }
}
