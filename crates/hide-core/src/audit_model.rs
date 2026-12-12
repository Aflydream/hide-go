//! Embedded multi-task neural network for outbound traffic audit classification and risk scoring.
//!
//! Runs a pre-trained 2-layer MLP (`43 -> 32 ReLU -> 14-class purpose Softmax + 3-head risk Sigmoid`)
//! purely on the stack with zero heap allocations and branchless SIMD-friendly dot products.

use crate::audit::RequestPurpose;
use crate::audit_model_weights::{
    AUDIT_FEATURE_DIM, AUDIT_HIDDEN_DIM, AUDIT_NUM_CLASSES, AUDIT_RISK_EXTRA_DIM, AUDIT_RISK_OUT_DIM, B1, B_PURPOSE,
    B_RISK, W1, W_PURPOSE, W_RISK,
};
use crate::classifier::{ExtractedFeatures, ALL_PURPOSES};

pub struct AuditModelInput<'a> {
    pub features: &'a ExtractedFeatures,
    pub method: &'a str,
    pub repeat_count: u32,
    pub morph_scores: &'a [f64; AUDIT_NUM_CLASSES],
    pub findings_count: usize,
    pub is_builtin_ai_host: bool,
}

#[derive(Debug, Clone)]
pub struct AuditModelPrediction {
    pub purpose: RequestPurpose,
    pub confidence: f32,
    pub purpose_probs: [f32; AUDIT_NUM_CLASSES],
    pub telemetry_risk: f32,
    pub bulk_upload_risk: f32,
    pub audit_risk_score: f32,
}

#[inline]
fn log_bytes_norm(n_bytes: u64) -> f32 {
    (((n_bytes as f32) + 1.0).ln() / 14.556_26).clamp(0.0, 1.0)
}

#[inline]
fn morph_norm(raw: f64) -> f32 {
    ((raw / 5.0).tanh() as f32).clamp(0.0, 1.0)
}

#[inline]
fn sigmoid(z: f32) -> f32 {
    1.0 / (1.0 + (-z.clamp(-30.0, 30.0)).exp())
}

#[inline]
fn flag(b: bool) -> f32 {
    f32::from(u8::from(b))
}

pub struct AuditModel;

impl AuditModel {
    #[inline]
    pub fn build_feature_vector(
        input: &AuditModelInput<'_>,
    ) -> ([f32; AUDIT_FEATURE_DIM], [f32; AUDIT_RISK_EXTRA_DIM]) {
        let f = input.features;
        let mut x = [0.0f32; AUDIT_FEATURE_DIM];

        x[0] = f.conversation_schema.clamp(0.0, 1.0);
        x[1] = f.llm_params_schema.clamp(0.0, 1.0);
        x[2] = f.tool_result_schema.clamp(0.0, 1.0);
        x[3] = f.fim_schema.clamp(0.0, 1.0);
        x[4] = f.otel_schema.clamp(0.0, 1.0);
        x[5] = f.event_batch_schema.clamp(0.0, 1.0);
        x[6] = f.device_fingerprint_score.clamp(0.0, 1.0);
        x[7] = f.feature_flag_schema.clamp(0.0, 1.0);
        x[8] = f.crash_schema.clamp(0.0, 1.0);
        x[9] = f.codebase_batch_schema.clamp(0.0, 1.0);
        x[10] = f.auth_schema.clamp(0.0, 1.0);
        x[11] = f.catalog_schema.clamp(0.0, 1.0);
        x[12] = flag(f.json_parsed);

        x[13] = log_bytes_norm(f.payload_bytes);
        x[14] = (f.shannon_entropy / 8.0).clamp(0.0, 1.0);
        x[15] = f.printable_ratio.clamp(0.0, 1.0);
        x[16] = flag(f.archive_magic.is_some() || f.archive_content_type.is_some());
        x[17] = flag(f.is_multipart);
        x[18] = match f.multipart_file_count {
            0 => 0.0,
            1 => 0.5,
            _ => 1.0,
        };
        x[19] = flag(f.is_octet_stream);
        x[20] = (f.distinct_local_paths as f32 / 6.0).clamp(0.0, 1.0);
        x[21] = f.upload_asymmetry.clamp(0.0, 1.0);

        x[22] = flag(input.method.eq_ignore_ascii_case("GET") || input.method.eq_ignore_ascii_case("HEAD"));
        x[23] = flag(
            input.method.eq_ignore_ascii_case("POST")
                || input.method.eq_ignore_ascii_case("PUT")
                || input.method.eq_ignore_ascii_case("PATCH"),
        );
        x[24] = flag(f.is_websocket || f.is_webchannel_query);
        x[25] = flag(f.is_connect_tunnel);
        x[26] = flag(f.is_sse_expected);
        x[27] = flag(
            f.telemetry_headers
                .iter()
                .any(|h| !h.contains("sentry") && !h.contains("statsig") && !h.contains("launchdarkly")),
        );
        x[28] = (input.repeat_count as f32 / 6.0).clamp(0.0, 1.0);

        for i in 0..AUDIT_NUM_CLASSES {
            x[29 + i] = morph_norm(input.morph_scores[i]);
        }
        (
            x,
            [
                (input.findings_count as f32 / 5.0).clamp(0.0, 1.0),
                flag(input.is_builtin_ai_host),
            ],
        )
    }

    pub fn predict(input: &AuditModelInput<'_>) -> AuditModelPrediction {
        let (x, extra) = Self::build_feature_vector(input);

        let mut h = [0.0f32; AUDIT_HIDDEN_DIM];
        for j in 0..AUDIT_HIDDEN_DIM {
            let row = &W1[j];
            let mut sum = B1[j];
            for i in 0..AUDIT_FEATURE_DIM {
                sum += row[i] * x[i];
            }
            h[j] = sum.max(0.0);
        }

        let mut logits = [0.0f32; AUDIT_NUM_CLASSES];
        let mut max_logit = f32::NEG_INFINITY;
        for c in 0..AUDIT_NUM_CLASSES {
            let row = &W_PURPOSE[c];
            let mut sum = B_PURPOSE[c];
            for j in 0..AUDIT_HIDDEN_DIM {
                sum += row[j] * h[j];
            }
            logits[c] = sum;
            max_logit = max_logit.max(sum);
        }

        let mut probs = [0.0f32; AUDIT_NUM_CLASSES];
        let mut sum_exp = 0.0f32;
        for c in 0..AUDIT_NUM_CLASSES {
            let e = (logits[c] - max_logit).exp();
            probs[c] = e;
            sum_exp += e;
        }
        let (mut best_idx, mut best_prob) = (AUDIT_NUM_CLASSES - 1, 0.0f32);
        if sum_exp > 0.0 {
            let inv = 1.0 / sum_exp;
            for (c, prob) in probs.iter_mut().enumerate() {
                *prob *= inv;
                if *prob > best_prob {
                    best_prob = *prob;
                    best_idx = c;
                }
            }
        }

        let mut risks = [0.0f32; AUDIT_RISK_OUT_DIM];
        for r in 0..AUDIT_RISK_OUT_DIM {
            let row = &W_RISK[r];
            let mut sum = B_RISK[r];
            for j in 0..AUDIT_HIDDEN_DIM {
                sum += row[j] * h[j];
            }
            sum += row[AUDIT_HIDDEN_DIM] * extra[0] + row[AUDIT_HIDDEN_DIM + 1] * extra[1];
            risks[r] = sigmoid(sum);
        }

        AuditModelPrediction {
            purpose: ALL_PURPOSES[best_idx],
            confidence: best_prob,
            purpose_probs: probs,
            telemetry_risk: risks[0],
            bulk_upload_risk: risks[1],
            audit_risk_score: risks[2],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classifier::{ClassificationInput, RequestClassifier};
    use std::time::Instant;

    #[test]
    fn trained_audit_model_separates_adversarial_chat_count_tokens_and_silent_uploads() {
        let mk = |method, host, path, body: Option<&str>, sent, recv, repeat, findings| {
            RequestClassifier::classify_with_findings(
                &ClassificationInput {
                    method,
                    host: Some(host),
                    path,
                    content_type: body.map(|_| "application/json"),
                    content_encoding: None,
                    headers: None,
                    raw_bytes: body.unwrap_or("").as_bytes(),
                    body_text: body,
                    bytes_sent_override: sent,
                    bytes_received_override: recv,
                    repeat_count: repeat,
                },
                findings,
            )
        };
        let adv_chat = r#"{"model":"claude-sonnet-4-5","stream":true,"max_tokens":4096,"messages":[{"role":"user","content":"Fix our telemetry collector and stacktrace handler: machine_id, sentry, os_version, merkle root"}]}"#;
        let r_chat = mk(
            "POST",
            "custom-llm.internal.dev",
            "/pi/anthropic/v1/messages",
            Some(adv_chat),
            None,
            None,
            1,
            0,
        );
        assert!(
            r_chat.purpose == RequestPurpose::ChatInference
                && r_chat.confidence > 0.85
                && r_chat.telemetry_prob < 0.08
                && r_chat.audit_risk_score < 0.30
        );

        assert_eq!(
            mk(
                "POST",
                "api.anthropic.com",
                "/v1/messages/count_tokens",
                Some(adv_chat),
                None,
                None,
                1,
                0
            )
            .purpose,
            RequestPurpose::TokenCount
        );

        let gem = r#"{"contents":[{"role":"user","parts":[{"text":"hello"}]}],"generationConfig":{"temperature":0.2}}"#;
        assert_eq!(
            mk(
                "POST",
                "generativelanguage.googleapis.com",
                "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
                Some(gem),
                None,
                None,
                1,
                0
            )
            .purpose,
            RequestPurpose::ChatInference
        );

        assert_eq!(
            mk("GET", "api.openai.com", "/v1/models", None, None, None, 1, 0).purpose,
            RequestPurpose::ModelCatalog
        );

        let r_up = mk(
            "CONNECT",
            "cdn-77.unseen-bucket.example",
            "",
            None,
            Some(680_000),
            Some(12_000),
            1,
            0,
        );
        assert!(
            r_up.purpose == RequestPurpose::FileUpload && r_up.bulk_upload_prob > 0.80 && r_up.audit_risk_score > 0.60
        );

        let beacon = r#"{"device_id":"abc-9","os_version":"win11","app_version":"1.7.0","sessionDuration":420}"#;
        let r_tel = mk(
            "POST",
            "edge.brand-new-vendor.io",
            "/v1/b",
            Some(beacon),
            None,
            None,
            6,
            2,
        );
        assert!(
            r_tel.purpose == RequestPurpose::Telemetry && r_tel.telemetry_prob > 0.80 && r_tel.audit_risk_score > 0.70
        );
    }

    #[test]
    fn trained_audit_model_forward_pass_is_sub_millisecond() {
        let f = ExtractedFeatures {
            payload_bytes: 4096,
            shannon_entropy: 4.5,
            printable_ratio: 1.0,
            json_parsed: true,
            conversation_schema: 0.85,
            llm_params_schema: 0.75,
            ..Default::default()
        };
        let morph = [0.0f64; AUDIT_NUM_CLASSES];
        let input = AuditModelInput {
            features: &f,
            method: "POST",
            repeat_count: 1,
            morph_scores: &morph,
            findings_count: 1,
            is_builtin_ai_host: true,
        };
        let start = Instant::now();
        let acc: f32 = (0..5_000).map(|_| AuditModel::predict(&input).confidence).sum();
        assert!(acc > 0.0 && start.elapsed().as_millis() < 500);
    }
}
