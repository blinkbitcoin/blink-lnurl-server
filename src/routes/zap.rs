use axum::{Extension, Json, extract::Path, http::StatusCode};
use nostr::{Alphabet, Event, JsonUtil, Kind, TagStandard, key::Keys};
use serde_json::{Value, json};
use tracing::{debug, error, trace, warn};

use crate::{
    invoice_paid::{HandleInvoicePaidError, handle_invoice_paid, verify_preimage},
    models::{PublishZapReceiptRequest, PublishZapReceiptResponse},
    state::State,
    time::now_millis,
    zap::build_zap_receipt_event,
};

use super::{LnurlServer, account, lnurl_pay::lnurl_error, signed::SignedRoute};

impl<DB> LnurlServer<DB>
where
    DB: crate::repository::LnurlRepository
        + crate::webhooks::WebhookRepository
        + Clone
        + Send
        + Sync
        + 'static,
{
    #[allow(clippy::too_many_lines)]
    pub async fn publish_zap_receipt(
        Path((pubkey, payment_hash)): Path<(String, String)>,
        Extension(state): Extension<State<DB>>,
        Json(payload): Json<PublishZapReceiptRequest>,
    ) -> Result<Json<PublishZapReceiptResponse>, (StatusCode, Json<Value>)> {
        let pubkey = account::validate(
            &pubkey,
            &payload.signature,
            &payload.zap_receipt,
            payload.timestamp,
            SignedRoute::ZapReceipt,
            &state,
        )
        .await?;

        if payload.zap_receipt.len() > super::MAX_NOSTR_EVENT_SIZE {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "zap receipt too large"})),
            ));
        }

        // Parse and validate the zap receipt
        let zap_receipt = Event::from_json(&payload.zap_receipt).map_err(|e| {
            trace!("invalid zap receipt, could not parse: {}", e);
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid zap receipt"})),
            )
        })?;

        // Validate it's a zap receipt (kind 9735)
        if zap_receipt.kind != Kind::ZapReceipt {
            trace!(
                "event is not a zap receipt, got kind: {:?}",
                zap_receipt.kind
            );
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "event is not a zap receipt"})),
            ));
        }

        // Verify the zap receipt signature
        if zap_receipt.verify().is_err() {
            trace!("invalid zap receipt signature");
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid zap receipt signature"})),
            ));
        }

        // Extract preimage from zap receipt for LUD-21 backward compatibility
        // This allows old clients using publish_zap_receipt to still populate
        // the invoice's preimage for the verify endpoint
        let preimage_from_receipt = zap_receipt.tags.iter().find_map(|t| {
            if let Some(TagStandard::Preimage(p)) = t.as_standardized() {
                Some(p.clone())
            } else {
                None
            }
        });

        // Get the existing zap record
        let mut zap = state
            .db
            .get_zap_by_payment_hash(&payment_hash)
            .await
            .map_err(|e| {
                error!("failed to query zap: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "internal server error"})),
                )
            })?
            .ok_or_else(|| {
                trace!("zap not found for payment hash: {}", payment_hash);
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({"error": "zap not found"})),
                )
            })?;

        // Verify the zap belongs to this user
        if zap.user_pubkey != pubkey.to_string() {
            trace!("zap does not belong to this user");
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"error": "unauthorized"})),
            ));
        }

        // If we have a preimage, call the invoice paid handler for LUD-21 compatibility
        // This ensures the preimage is stored in the invoices table
        if let Some(preimage) = &preimage_from_receipt {
            match handle_invoice_paid(
                &state.db,
                &payment_hash,
                preimage,
                None,
                &state.invoice_paid_trigger,
            )
            .await
            {
                Err(HandleInvoicePaidError::InvalidPreimage(_)) => {
                    trace!("invalid preimage in zap receipt for {}", payment_hash);
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "invalid preimage"})),
                    ));
                }
                Err(e) => {
                    // Log but don't fail - this is for backward compatibility
                    debug!(
                        "Failed to handle invoice paid from zap receipt for {}: {}",
                        payment_hash, e
                    );
                }
                Ok(()) => {}
            }
        }

        // Check if zap receipt already exists
        let mut published = false;
        if let Some(zap_receipt) = &zap.zap_event {
            debug!(
                "Zap receipt already exists for payment hash {}",
                payment_hash
            );
            return Ok(Json(PublishZapReceiptResponse {
                published,
                zap_receipt: zap_receipt.clone(),
            }));
        }

        // Parse the zap request to get relay info
        let zap_request = Event::from_json(&zap.zap_request).map_err(|e| {
            error!("failed to parse stored zap request: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "internal server error"})),
            )
        })?;

        // Determine if we need to recreate the zap receipt with server nostr key
        let zap_receipt = match (zap.is_user_nostr_key, &state.nostr_keys) {
            (true, _) => zap_receipt,
            (false, None) => {
                warn!("server nostr keys not configured, but should publish zap receipt.");
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(
                        json!({"error": "zap receipt should be server-published, but server does not support nostr (anymore)"}),
                    ),
                ));
            }
            (false, Some(signing_keys)) => {
                // The server signs only a paid invoice, built from stored data.
                let invoice = state
                    .db
                    .get_invoice_by_payment_hash(&payment_hash)
                    .await
                    .map_err(|e| {
                        error!("failed to query invoice: {}", e);
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": "internal server error"})),
                        )
                    })?
                    .ok_or_else(|| {
                        trace!("invoice not found for payment hash: {}", payment_hash);
                        (
                            StatusCode::NOT_FOUND,
                            Json(json!({"error": "invoice not found"})),
                        )
                    })?;

                let preimage = preimage_from_receipt.or(invoice.preimage).ok_or_else(|| {
                    trace!("no preimage for payment hash: {}", payment_hash);
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "zap receipt missing preimage"})),
                    )
                })?;
                verify_preimage(&payment_hash, &preimage).map_err(|_| {
                    trace!("invalid preimage for payment hash: {}", payment_hash);
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "invalid preimage"})),
                    )
                })?;

                build_zap_receipt_event(signing_keys, &zap, &invoice.invoice, &preimage).map_err(
                    |e| {
                        error!("failed to sign zap receipt: {}", e);
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": "internal server error"})),
                        )
                    },
                )?
            }
        };

        let relays = crate::relay::zap_relays(&zap_request);

        if relays.is_empty() {
            warn!("No usable relays in zap request for {payment_hash}, not publishing");
        } else {
            // The nostr keys are not really needed here, but we use them to create the client
            let publish_nostr_keys = match &state.nostr_keys {
                Some(keys) => keys.clone(),
                None => Keys::generate(),
            };
            let nostr_client = crate::relay::client(publish_nostr_keys);
            for r in &relays {
                if let Err(e) = nostr_client.add_relay(r).await {
                    warn!("Failed to add relay {r}: {e}");
                }
            }

            nostr_client.connect().await;

            match crate::relay::accepted(nostr_client.send_event(&zap_receipt).await) {
                Ok(accepted) => {
                    debug!("Published zap receipt to {accepted} relays");
                    published = true;
                }
                Err(e) => error!("Failed to publish zap receipt to relays: {e}"),
            }

            nostr_client.disconnect().await;
        }

        let zap_receipt_json = zap_receipt.try_as_json().map_err(|e| {
            error!("failed to serialize zap receipt: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "internal server error"})),
            )
        })?;
        if should_store_receipt(!relays.is_empty(), published) {
            zap.zap_event = Some(zap_receipt_json.clone());
            zap.updated_at = now_millis();
            state.db.upsert_zap(&zap).await.map_err(|e| {
                error!("failed to save zap receipt: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "internal server error"})),
                )
            })?;
        }

        Ok(Json(PublishZapReceiptResponse {
            published,
            zap_receipt: zap_receipt_json,
        }))
    }
}

/// A receipt is stored once published, or when no usable relay means it never can be.
fn should_store_receipt(has_usable_relays: bool, published: bool) -> bool {
    published || !has_usable_relays
}

pub(super) fn validate_nostr_zap_request(
    amount_msat: u64,
    event: &Event,
) -> Result<(), (StatusCode, Json<Value>)> {
    if event.kind != Kind::ZapRequest {
        trace!("nostr event is incorrect kind");
        return Err(lnurl_error("invalid nostr event"));
    }

    // 1. It MUST have a valid nostr signature
    if event.verify().is_err() {
        trace!("invalid nostr event, does not verify");
        return Err(lnurl_error("invalid nostr event"));
    }

    // 2. It MUST have tags
    if event.tags.is_empty() {
        trace!("invalid nostr event, missing tags");
        return Err(lnurl_error("invalid nostr event"));
    }

    // 3. It MUST have only one p tag.
    if event
        .tags
        .iter()
        .filter_map(nostr::Tag::single_letter_tag)
        .filter(|t| t.is_lowercase() && t.character == Alphabet::P)
        .count()
        != 1
    {
        trace!("invalid nostr event, missing or multiple 'p' tags");
        return Err(lnurl_error("invalid nostr event"));
    }

    // 4. It MUST have 0 or 1 e tags
    if event
        .tags
        .iter()
        .filter_map(nostr::Tag::single_letter_tag)
        .filter(|t| t.is_lowercase() && t.character == Alphabet::E)
        .count()
        > 1
    {
        trace!("invalid nostr event, multiple 'e' tags");
        return Err(lnurl_error("invalid nostr event"));
    }

    // 5. There should be a relays tag with the relays to send the zap receipt to.
    if !event
        .tags
        .iter()
        .any(|t| matches!(t.as_standardized(), Some(TagStandard::Relays(_))))
    {
        trace!("invalid nostr event, missing relay tag");
        return Err(lnurl_error("invalid nostr event"));
    }

    // 6. If there is an amount tag, it MUST be equal to the amount query parameter.
    if let Some(millisats) = event.tags.iter().find_map(|t| {
        if let Some(TagStandard::Amount { millisats, .. }) = t.as_standardized() {
            Some(millisats)
        } else {
            None
        }
    }) && *millisats != amount_msat
    {
        trace!("invalid nostr event, amount does not match");
        return Err(lnurl_error("invalid nostr event"));
    }

    // 7. If there is an 'a' tag, it MUST be a valid event coordinate
    // NOTE: Assuming the tag is well-formed and contains the necessary fields, because it's standard.

    // 8. There MUST be 0 or 1 P tags. If there is one, it MUST be equal to the zap receipt's pubkey.
    // TODO(Phase 7): Enforce optional NIP-57 P-tag recipient checks when provider-neutral zap receipt keys are migrated.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{should_store_receipt, validate_nostr_zap_request};
    use nostr::{EventBuilder, Keys, Kind};

    #[test]
    fn validate_nostr_zap_request_allows_recipient_p_tag_different_from_server_key() {
        let sender_keys = Keys::generate();
        let recipient_keys = Keys::generate();

        let event = EventBuilder::new(Kind::ZapRequest, "Zap!")
            .tags([
                nostr::Tag::parse(["p", &recipient_keys.public_key.to_string()]).unwrap(),
                nostr::Tag::parse(["amount", "21000"]).unwrap(),
                nostr::Tag::parse(["relays", "wss://relay.damus.io"]).unwrap(),
                nostr::Tag::parse([
                    "e",
                    "df7add863ee33a5ffc895444fcd067f617ea1723c7eaade80d7e5de2b1a75741",
                ])
                .unwrap(),
                nostr::Tag::parse(["k", "1"]).unwrap(),
            ])
            .sign_with_keys(&sender_keys)
            .unwrap();

        assert!(validate_nostr_zap_request(21_000, &event).is_ok());
    }

    #[test]
    fn receipt_is_not_stored_when_no_relay_accepted_it() {
        assert!(should_store_receipt(true, true));
        assert!(!should_store_receipt(true, false));
        assert!(should_store_receipt(false, false));
    }
}

#[cfg(test)]
mod route_tests {
    use crate::routes::LnurlServer;
    use crate::routes::test_support::*;
    use crate::time::now_u64;
    use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
    use nostr::{EventBuilder, JsonUtil, Keys, Kind, TagStandard};

    const STORED_BOLT11: &str = "lnbc1stored";

    struct Fixture {
        repo: MockRepository,
        secret: SecretKey,
        pubkey: String,
        payment_hash: String,
        server_keys: Keys,
    }

    fn fixture(is_user_nostr_key: bool) -> Fixture {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[11; 32]).unwrap();
        let pubkey = PublicKey::from_secret_key(&secp, &secret).to_string();
        let repo = setup_repo_with_invoice(TEST_PREIMAGE_HEX, &pubkey);
        let payment_hash = compute_payment_hash(TEST_PREIMAGE_HEX);
        repo.invoices
            .lock()
            .unwrap()
            .get_mut(&payment_hash)
            .unwrap()
            .invoice = STORED_BOLT11.to_string();
        // No relays tag, so nothing is dialled.
        let zap_request = EventBuilder::new(Kind::ZapRequest, "")
            .tags([
                nostr::Tag::parse(["p", &Keys::generate().public_key.to_string()]).unwrap(),
                nostr::Tag::parse(["amount", "1000"]).unwrap(),
            ])
            .sign_with_keys(&Keys::generate())
            .unwrap();
        repo.zaps.lock().unwrap().insert(
            payment_hash.clone(),
            Zap {
                account_id: None,
                payment_hash: payment_hash.clone(),
                zap_request: zap_request.as_json(),
                zap_event: None,
                user_pubkey: pubkey.clone(),
                invoice_expiry: i64::MAX,
                updated_at: 0,
                is_user_nostr_key,
            },
        );
        Fixture {
            repo,
            secret,
            pubkey,
            payment_hash,
            server_keys: Keys::generate(),
        }
    }

    fn caller_receipt(bolt11: &str, preimage: Option<&str>) -> String {
        let mut tags = vec![nostr::Tag::parse(["bolt11", bolt11]).unwrap()];
        if let Some(preimage) = preimage {
            tags.push(nostr::Tag::parse(["preimage", preimage]).unwrap());
        }
        EventBuilder::new(Kind::ZapReceipt, "")
            .tags(tags)
            .sign_with_keys(&Keys::generate())
            .unwrap()
            .as_json()
    }

    async fn publish(
        f: &Fixture,
        zap_receipt: String,
    ) -> Result<crate::models::PublishZapReceiptResponse, StatusCode> {
        let timestamp = now_u64();
        let digest = sha256::Hash::hash(format!("{zap_receipt}-{timestamp}").as_bytes());
        let signature = Secp256k1::new()
            .sign_ecdsa(&Message::from_digest(digest.to_byte_array()), &f.secret)
            .serialize_der();
        let mut state = internal_route_test_state(f.repo.clone(), None).await;
        state.nostr_keys = Some(f.server_keys.clone());
        LnurlServer::<MockRepository>::publish_zap_receipt(
            Path((f.pubkey.clone(), f.payment_hash.clone())),
            Extension(state),
            Json(crate::models::PublishZapReceiptRequest {
                signature: hex::encode(signature),
                timestamp,
                zap_receipt,
            }),
        )
        .await
        .map(|Json(response)| response)
        .map_err(|(status, _)| status)
    }

    fn tag_value(receipt: &nostr::Event, name: &str) -> Option<String> {
        receipt.tags.iter().find_map(|t| match t.as_standardized() {
            Some(TagStandard::Bolt11(b)) if name == "bolt11" => Some(b.clone()),
            Some(TagStandard::Preimage(p)) if name == "preimage" => Some(p.clone()),
            _ => None,
        })
    }

    #[tokio::test]
    async fn server_signed_receipt_without_preimage_is_refused() {
        let f = fixture(false);

        let status = publish(&f, caller_receipt("lnbc1forged", None))
            .await
            .unwrap_err();

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let zaps = f.repo.zaps.lock().unwrap();
        assert!(zaps[&f.payment_hash].zap_event.is_none());
    }

    #[tokio::test]
    async fn server_signed_receipt_uses_stored_bolt11_not_callers() {
        let f = fixture(false);

        let response = publish(&f, caller_receipt("lnbc1forged", Some(TEST_PREIMAGE_HEX)))
            .await
            .unwrap();

        let receipt = nostr::Event::from_json(&response.zap_receipt).unwrap();
        assert_eq!(receipt.pubkey, f.server_keys.public_key());
        assert_eq!(
            tag_value(&receipt, "bolt11").as_deref(),
            Some(STORED_BOLT11)
        );
        assert_eq!(
            tag_value(&receipt, "preimage").as_deref(),
            Some(TEST_PREIMAGE_HEX)
        );
    }

    #[tokio::test]
    async fn server_signed_receipt_uses_stored_preimage_when_caller_sends_none() {
        let f = fixture(false);
        f.repo
            .invoices
            .lock()
            .unwrap()
            .get_mut(&f.payment_hash)
            .unwrap()
            .preimage = Some(TEST_PREIMAGE_HEX.to_string());

        let response = publish(&f, caller_receipt("lnbc1forged", None))
            .await
            .unwrap();

        let receipt = nostr::Event::from_json(&response.zap_receipt).unwrap();
        assert_eq!(receipt.pubkey, f.server_keys.public_key());
        assert_eq!(
            tag_value(&receipt, "bolt11").as_deref(),
            Some(STORED_BOLT11)
        );
        assert_eq!(
            tag_value(&receipt, "preimage").as_deref(),
            Some(TEST_PREIMAGE_HEX)
        );
    }

    #[tokio::test]
    async fn server_signed_receipt_with_wrong_preimage_is_refused() {
        let f = fixture(false);
        f.repo
            .invoices
            .lock()
            .unwrap()
            .get_mut(&f.payment_hash)
            .unwrap()
            .preimage = Some(TEST_PREIMAGE_HEX.to_string());

        let status = publish(&f, caller_receipt("lnbc1forged", Some(&"00".repeat(32))))
            .await
            .unwrap_err();

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let zaps = f.repo.zaps.lock().unwrap();
        assert!(zaps[&f.payment_hash].zap_event.is_none());
    }

    #[tokio::test]
    async fn server_signed_receipt_without_stored_invoice_is_not_found() {
        let f = fixture(false);
        f.repo.invoices.lock().unwrap().clear();

        let status = publish(&f, caller_receipt("lnbc1forged", Some(TEST_PREIMAGE_HEX)))
            .await
            .unwrap_err();

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn user_signed_receipt_is_published_as_sent() {
        let f = fixture(true);
        let sent = caller_receipt("lnbc1usersigned", None);

        let response = publish(&f, sent.clone()).await.unwrap();

        let receipt = nostr::Event::from_json(&response.zap_receipt).unwrap();
        assert_eq!(receipt, nostr::Event::from_json(&sent).unwrap());
    }
}
