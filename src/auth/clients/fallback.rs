//! Unauthenticated fallback: AuthFetch.ts:680-705.

use super::{
    auth_fetch::{AuthFetch, AuthFetchOptions},
    response::words,
    state::PeerState,
    Response,
};
use crate::{auth::Transport, wallet::WalletInterface, Result};

impl<W: WalletInterface + 'static, T: Transport + 'static> AuthFetch<W, T> {
    #[cfg(feature = "http")]
    pub(super) async fn fallback(
        &self,
        url: &str,
        options: &AuthFetchOptions,
        state: &PeerState<W, T>,
    ) -> Result<Response> {
        let response = crate::auth::transports::fetch_client::fetch(
            &self.http_client,
            url,
            options,
            self.max_response_bytes,
            self.fallback_idle_gap(),
        )
        .await?;
        if response
            .headers
            .keys()
            .any(|name| name.starts_with("x-bsv"))
        {
            return Err(words(
                "The server is trying to claim it has been authenticated when it has not!",
            ));
        }
        if !response.ok() {
            return Err(words(&format!(
                "Request failed with status: {}",
                response.status
            )));
        }
        *state.mutual.write().await = Some(false);
        Ok(response)
    }

    #[cfg(not(feature = "http"))]
    pub(super) async fn fallback(
        &self,
        _url: &str,
        _options: &AuthFetchOptions,
        _state: &PeerState<W, T>,
    ) -> Result<Response> {
        Err(words("HTTP feature not enabled"))
    }
}

#[cfg(all(test, feature = "http"))]
mod fallback_gap_1162_tests {
    use super::*;
    use crate::primitives::PrivateKey;
    use crate::wallet::ProtoWallet;

    // The default client's fallback carries its 30 s idle gap; a caller's
    // client (`with_client`) none of this crate's.
    #[test]
    fn the_default_fallback_carries_its_gap_and_a_callers_client_none_1162() {
        let fetch = AuthFetch::new(ProtoWallet::new(Some(PrivateKey::random())), None, None);
        assert_eq!(
            fetch.fallback_idle_gap(),
            Some(std::time::Duration::from_secs(30))
        );
        let fetch = AuthFetch::with_client(
            ProtoWallet::new(Some(PrivateKey::random())),
            None,
            None,
            reqwest::Client::new(),
        );
        assert_eq!(fetch.fallback_idle_gap(), None);
    }
}
