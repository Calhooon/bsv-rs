//! The certificate request and response doors and the listener doors of `Peer`.

use super::{
    assert_requested_certificate_set, to_base64, AuthMessage, Error, MessageType, Ordering, Peer,
    PublicKey, RequestedCertificateSet, Result, Transport, VerifiableCertificate, WalletInterface,
    MAX_CERTIFICATES,
};

impl<W: WalletInterface + 'static, T: Transport + 'static> Peer<W, T> {
    /// Requests certificates from a peer.
    ///
    /// # Arguments
    /// * `requested` - Certificate requirements
    /// * `identity_key` - Peer's identity key or session nonce
    /// * `max_wait_time` - Maximum time to wait (milliseconds)
    ///
    /// # Errors
    ///
    /// `Error::AuthError` for a malformed `requested`, refused before any session or
    /// signature; the errors of `get_authenticated_session` when no session is ready;
    /// `Error::CryptoError` for a failed draw of the message nonce; a wallet error from
    /// `get_public_key` or `create_signature` is returned as it came; `Error::AuthError`
    /// when the peer has been dropped; the transport's own error from `send` as it came.
    pub async fn request_certificates(
        &self,
        requested: RequestedCertificateSet,
        identity_key: Option<&str>,
        max_wait_time: Option<u64>,
    ) -> Result<()> {
        assert_requested_certificate_set(&requested)?; // before a session or a signature (#294)
        let session = self
            .get_authenticated_session(identity_key, max_wait_time)
            .await?;

        let my_identity = self.get_identity_key().await?;
        let mut msg = AuthMessage::new(MessageType::CertificateRequest, my_identity);

        // Use simple random bytes for message nonce
        msg.nonce = Some(to_base64(&crate::primitives::random::try_bytes32()?));

        msg.your_nonce = session.peer_nonce.clone();
        msg.initial_nonce = session.session_nonce.clone();
        msg.set_requested_certificates(requested);

        self.sign_message(&mut msg, &session).await?;
        self.transport()?.send(&msg).await
    }

    /// Sends certificates to a peer.
    ///
    /// # Arguments
    /// * `verifier_identity_key` - Verifier's identity key (hex)
    /// * `certificates` - Certificates to send
    ///
    /// # Errors
    ///
    /// `Error::AuthError` for more than 100 certificates, refused before any session
    /// or wallet work, for no session with `verifier_identity_key`, and when the peer
    /// has been dropped; `Error::CryptoError` for a failed draw of the message nonce; a
    /// wallet error from `get_public_key` or `create_signature` is returned as it came;
    /// the transport's own error from `send` as it came.
    pub async fn send_certificate_response(
        &self,
        verifier_identity_key: &str,
        certificates: Vec<VerifiableCertificate>,
    ) -> Result<()> {
        if certificates.len() > MAX_CERTIFICATES {
            return Err(Error::AuthError(
                "certificates must be an array of at most 100 entries".into(),
            ));
        }
        let mgr = self.session_manager.read().await;
        let session = mgr
            .get_session(verifier_identity_key)
            .ok_or_else(|| Error::AuthError("No session with peer".into()))?
            .clone();
        drop(mgr);

        let my_identity = self.get_identity_key().await?;
        let mut msg = AuthMessage::new(MessageType::CertificateResponse, my_identity);

        // Use simple random bytes for message nonce
        msg.nonce = Some(to_base64(&crate::primitives::random::try_bytes32()?));

        msg.your_nonce = session.peer_nonce.clone();
        msg.initial_nonce = session.session_nonce.clone();
        msg.set_certificates(certificates);

        self.sign_message(&mut msg, &session).await?;
        self.transport()?.send(&msg).await
    }

    /// Registers a listener for general messages.
    ///
    /// # Returns
    /// Callback ID that can be used to stop listening.
    pub async fn listen_for_general_messages<F>(&self, callback: F) -> u32
    where
        F: Fn(
                PublicKey,
                Vec<u8>,
            )
                -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>
            + Send
            + Sync
            + 'static,
    {
        let id = self.next_callback_id.fetch_add(1, Ordering::SeqCst);
        let mut cbs = self.general_message_callbacks.write().await;
        cbs.insert(id, Box::new(callback));
        id
    }

    /// Stops listening for general messages.
    pub async fn stop_listening_for_general_messages(&self, callback_id: u32) {
        let mut cbs = self.general_message_callbacks.write().await;
        cbs.remove(&callback_id);
    }

    /// Registers a listener for received certificates.
    ///
    /// # Returns
    /// Callback ID that can be used to stop listening.
    pub async fn listen_for_certificates_received<F>(&self, callback: F) -> u32
    where
        F: Fn(
                PublicKey,
                Vec<VerifiableCertificate>,
            )
                -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>
            + Send
            + Sync
            + 'static,
    {
        let id = self.next_callback_id.fetch_add(1, Ordering::SeqCst);
        let mut cbs = self.certificate_callbacks.write().await;
        cbs.insert(id, Box::new(callback));
        id
    }

    /// Stops listening for received certificates.
    pub async fn stop_listening_for_certificates_received(&self, callback_id: u32) {
        let mut cbs = self.certificate_callbacks.write().await;
        cbs.remove(&callback_id);
    }

    /// Registers a listener for certificate requests.
    ///
    /// # Returns
    /// Callback ID that can be used to stop listening.
    pub async fn listen_for_certificates_requested<F>(&self, callback: F) -> u32
    where
        F: Fn(
                PublicKey,
                RequestedCertificateSet,
            )
                -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>
            + Send
            + Sync
            + 'static,
    {
        let id = self.next_callback_id.fetch_add(1, Ordering::SeqCst);
        let mut cbs = self.certificate_request_callbacks.write().await;
        cbs.insert(id, Box::new(callback));
        id
    }

    /// Stops listening for certificate requests.
    pub async fn stop_listening_for_certificates_requested(&self, callback_id: u32) {
        let mut cbs = self.certificate_request_callbacks.write().await;
        cbs.remove(&callback_id);
    }
}
