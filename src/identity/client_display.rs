//! The identity client's display parser: a certificate record read as a displayable identity.

use super::{
    badge, DefaultIdentityValues, DisplayableIdentity, Error, IdentityCertificate,
    IdentityCertifier, IdentityClient, KnownCertificateType, Result, RevealedCertificate,
    SeededIndexMap, StaticAvatarUrls, WalletInterface,
};

// Static methods that don't require Clone
impl<W: WalletInterface> IdentityClient<W> {
    /// Build a displayable identity from an identity certificate.
    ///
    /// This is the main parsing function that converts certificate data
    /// into a user-friendly display format.
    ///
    /// Takes the wallet's discovery record (`wallet::IdentityCertificate`,
    /// re-exported at `identity::IdentityCertificate`), as the reference's
    /// `parseIdentity` does (`IdentityClient.ts:1044` at `ts-stack@edf6e03`),
    /// so an entry of a wallet's `discoverByIdentityKey` or
    /// `discoverByAttributes` answer is parsed as it came (#843; this
    /// module's own record until then).
    ///
    /// Refuses the record the reference's `parseIdentity` refuses, in its
    /// words (`ts-stack@edf6e03` `IdentityClient.ts:1044-1232`, byte-identical
    /// at the head `11faa7d16`): a `type` or `subject` over 256 UTF-8 bytes,
    /// a decrypted field key `__proto__`, `constructor` or `prototype`, more
    /// than 100 decrypted fields, a certifier name over 500 bytes, a
    /// certifier icon or any shown resource (avatar, badge icon, badge click)
    /// whose scheme is not `http`/`https`, that does not parse as a URL or
    /// that carries credentials, and any shown text or read field over its
    /// byte bound or carrying an unsafe control character.
    pub fn parse_identity(cert: &IdentityCertificate) -> Result<DisplayableIdentity> {
        Self::displayable(
            &cert.certificate.certificate_type,
            &cert.certificate.subject,
            &cert.decrypted_fields,
            &cert.certifier_info,
        )
    }

    /// A revealed certificate the lookup parsers read, displayed.
    pub(super) fn parse_revealed(cert: &RevealedCertificate) -> Result<DisplayableIdentity> {
        Self::displayable(
            &cert.type_base64(),
            &cert.subject_hex(),
            &cert.decrypted_fields,
            &cert.certifier_info,
        )
    }

    fn displayable(
        type_id: &str,
        subject: &str,
        decrypted: &SeededIndexMap<String, String>,
        certifier_info: &IdentityCertifier,
    ) -> Result<DisplayableIdentity> {
        use super::display_validation as dv;

        // parseIdentity's leading checks (`IdentityClient.ts:1046-1069`): the
        // `type` and `subject` bounds, the decrypted field keys and count,
        // and the certifier name and icon, before the type switch reads any
        // field. The validated `type` drives the switch; a refused certifier
        // name or icon refuses the record whether or not it is shown.
        let type_id =
            dv::identity_string(Some(type_id), "type", "", dv::MAX_IDENTITY_MEMBER_BYTES)?;
        let subject =
            dv::identity_string(Some(subject), "subject", "", dv::MAX_IDENTITY_MEMBER_BYTES)?;
        if decrypted.keys().any(|k| dv::is_unsafe_record_key(k)) {
            return Err(Error::IdentityError(
                "Invalid display identity: decryptedFields contains an unsafe field".to_string(),
            ));
        }
        if decrypted.len() > dv::MAX_DECRYPTED_FIELDS {
            return Err(Error::IdentityError(
                "Invalid display identity: decryptedFields has too many fields".to_string(),
            ));
        }
        dv::identity_string(
            Some(&certifier_info.name),
            "certifierInfo.name",
            "",
            dv::MAX_CERTIFIER_NAME_BYTES,
        )?;
        dv::identity_resource(
            Some(&certifier_info.icon_url),
            "certifierInfo.iconUrl",
            DefaultIdentityValues::BADGE_ICON_URL,
        )?;

        let type_id = type_id.as_str();
        let known_type = KnownCertificateType::from_type_id(type_id);

        let (name, avatar_url, badge_label, badge_icon_url, badge_click_url) = match known_type {
            Some(KnownCertificateType::XCert) => {
                let name = dv::field(decrypted, "userName", DefaultIdentityValues::NAME)?;
                let avatar =
                    dv::field(decrypted, "profilePhoto", DefaultIdentityValues::AVATAR_URL)?;
                let badge = format!("X account certified by {}", certifier_info.name);
                (
                    name,
                    avatar,
                    badge,
                    certifier_info.icon_url.clone(),
                    "https://socialcert.net".to_string(),
                )
            }
            Some(KnownCertificateType::DiscordCert) => {
                let name = dv::field(decrypted, "userName", DefaultIdentityValues::NAME)?;
                let avatar =
                    dv::field(decrypted, "profilePhoto", DefaultIdentityValues::AVATAR_URL)?;
                let badge = format!("Discord account certified by {}", certifier_info.name);
                (
                    name,
                    avatar,
                    badge,
                    certifier_info.icon_url.clone(),
                    "https://socialcert.net".to_string(),
                )
            }
            Some(KnownCertificateType::EmailCert) => {
                let name = dv::field(decrypted, "email", DefaultIdentityValues::NAME)?;
                let badge = format!("Email certified by {}", certifier_info.name);
                (
                    name,
                    StaticAvatarUrls::EMAIL.to_string(),
                    badge,
                    certifier_info.icon_url.clone(),
                    "https://socialcert.net".to_string(),
                )
            }
            Some(KnownCertificateType::PhoneCert) => {
                let name = dv::field(decrypted, "phoneNumber", DefaultIdentityValues::NAME)?;
                let badge = format!("Phone certified by {}", certifier_info.name);
                (
                    name,
                    StaticAvatarUrls::PHONE.to_string(),
                    badge,
                    certifier_info.icon_url.clone(),
                    "https://socialcert.net".to_string(),
                )
            }
            Some(KnownCertificateType::IdentiCert) => {
                let first = dv::field(decrypted, "firstName", "")?;
                let last = dv::field(decrypted, "lastName", "")?;
                let name = format!("{} {}", first, last).trim().to_string();
                let name = if name.is_empty() {
                    DefaultIdentityValues::NAME.to_string()
                } else {
                    name
                };
                let avatar =
                    dv::field(decrypted, "profilePhoto", DefaultIdentityValues::AVATAR_URL)?;
                let badge = format!("Government ID certified by {}", certifier_info.name);
                (
                    name,
                    avatar,
                    badge,
                    certifier_info.icon_url.clone(),
                    "https://identicert.me".to_string(),
                )
            }
            Some(KnownCertificateType::Registrant) => {
                let name = dv::field(decrypted, "name", DefaultIdentityValues::NAME)?;
                let avatar = dv::field(decrypted, "icon", DefaultIdentityValues::AVATAR_URL)?;
                let badge = format!("Entity certified by {}", certifier_info.name);
                (
                    name,
                    avatar,
                    badge,
                    certifier_info.icon_url.clone(),
                    "https://projectbabbage.com/docs/registrant".to_string(),
                )
            }
            Some(KnownCertificateType::CoolCert) => {
                let is_cool = dv::field(decrypted, "cool", "")? == "true";
                let name = if is_cool {
                    "Cool Person!".to_string()
                } else {
                    "Not cool!".to_string()
                };
                (
                    name,
                    DefaultIdentityValues::AVATAR_URL.to_string(),
                    DefaultIdentityValues::BADGE_LABEL.to_string(),
                    DefaultIdentityValues::BADGE_ICON_URL.to_string(),
                    DefaultIdentityValues::BADGE_CLICK_URL.to_string(),
                )
            }
            Some(KnownCertificateType::Anyone) => (
                "Anyone".to_string(),
                StaticAvatarUrls::ANYONE.to_string(),
                "Represents the ability for anyone to access this information.".to_string(),
                DefaultIdentityValues::BADGE_ICON_URL.to_string(),
                "https://projectbabbage.com/docs/anyone-identity".to_string(),
            ),
            Some(KnownCertificateType::SelfCert) => (
                "You".to_string(),
                StaticAvatarUrls::SELF.to_string(),
                "Represents your ability to access this information.".to_string(),
                DefaultIdentityValues::BADGE_ICON_URL.to_string(),
                "https://projectbabbage.com/docs/self-identity".to_string(),
            ),
            None => {
                // Try generic parsing for unknown certificate types
                Self::try_parse_generic_identity(decrypted, certifier_info)?
            }
        };

        // bsv-rs#1118s: a certifier-claiming type's badge (label, icon, click
        // URL) is a vouching claim; show it only for an anchored certifier (set
        // on the reveal path), else the neutral badge, so no part of it (the
        // per-type click URL included) points to an authority no check stood
        // behind.
        let (badge_label, badge_icon_url, badge_click_url) = badge::displayed_badge_triple(
            known_type,
            certifier_info,
            badge_label,
            badge_icon_url,
            badge_click_url,
        );

        // Build abbreviated key: the leading ten characters (the subject is a
        // caller's text since #843, so the cut is by character, never a byte)
        let abbreviated_key = match subject.char_indices().nth(10) {
            Some((cut, _)) => format!("{}...", &subject[..cut]),
            None => subject.to_string(),
        };

        // parseIdentity's final record (`IdentityClient.ts:1163-1171`): each
        // shown text through `identityString` with its default fallback, each
        // shown resource through `identityResource`, so an avatar, badge icon
        // or badge click of an unsafe scheme, with credentials, that does not
        // parse, or that is oversized refuses the record here as there.
        Ok(DisplayableIdentity {
            name: dv::identity_string(
                Some(&name),
                "name",
                DefaultIdentityValues::NAME,
                dv::MAX_IDENTITY_TEXT_BYTES,
            )?,
            avatar_url: dv::identity_resource(
                Some(&avatar_url),
                "avatarURL",
                DefaultIdentityValues::AVATAR_URL,
            )?,
            identity_key: subject,
            abbreviated_key,
            badge_icon_url: dv::identity_resource(
                Some(&badge_icon_url),
                "badgeIconURL",
                DefaultIdentityValues::BADGE_ICON_URL,
            )?,
            badge_label: dv::identity_string(
                Some(&badge_label),
                "badgeLabel",
                DefaultIdentityValues::BADGE_LABEL,
                dv::MAX_IDENTITY_TEXT_BYTES,
            )?,
            badge_click_url: dv::identity_resource(
                Some(&badge_click_url),
                "badgeClickURL",
                DefaultIdentityValues::BADGE_CLICK_URL,
            )?,
        })
    }

    /// Try to parse identity information from unknown certificate types.
    pub(super) fn try_parse_generic_identity(
        decrypted: &SeededIndexMap<String, String>,
        certifier_info: &IdentityCertifier,
    ) -> Result<(String, String, String, String, String)> {
        use super::display_validation as dv;
        // `#genericIdentityName` (`IdentityClient.ts:1181-1189`): every
        // candidate read and validated, then the first non-empty of
        // `[name, userName, "firstName lastName", email]`, else the default.
        let full_name = {
            let first = dv::field(decrypted, "firstName", "")?;
            let last = dv::field(decrypted, "lastName", "")?;
            format!("{} {}", first, last).trim().to_string()
        };
        let name = [
            dv::field(decrypted, "name", "")?,
            dv::field(decrypted, "userName", "")?,
            full_name,
            dv::field(decrypted, "email", "")?,
        ]
        .into_iter()
        .find(|candidate| !candidate.is_empty())
        .unwrap_or_else(|| DefaultIdentityValues::NAME.to_string());

        // `#genericIdentityAvatar` (`IdentityClient.ts:1191-1199`): the first
        // non-empty of `[profilePhoto, avatar, icon, photo]`, else the default.
        let avatar = [
            dv::field(decrypted, "profilePhoto", "")?,
            dv::field(decrypted, "avatar", "")?,
            dv::field(decrypted, "icon", "")?,
            dv::field(decrypted, "photo", "")?,
        ]
        .into_iter()
        .find(|candidate| !candidate.is_empty())
        .unwrap_or_else(|| DefaultIdentityValues::AVATAR_URL.to_string());

        // Generate badge information
        let badge_label =
            if !certifier_info.name.is_empty() && certifier_info.name != "Unknown Certifier" {
                format!("Certified by {}", certifier_info.name)
            } else {
                DefaultIdentityValues::BADGE_LABEL.to_string()
            };

        let badge_icon = if !certifier_info.icon_url.is_empty() {
            certifier_info.icon_url.clone()
        } else {
            DefaultIdentityValues::BADGE_ICON_URL.to_string()
        };

        Ok((
            name,
            avatar,
            badge_label,
            badge_icon,
            DefaultIdentityValues::BADGE_CLICK_URL.to_string(),
        ))
    }
}
