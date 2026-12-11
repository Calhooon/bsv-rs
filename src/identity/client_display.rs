//! The identity client's display parser: a certificate record read as a displayable identity.

use super::display_validation as dv;
use super::{
    badge, DefaultIdentityValues, DisplayableIdentity, Error, IdentityCertificate,
    IdentityCertifier, IdentityClient, KnownCertificateType, Result, RevealedCertificate,
    SeededIndexMap, StaticAvatarUrls, WalletInterface,
};

/// A shown name, avatar, badge label, badge icon and badge click URL.
type Shown = (String, String, String, String, String);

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
    /// # Errors
    ///
    /// Refuses the record the reference's `parseIdentity` refuses, in its
    /// words (`ts-stack@edf6e03` `IdentityClient.ts:1044-1232`, byte-identical
    /// at the head `11faa7d16`): a `type` or `subject` over 256 UTF-8 bytes,
    /// a decrypted field key `__proto__`, `constructor` or `prototype`, more
    /// than 100 decrypted fields, a certifier name over 500 bytes, a
    /// certifier icon or any shown resource (avatar, badge icon, badge click)
    /// whose scheme is not `http`/`https`, that does not parse as a URL or
    /// that carries credentials, and any shown text or read field over its
    /// byte bound or carrying an unsafe control character. Each refusal is
    /// `Error::IdentityError`.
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
        let (type_id, subject) = Self::display_checks(type_id, subject, decrypted, certifier_info)?;

        let type_id = type_id.as_str();
        let known_type = KnownCertificateType::from_type_id(type_id);

        let (name, avatar_url, badge_label, badge_icon_url, badge_click_url) =
            Self::shown_fields(known_type, decrypted, certifier_info)?;

        // Build abbreviated key: the leading ten characters (the subject is a
        // caller's text since #843, so the cut is by character, never a byte)
        let abbreviated_key = match subject.char_indices().nth(10) {
            Some((cut, _)) => format!("{}...", &subject[..cut]),
            None => subject.clone(),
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

    /// `displayable`'s leading checks: the validated `type` and `subject`.
    fn display_checks(
        type_id: &str,
        subject: &str,
        decrypted: &SeededIndexMap<String, String>,
        certifier_info: &IdentityCertifier,
    ) -> Result<(String, String)> {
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
        Ok((type_id, subject))
    }

    /// The type switch's shown name and avatar, and its badge as shown for
    /// the certifier.
    fn shown_fields(
        known_type: Option<KnownCertificateType>,
        decrypted: &SeededIndexMap<String, String>,
        certifier_info: &IdentityCertifier,
    ) -> Result<Shown> {
        let (name, avatar_url, badge_label, badge_icon_url, badge_click_url) = match known_type {
            Some(KnownCertificateType::XCert) => Self::x_cert_fields(decrypted, certifier_info)?,
            Some(KnownCertificateType::DiscordCert) => {
                Self::discord_cert_fields(decrypted, certifier_info)?
            }
            Some(KnownCertificateType::EmailCert) => {
                Self::email_cert_fields(decrypted, certifier_info)?
            }
            Some(KnownCertificateType::PhoneCert) => {
                Self::phone_cert_fields(decrypted, certifier_info)?
            }
            Some(KnownCertificateType::IdentiCert) => {
                Self::identi_cert_fields(decrypted, certifier_info)?
            }
            Some(KnownCertificateType::Registrant) => {
                Self::registrant_fields(decrypted, certifier_info)?
            }
            Some(KnownCertificateType::CoolCert) => Self::cool_cert_fields(decrypted)?,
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
        Ok((
            name,
            avatar_url,
            badge_label,
            badge_icon_url,
            badge_click_url,
        ))
    }

    /// An X certificate's shown fields.
    fn x_cert_fields(
        decrypted: &SeededIndexMap<String, String>,
        certifier_info: &IdentityCertifier,
    ) -> Result<Shown> {
        Self::account_cert_fields(decrypted, certifier_info, "X")
    }

    /// A Discord certificate's shown fields.
    fn discord_cert_fields(
        decrypted: &SeededIndexMap<String, String>,
        certifier_info: &IdentityCertifier,
    ) -> Result<Shown> {
        Self::account_cert_fields(decrypted, certifier_info, "Discord")
    }

    /// An account certificate's shown fields (X, Discord): the user name and
    /// photo, the badge naming the account and its certifier.
    fn account_cert_fields(
        decrypted: &SeededIndexMap<String, String>,
        certifier_info: &IdentityCertifier,
        account: &str,
    ) -> Result<Shown> {
        let name = dv::field(decrypted, "userName", DefaultIdentityValues::NAME)?;
        let avatar = dv::field(decrypted, "profilePhoto", DefaultIdentityValues::AVATAR_URL)?;
        let badge = format!("{account} account certified by {}", certifier_info.name);
        Ok((
            name,
            avatar,
            badge,
            certifier_info.icon_url.clone(),
            "https://socialcert.net".to_string(),
        ))
    }

    /// An email certificate's shown fields.
    fn email_cert_fields(
        decrypted: &SeededIndexMap<String, String>,
        certifier_info: &IdentityCertifier,
    ) -> Result<Shown> {
        let name = dv::field(decrypted, "email", DefaultIdentityValues::NAME)?;
        let badge = format!("Email certified by {}", certifier_info.name);
        Ok((
            name,
            StaticAvatarUrls::EMAIL.to_string(),
            badge,
            certifier_info.icon_url.clone(),
            "https://socialcert.net".to_string(),
        ))
    }

    /// A phone certificate's shown fields.
    fn phone_cert_fields(
        decrypted: &SeededIndexMap<String, String>,
        certifier_info: &IdentityCertifier,
    ) -> Result<Shown> {
        let name = dv::field(decrypted, "phoneNumber", DefaultIdentityValues::NAME)?;
        let badge = format!("Phone certified by {}", certifier_info.name);
        Ok((
            name,
            StaticAvatarUrls::PHONE.to_string(),
            badge,
            certifier_info.icon_url.clone(),
            "https://socialcert.net".to_string(),
        ))
    }

    /// A government ID certificate's shown fields.
    fn identi_cert_fields(
        decrypted: &SeededIndexMap<String, String>,
        certifier_info: &IdentityCertifier,
    ) -> Result<Shown> {
        let first = dv::field(decrypted, "firstName", "")?;
        let last = dv::field(decrypted, "lastName", "")?;
        let name = format!("{first} {last}").trim().to_string();
        let name = if name.is_empty() {
            DefaultIdentityValues::NAME.to_string()
        } else {
            name
        };
        let avatar = dv::field(decrypted, "profilePhoto", DefaultIdentityValues::AVATAR_URL)?;
        let badge = format!("Government ID certified by {}", certifier_info.name);
        Ok((
            name,
            avatar,
            badge,
            certifier_info.icon_url.clone(),
            "https://identicert.me".to_string(),
        ))
    }

    /// A registrant certificate's shown fields.
    fn registrant_fields(
        decrypted: &SeededIndexMap<String, String>,
        certifier_info: &IdentityCertifier,
    ) -> Result<Shown> {
        let name = dv::field(decrypted, "name", DefaultIdentityValues::NAME)?;
        let avatar = dv::field(decrypted, "icon", DefaultIdentityValues::AVATAR_URL)?;
        let badge = format!("Entity certified by {}", certifier_info.name);
        Ok((
            name,
            avatar,
            badge,
            certifier_info.icon_url.clone(),
            "https://projectbabbage.com/docs/registrant".to_string(),
        ))
    }

    /// A cool certificate's shown fields.
    fn cool_cert_fields(decrypted: &SeededIndexMap<String, String>) -> Result<Shown> {
        let is_cool = dv::field(decrypted, "cool", "")? == "true";
        let name = if is_cool {
            "Cool Person!".to_string()
        } else {
            "Not cool!".to_string()
        };
        Ok((
            name,
            DefaultIdentityValues::AVATAR_URL.to_string(),
            DefaultIdentityValues::BADGE_LABEL.to_string(),
            DefaultIdentityValues::BADGE_ICON_URL.to_string(),
            DefaultIdentityValues::BADGE_CLICK_URL.to_string(),
        ))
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
            format!("{first} {last}").trim().to_string()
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

        let badge_icon = if certifier_info.icon_url.is_empty() {
            DefaultIdentityValues::BADGE_ICON_URL.to_string()
        } else {
            certifier_info.icon_url.clone()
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
