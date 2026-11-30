use std::time::Duration;

use rand::RngCore;
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::setting_engine::SettingEngine;
use webrtc::api::{API, APIBuilder};
use webrtc::dtls::extension::extension_use_srtp::SrtpProtectionProfile;
use webrtc::dtls_transport::dtls_role::DTLSRole;
use webrtc::rtp_transceiver::rtp_codec::{RTCRtpHeaderExtensionCapability, RTPCodecType};

use crate::error::HeadlessError;
use crate::profile::Profile;

const CHROME_ICE_UFRAG_LEN: usize = 4;
const CHROME_ICE_PWD_LEN: usize = 24;
const ICE_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const CHROME_ICE_KEEPALIVE: Duration = Duration::from_millis(2656);
const PION_DEFAULT_ICE_DISCONNECTED_TIMEOUT: Duration = Duration::from_secs(5);
const PION_DEFAULT_ICE_FAILED_TIMEOUT: Duration = Duration::from_secs(25);

pub const OFFERED_AUDIO_EXTENSIONS: &[&str] = &[
    "urn:ietf:params:rtp-hdrext:ssrc-audio-level",
    "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
    "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01",
    "urn:ietf:params:rtp-hdrext:sdes:mid",
];

pub const OFFERED_VIDEO_EXTENSIONS: &[&str] = &[
    "urn:ietf:params:rtp-hdrext:toffset",
    "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
    "urn:3gpp:video-orientation",
    "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01",
    "http://www.webrtc.org/experiments/rtp-hdrext/playout-delay",
    "http://www.webrtc.org/experiments/rtp-hdrext/video-content-type",
    "http://www.webrtc.org/experiments/rtp-hdrext/video-timing",
    "http://www.webrtc.org/experiments/rtp-hdrext/color-space",
    "urn:ietf:params:rtp-hdrext:sdes:mid",
    "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id",
    "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id",
    "https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension",
    "http://www.webrtc.org/experiments/rtp-hdrext/video-layers-allocation00",
];

fn random_ice_string(len: usize) -> String {
    let mut raw = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut raw);
    raw.into_iter()
        .map(|b| ICE_CHARS[usize::from(b) % ICE_CHARS.len()] as char)
        .collect()
}

impl Profile {
    pub fn setting_engine(&self) -> Result<SettingEngine, HeadlessError> {
        let mut se = SettingEngine::default();
        se.set_srtp_protection_profiles(vec![
            SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
            SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm,
            SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
        ]);
        se.set_ice_timeouts(
            Some(PION_DEFAULT_ICE_DISCONNECTED_TIMEOUT),
            Some(PION_DEFAULT_ICE_FAILED_TIMEOUT),
            Some(CHROME_ICE_KEEPALIVE),
        );
        se.set_sdp_media_level_fingerprints(true);
        se.set_ice_credentials(
            random_ice_string(CHROME_ICE_UFRAG_LEN),
            random_ice_string(CHROME_ICE_PWD_LEN),
        );
        Ok(se)
    }

    pub fn register_header_extensions(
        &self,
        media_engine: &mut MediaEngine,
    ) -> Result<(), HeadlessError> {
        for &uri in OFFERED_AUDIO_EXTENSIONS {
            media_engine
                .register_header_extension(
                    RTCRtpHeaderExtensionCapability {
                        uri: uri.to_string(),
                    },
                    RTPCodecType::Audio,
                    None,
                )
                .map_err(|e| HeadlessError::WebRtc(format!("register audio ext {uri}: {e}")))?;
        }
        for &uri in OFFERED_VIDEO_EXTENSIONS {
            media_engine
                .register_header_extension(
                    RTCRtpHeaderExtensionCapability {
                        uri: uri.to_string(),
                    },
                    RTPCodecType::Video,
                    None,
                )
                .map_err(|e| HeadlessError::WebRtc(format!("register video ext {uri}: {e}")))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct WebRtcOptions {
    pub profile: Profile,
    pub answer_as_dtls_server: bool,
    pub detach_data_channels: bool,
}

pub fn build_webrtc_setting_engine(
    options: &WebRtcOptions,
    configure: Option<&mut dyn FnMut(&mut SettingEngine)>,
) -> Result<SettingEngine, HeadlessError> {
    let mut se = options.profile.setting_engine()?;
    if options.detach_data_channels {
        se.detach_data_channels();
    }
    if let Some(cfg_fn) = configure {
        cfg_fn(&mut se);
    }
    if options.answer_as_dtls_server {
        se.set_answering_dtls_role(DTLSRole::Server)
            .map_err(|e| HeadlessError::WebRtc(format!("set answering DTLS role: {e}")))?;
    }
    Ok(se)
}

pub fn build_webrtc_media_engine(profile: &Profile) -> Result<MediaEngine, HeadlessError> {
    let mut me = MediaEngine::default();
    me.register_default_codecs()
        .map_err(|e| HeadlessError::WebRtc(format!("register default codecs: {e}")))?;
    profile.register_header_extensions(&mut me)?;
    Ok(me)
}

pub fn build_webrtc_api(
    options: &WebRtcOptions,
    configure: Option<&mut dyn FnMut(&mut SettingEngine)>,
) -> Result<API, HeadlessError> {
    let se = build_webrtc_setting_engine(options, configure)?;
    let me = build_webrtc_media_engine(&options.profile)?;
    Ok(APIBuilder::new()
        .with_media_engine(me)
        .with_setting_engine(se)
        .build())
}
