//! Images in chats, for models that see.

use std::sync::Arc;

use base64::Engine as _;
use phurax_core::{Error, Result};

/// An image for a model: PNG, JPEG, GIF or WebP, at most 5 MiB. The type is
/// read from the bytes, never taken from a name or a header.
///
/// Personal data in an image cannot be found or replaced: a declared use
/// with `personal_data = "block"` refuses images.
#[derive(Clone, PartialEq, Eq)]
pub struct Image {
    media_type: &'static str,
    data: Arc<[u8]>,
}

impl Image {
    /// The most bytes of an image (what the providers accept).
    pub const MAX_BYTES: usize = 5 * 1024 * 1024;

    /// An image from its bytes; `400` for another format or a larger one.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self> {
        let data: Vec<u8> = bytes.into();
        if data.len() > Self::MAX_BYTES {
            return Err(Error::bad_request(format!(
                "an image may have at most {} bytes ({} given)",
                Self::MAX_BYTES,
                data.len()
            )));
        }
        let media_type = sniff(&data)
            .ok_or_else(|| Error::bad_request("an image must be PNG, JPEG, GIF or WebP"))?;
        Ok(Self {
            media_type,
            data: data.into(),
        })
    }

    /// `image/png`, `image/jpeg`, `image/gif` or `image/webp`.
    pub fn media_type(&self) -> &'static str {
        self.media_type
    }

    /// Its size in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// `true` for no bytes (never: [`Image::new`] refuses them).
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub(crate) fn base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.data)
    }
}

/// Never the bytes.
impl std::fmt::Debug for Image {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Image({}, {} bytes)", self.media_type, self.data.len())
    }
}

/// The format, by its signature.
fn sniff(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_format_comes_from_the_bytes() {
        let png = Image::new(b"\x89PNG\r\n\x1a\n rest".to_vec()).unwrap();
        assert_eq!(png.media_type(), "image/png");
        assert_eq!(
            Image::new(vec![0xFF, 0xD8, 0xFF, 0xE0])
                .unwrap()
                .media_type(),
            "image/jpeg"
        );
        assert_eq!(
            Image::new(b"GIF89a..".to_vec()).unwrap().media_type(),
            "image/gif"
        );
        assert_eq!(
            Image::new(b"RIFF\0\0\0\0WEBPVP8 ".to_vec())
                .unwrap()
                .media_type(),
            "image/webp"
        );
        // An SVG (script inside), HTML or a PDF is not an image here.
        for other in [&b"<svg onload=alert(1)>"[..], b"<html>", b"%PDF-1.7", b""] {
            assert_eq!(Image::new(other.to_vec()).unwrap_err().status(), 400);
        }
        let mut big = b"\x89PNG\r\n\x1a\n".to_vec();
        big.resize(Image::MAX_BYTES + 1, 0);
        assert_eq!(Image::new(big).unwrap_err().status(), 400);
        assert_eq!(format!("{png:?}"), "Image(image/png, 13 bytes)");
    }
}
