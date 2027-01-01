//! Cache entry keys: `<0|1>/<upload_id>/[_dk_[s_][cn_]<top-frame-site> <frame-site> ]<url>`.

use url::Url;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeyError {
    #[error("cache key has no known form: {0}")]
    Unknown(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    pub top_frame_site: String,
    pub frame_site: String,
    /// `s_` token.
    pub same_site: bool,
    /// `cn_` token.
    pub cross_site_navigation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKey {
    /// The leading `0` or `1`.
    pub prefix: u8,
    pub upload_id: u64,
    pub partition: Option<Partition>,
    pub url: Url,
}

impl CacheKey {
    /// A non-zero upload id marks a cached POST response; its request body is not stored.
    pub fn stored_post(&self) -> bool {
        self.upload_id != 0
    }
}

pub fn parse(key: &str) -> Result<CacheKey, KeyError> {
    let (prefix, rest) = key.split_once('/').ok_or(KeyError::Unknown("no prefix"))?;
    let prefix = match prefix {
        "0" => 0,
        "1" => 1,
        _ => return Err(KeyError::Unknown("prefix is not 0 or 1")),
    };
    let (upload, rest) = rest
        .split_once('/')
        .ok_or(KeyError::Unknown("no upload id"))?;
    let upload_id = upload
        .parse()
        .map_err(|_| KeyError::Unknown("upload id is not a number"))?;
    let (partition, url) = match rest.strip_prefix("_dk_") {
        None => (None, rest),
        Some(p) => {
            let (p, same_site) = token(p, "s_");
            let (p, cross_site_navigation) = token(p, "cn_");
            // Cached URLs are canonical and hold no raw space, so the URL is after the last one.
            let (sites, url) = p
                .rsplit_once(' ')
                .ok_or(KeyError::Unknown("no URL after the partition"))?;
            let (top, frame) = sites
                .split_once(' ')
                .ok_or(KeyError::Unknown("partition needs two sites"))?;
            let partition = Partition {
                top_frame_site: top.to_owned(),
                frame_site: frame.to_owned(),
                same_site,
                cross_site_navigation,
            };
            (Some(partition), url)
        }
    };
    let url = Url::parse(url).map_err(|_| KeyError::Unknown("URL does not parse"))?;
    Ok(CacheKey {
        prefix,
        upload_id,
        partition,
        url,
    })
}

fn token<'a>(text: &'a str, tok: &str) -> (&'a str, bool) {
    match text.strip_prefix(tok) {
        Some(rest) => (rest, true),
        None => (text, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIFT: &str = "https://s-cdn.anthropic.com/images/e.gif?t=Chat%20title&u=https%3A%2F%2Fclaude.ai%2Fnew&S=abc";

    #[test]
    fn plain_and_partitioned_keys() {
        let plain = parse(&format!("1/0/{SIFT}")).unwrap();
        assert_eq!(
            (plain.prefix, plain.upload_id, plain.partition),
            (1, 0, None)
        );
        assert_eq!(plain.url.as_str(), SIFT);

        let key = format!("0/0/_dk_s_cn_https://claude.ai https://claude.ai {SIFT}");
        let p = parse(&key).unwrap().partition.unwrap();
        assert_eq!(p.top_frame_site, "https://claude.ai");
        assert!(p.same_site && p.cross_site_navigation);
    }

    #[test]
    fn non_zero_upload_id_is_a_stored_post() {
        let k = parse("1/42/https://chatgpt.com/backend-api/x").unwrap();
        assert!(k.stored_post());
    }

    #[test]
    fn unknown_forms_are_errors() {
        for bad in [
            "2/0/https://a.example/",
            "1/x/https://a.example/",
            "1/0/_dk_https://a.example/",
            "nokey",
            "1/0/not a url",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
