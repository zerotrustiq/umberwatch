//! Subject O of a DER leaf certificate. The bytes come from a cache file or a server, so every length
//! is checked against the bytes left.

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OID: u8 = 0x06;
const VERSION: u8 = 0xA0;
/// 2.5.4.10, id-at-organizationName.
const ORGANIZATION: [u8; 3] = [0x55, 0x04, 0x0A];
const UTF8: u8 = 0x0C;
const PRINTABLE: u8 = 0x13;
const IA5: u8 = 0x16;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CertError {
    #[error("certificate is not valid DER: {0}")]
    Malformed(&'static str),
    /// BMPString, TeletexString or another type we don't decode. Never guessed.
    #[error("O unreadable")]
    Unreadable,
}

struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    /// Next tag and value.
    fn next(&mut self) -> Result<(u8, &'a [u8]), CertError> {
        let (&tag, rest) = self
            .0
            .split_first()
            .ok_or(CertError::Malformed("truncated"))?;
        if tag & 0x1F == 0x1F {
            return Err(CertError::Malformed("high tag number"));
        }
        let (&first, mut rest) = rest
            .split_first()
            .ok_or(CertError::Malformed("truncated"))?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7F);
            if n == 0 || n > 4 {
                return Err(CertError::Malformed("bad length"));
            }
            let (bytes, after) = rest
                .split_at_checked(n)
                .ok_or(CertError::Malformed("truncated"))?;
            rest = after;
            bytes
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b))
        };
        let (value, after) = rest
            .split_at_checked(len)
            .ok_or(CertError::Malformed("length past the end"))?;
        self.0 = after;
        Ok((tag, value))
    }

    fn expect(&mut self, want: u8) -> Result<&'a [u8], CertError> {
        match self.next()? {
            (tag, value) if tag == want => Ok(value),
            _ => Err(CertError::Malformed("unexpected tag")),
        }
    }
}

/// The first subject O, `None` when the subject has none.
pub fn organization(der: &[u8]) -> Result<Option<String>, CertError> {
    let mut outer = Der(der);
    let cert = outer.expect(SEQUENCE)?;
    if !outer.is_empty() {
        return Err(CertError::Malformed("trailing bytes"));
    }
    let mut tbs = Der(Der(cert).expect(SEQUENCE)?);
    if tbs.peek() == Some(VERSION) {
        tbs.next()?;
    }
    // serial, signature algorithm, issuer, validity, then the subject.
    for _ in 0..4 {
        tbs.next()?;
    }
    let mut subject = Der(tbs.expect(SEQUENCE)?);
    while !subject.is_empty() {
        let mut rdn = Der(subject.expect(SET)?);
        while !rdn.is_empty() {
            let mut atv = Der(rdn.expect(SEQUENCE)?);
            if atv.expect(OID)? != ORGANIZATION {
                continue;
            }
            return match atv.next()? {
                (UTF8 | PRINTABLE | IA5, value) => std::str::from_utf8(value)
                    .map(|s| Some(s.to_owned()))
                    .map_err(|_| CertError::Unreadable),
                _ => Err(CertError::Unreadable),
            };
        }
    }
    Ok(None)
}
