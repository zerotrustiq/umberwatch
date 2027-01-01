use core_lib::signatures::Signatures;
use owner::cert::{CertError, organization};
use owner::{Cached, Ctx, resolve_all};

const SIFT_CERT: &[u8] = include_bytes!("../../../tests/fixtures/certs/sift_o.der");
const NO_O_CERT: &[u8] = include_bytes!("../../../tests/fixtures/certs/no_o.der");

fn ctx(sigs: &Signatures, offline: bool) -> Ctx<'_> {
    Ctx {
        sigs,
        app: "claude-desktop",
        offline,
    }
}

#[test]
fn cached_certificate_and_alias_offline_make_zero_lookups() {
    let sigs = Signatures::embedded().unwrap();
    let aliases = vec!["b-0.hexagon-cdn.com".to_owned()];
    let cached = Cached {
        cert: Some(SIFT_CERT),
        aliases: &aliases,
    };
    let r = resolve_all([("s-cdn.anthropic.com", cached)], &ctx(&sigs, true));
    assert!(r.lookups.is_empty());
    let o = &r.owners[0];
    assert_eq!(o.organization.as_deref(), Some("Sift Science, Inc."));
    assert_eq!(o.found_by, Some("cached certificate"));
    assert_eq!(o.aliases, aliases);
    assert_eq!(o.is_vendor, Some(false));
    assert!(!o.offline_unknown);
}

#[test]
fn offline_fallbacks_alias_then_unknown() {
    let sigs = Signatures::embedded().unwrap();
    let aliases = vec!["b-0.hexagon-cdn.com.".to_owned()];
    let hosts = [
        (
            "s-cdn.anthropic.com",
            Cached {
                cert: Some(NO_O_CERT),
                aliases: &aliases,
            },
        ),
        ("a.example", Cached::default()),
    ];
    let r = resolve_all(hosts, &ctx(&sigs, true));
    assert!(r.lookups.is_empty());
    assert_eq!(
        r.owners[0].organization.as_deref(),
        Some("Sift Science, Inc.")
    );
    assert_eq!(
        r.owners[0].found_by,
        Some("alias suffix in signatures.toml")
    );
    assert!(r.owners[1].offline_unknown && r.owners[1].is_vendor.is_none());
}

#[test]
fn der_reader_rejects_bad_input() {
    assert_eq!(organization(NO_O_CERT), Ok(None));
    let mut trailing = SIFT_CERT.to_vec();
    trailing.push(0);
    assert!(matches!(
        organization(&trailing),
        Err(CertError::Malformed(_))
    ));
    for cut in 0..SIFT_CERT.len() {
        assert!(organization(&SIFT_CERT[..cut]).is_err(), "{cut}");
    }
    // 4-byte length past the end, 5-byte length, empty long form, high tag number, value past the end.
    for bytes in [
        &[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x00][..],
        &[0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00],
        &[0x30, 0x80, 0x00],
        &[0x1F, 0x01, 0x00],
        &[0x30, 0x02, 0x30],
    ] {
        assert!(
            matches!(organization(bytes), Err(CertError::Malformed(_))),
            "{bytes:02x?}"
        );
    }
}

/// Live network; run by hand: `cargo nextest run -p umberwatch-owner --run-ignored only`.
#[test]
#[ignore = "live DNS and TLS"]
fn live_sift_host() {
    let sigs = Signatures::embedded().unwrap();
    let r = resolve_all(
        [("s-cdn.anthropic.com", Cached::default())],
        &ctx(&sigs, false),
    );
    println!("{:?}\n{:?}", r.owners, r.lookups);
    assert!(!r.lookups.is_empty());
}
