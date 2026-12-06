"""Tests for offline brand lookalike, homograph, and typosquatting detection."""

from phishlens.brands import (
    damerau_levenshtein,
    decode_idna_domain,
    detect_brand_in_display_name,
    detect_brand_lookalike,
    is_official_domain,
)


def test_official_domains_are_not_flagged() -> None:
    for domain in (
        "github.com",
        "notifications.github.com",
        "login.microsoftonline.com",
        "mail.google.com",
        "www.mercadopago.com.ar",
        "paypal.com",
    ):
        assert is_official_domain(domain)
        assert detect_brand_lookalike(domain) is None


def test_visual_confusable_and_leetspeak() -> None:
    match_ms = detect_brand_lookalike("rnicrosoft-alerts.xyz")
    assert match_ms is not None
    assert match_ms.brand == "Microsoft"

    match_pp = detect_brand_lookalike("paypa1.com")
    assert match_pp is not None
    assert match_pp.brand == "PayPal"
    assert "confusable" in match_pp.technique


def test_punycode_homograph_detection() -> None:
    decoded, is_puny = decode_idna_domain("xn--mercadopag-nvi.click")
    assert is_puny is True
    assert "mercadopag" in decoded

    match = detect_brand_lookalike("xn--mercadopag-nvi.click")
    assert match is not None
    assert match.brand == "Mercado Pago"
    assert "homograph" in match.technique


def test_combo_squatting_and_typosquatting() -> None:
    combo = detect_brand_lookalike("mercadopago-alerta.click")
    assert combo is not None
    assert combo.brand == "Mercado Pago"

    typo = detect_brand_lookalike("microsft.com")
    assert typo is not None
    assert typo.brand == "Microsoft"
    assert "typosquatting" in typo.technique


def test_damerau_levenshtein_transposition() -> None:
    assert damerau_levenshtein("paypal", "payapl") == 1
    assert damerau_levenshtein("github", "github") == 0


def test_brand_in_display_name() -> None:
    assert detect_brand_in_display_name("Microsoft Account Team") == "Microsoft"
    assert detect_brand_in_display_name("Mercado Pago Seguridad") == "Mercado Pago"
    assert detect_brand_in_display_name("Accounting Department") is None
