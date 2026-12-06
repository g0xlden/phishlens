"""Offline brand lookalike, homograph, and typosquatting detection."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# Curated list of frequently impersonated global and LATAM brands:
# brand display name -> set of legitimate registered domains.
KNOWN_BRANDS: dict[str, set[str]] = {
    "Microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "outlook.com", "office.com"},
    "Google": {"google.com", "gmail.com", "accounts.google.com", "youtube.com"},
    "Apple": {"apple.com", "icloud.com"},
    "PayPal": {"paypal.com"},
    "Amazon": {"amazon.com", "amazon.com.ar", "amazon.es", "aws.amazon.com"},
    "Netflix": {"netflix.com"},
    "DHL": {"dhl.com"},
    "FedEx": {"fedex.com"},
    "DocuSign": {"docusign.com", "docusign.net"},
    "Mercado Libre": {"mercadolibre.com", "mercadolibre.com.ar", "mercadolivre.com.br"},
    "Mercado Pago": {"mercadopago.com", "mercadopago.com.ar", "mercadopago.com.br"},
    "Banco Galicia": {"bancogalicia.com.ar", "galicia.ar"},
    "Santander": {"santander.com", "santander.com.ar", "santander.es"},
    "BBVA": {"bbva.com", "bbva.com.ar", "bbva.es"},
    "Chase": {"chase.com"},
    "Bank of America": {"bankofamerica.com"},
    "LinkedIn": {"linkedin.com"},
    "Meta": {"facebook.com", "meta.com", "instagram.com", "whatsapp.com"},
    "GitHub": {"github.com", "githubusercontent.com"},
    "Dropbox": {"dropbox.com"},
    "Zoom": {"zoom.us", "zoom.com"},
    "Adobe": {"adobe.com"},
    "Slack": {"slack.com"},
    "Stripe": {"stripe.com"},
    "Cloudflare": {"cloudflare.com"},
    "Okta": {"okta.com"},
}

# Common Cyrillic / Greek / Latin Unicode confusables mapped to ASCII equivalents.
CONFUSABLE_MAP: dict[str, str] = {
    "\u0430": "a",  # Cyrillic a
    "\u0435": "e",  # Cyrillic e
    "\u043e": "o",  # Cyrillic o
    "\u0440": "p",  # Cyrillic r -> p
    "\u0441": "c",  # Cyrillic s -> c
    "\u0443": "y",  # Cyrillic u -> y
    "\u0445": "x",  # Cyrillic kh -> x
    "\u0456": "i",  # Cyrillic dotted i
    "\u0455": "s",  # Cyrillic dze
    "\u0458": "j",  # Cyrillic je
    "\u03b1": "a",  # Greek alpha
    "\u03bf": "o",  # Greek omicron
    "\u03c1": "p",  # Greek rho
    "\u03b5": "e",  # Greek epsilon
    "\u03b9": "i",  # Greek iota
    "\u0131": "i",  # Latin dotless i
}

LEET_TRANS = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "5": "s",
    "7": "t",
    "4": "a",
})

# Multi-part public suffixes commonly seen in brand domains.
MULTI_PART_TLDS = {
    "com.ar",
    "com.br",
    "com.mx",
    "com.co",
    "com.uy",
    "co.uk",
    "org.uk",
    "com.au",
    "co.jp",
    "com.es",
}


@dataclass(frozen=True)
class LookalikeMatch:
    domain: str
    brand: str
    official_domain: str
    technique: str
    decoded_domain: str


def decode_idna_domain(domain: str) -> tuple[str, bool]:
    """Decode punycode labels offline via stdlib idna codec."""
    clean = domain.strip().lower().rstrip(".")
    is_punycode = any(label.startswith("xn--") for label in clean.split("."))
    if not is_punycode:
        return clean, False
    try:
        decoded = clean.encode("ascii").decode("idna")
        return decoded, True
    except UnicodeError:
        return clean, True


def registrable_domain(domain: str) -> str:
    """Best-effort offline extraction of the registrable domain (eTLD+1)."""
    clean = domain.strip().lower().rstrip(".")
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def primary_label(domain: str) -> str:
    """Return the main SLD label of a registrable domain (e.g., 'paypal' from 'paypal.com')."""
    reg = registrable_domain(domain)
    return reg.split(".")[0] if reg else ""


def normalize_confusables(text: str) -> str:
    """Normalize Unicode confusables, diacritics, and common visual tricks."""
    lowered = text.lower()
    mapped = "".join(CONFUSABLE_MAP.get(ch, ch) for ch in lowered)
    # Strip diacritics via NFKD decomposition
    decomposed = unicodedata.normalize("NFKD", mapped)
    ascii_only = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    # Visual multi-char tricks
    ascii_only = ascii_only.replace("rn", "m").replace("vv", "w")
    return ascii_only


def normalize_leet(text: str) -> str:
    """Normalize leetspeak digit substitutions on top of confusable normalization."""
    return normalize_confusables(text).translate(LEET_TRANS)


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute Damerau-Levenshtein edit distance (supports adjacent transpositions)."""
    len_a, len_b = len(a), len(b)
    if a == b:
        return 0
    if len_a == 0:
        return len_b
    if len_b == 0:
        return len_a

    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j

    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,      # deletion
                dp[i][j - 1] + 1,      # insertion
                dp[i - 1][j - 1] + cost,  # substitution
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)  # transposition
    return dp[len_a][len_b]


def is_official_domain(domain: str, brand: str | None = None) -> bool:
    """Return True if domain is an exact match or subdomain of a known official brand domain."""
    clean = domain.strip().lower().rstrip(".")
    brand_sets = [KNOWN_BRANDS[brand]] if brand and brand in KNOWN_BRANDS else KNOWN_BRANDS.values()
    for official_set in brand_sets:
        for official in official_set:
            if clean == official or clean.endswith(f".{official}"):
                return True
    return False


def detect_brand_lookalike(domain: str) -> LookalikeMatch | None:
    """Check whether a domain impersonates any known brand via homograph, combo, or typosquatting."""
    clean = domain.strip().lower().rstrip(".")
    if not clean or "." not in clean:
        return None

    decoded, is_punycode = decode_idna_domain(clean)
    if is_official_domain(clean) or is_official_domain(decoded):
        return None

    reg_decoded = registrable_domain(decoded)
    sld_decoded = primary_label(reg_decoded)
    sld_conf = normalize_confusables(sld_decoded)
    sld_leet = normalize_leet(sld_decoded)
    full_conf = normalize_confusables(decoded)
    full_leet = normalize_leet(decoded)
    # Tokenize domain labels on dots and hyphens for combo-squatting detection
    tokens_conf = set(re.split(r"[.\-_]+", full_conf))
    tokens_leet = set(re.split(r"[.\-_]+", full_leet))

    for brand, official_domains in KNOWN_BRANDS.items():
        primary_official = sorted(official_domains)[0]
        brand_labels = {primary_label(d) for d in official_domains if len(primary_label(d)) >= 4}
        brand_slug = re.sub(r"[^a-z0-9]", "", brand.lower())
        if len(brand_slug) >= 4:
            brand_labels.add(brand_slug)

        for label in brand_labels:
            # 1. IDN / Unicode homograph attack
            if is_punycode and (sld_conf == label or label in tokens_conf or label in sld_conf):
                return LookalikeMatch(
                    domain=clean,
                    brand=brand,
                    official_domain=primary_official,
                    technique="IDN/punycode homograph",
                    decoded_domain=decoded,
                )

            # 2. Visual confusable / leetspeak substitution (e.g., rnicrosoft, paypa1, g00gle)
            if sld_decoded != label and (sld_conf == label or sld_leet == label):
                return LookalikeMatch(
                    domain=clean,
                    brand=brand,
                    official_domain=primary_official,
                    technique="visual confusable / leetspeak",
                    decoded_domain=decoded,
                )

            # 3. Combo-squatting / brand in subdomain or hyphenated domain
            # e.g., paypal-verify.com, microsoft.com.evil.net, mercadopago-alerta.click
            if len(label) >= 5 and (
                label in tokens_conf
                or label in tokens_leet
                or (label in sld_conf and sld_conf != label)
                or (label in sld_leet and sld_leet != label)
            ):
                return LookalikeMatch(
                    domain=clean,
                    brand=brand,
                    official_domain=primary_official,
                    technique="brand keyword impersonation",
                    decoded_domain=decoded,
                )

            # 4. Typosquatting via Damerau-Levenshtein edit distance on the main SLD label
            if len(label) >= 5 and abs(len(sld_conf) - len(label)) <= 2:
                dist = damerau_levenshtein(sld_conf, label)
                max_dist = 1 if len(label) <= 6 else 2
                if 1 <= dist <= max_dist:
                    return LookalikeMatch(
                        domain=clean,
                        brand=brand,
                        official_domain=primary_official,
                        technique=f"typosquatting (edit distance {dist})",
                        decoded_domain=decoded,
                    )

    return None


def detect_brand_in_display_name(display_name: str) -> str | None:
    """Return a known brand name if the sender display name explicitly references it."""
    if not display_name:
        return None
    norm = normalize_confusables(display_name)
    for brand in KNOWN_BRANDS:
        pattern = rf"\b{re.escape(brand.lower())}\b"
        if re.search(pattern, norm):
            return brand
    return None
