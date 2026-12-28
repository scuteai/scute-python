"""Pattern detectors for the content guard: credentials and personal data in
a piece of text, as spans. The TypeScript and Ruby SDKs carry the same rules;
the shared vectors in tests/fixtures/content-vectors.json keep the three
aligned.

Every pattern starts only where a token starts (the lookbehinds) or at a
literal, and has bounded repeats without nested quantifiers, so matching
stays linear on hostile input.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass

PII_KINDS: tuple[str, ...] = ("ssn", "card", "email", "phone", "iban", "ip", "dob")


@dataclass(frozen=True)
class Span:
    """One detection in a text: `kind` is "secret" or a PII kind, `sub` names the detector."""

    kind: str
    start: int
    end: int
    sub: str | None = None


Fit = Callable[[str], "bool | str"]


@dataclass(frozen=True)
class Rule:
    pattern: re.Pattern[str]
    sub: str | None = None
    #: The finding is capture group 1, which always ends the match.
    group: bool = False
    #: Keeps the match, or the leading part of it that this returns.
    fit: Fit | None = None


# ── Checks ──


def _luhn(digits: str) -> bool:
    total = 0
    for i, c in enumerate(reversed(digits)):
        d = int(c) * (2 if i % 2 else 1)
        total += d - 9 if d > 9 else d
    return total % 10 == 0


def _card(match: str) -> bool:
    digits = re.sub(r"\D", "", match)
    return 13 <= len(digits) <= 19 and _luhn(digits)


def entropy(value: str) -> float:
    """Shannon entropy, in bits per character."""
    n = len(value)
    if not n:
        return 0.0
    return -sum((c / n) * math.log2(c / n) for c in Counter(value).values())


_PLACEHOLDER = re.compile(
    r"(?:\$\{?[A-Za-z_][A-Za-z0-9_]{0,63}\}?|<[^<>]{1,64}>|\{\{?[^{}]{1,64}\}\}?|\[[^\[\]]{1,64}\]|%[sd]|x{3,}|\*{3,}|\.{3,}"
    r"|pass(?:word|wd|w0rd)?|pwd|secret|token|redacted|placeholder|null|none|nil|true|false|undefined"
    r"|(?:your|my|change|example|test|dummy|sample|fake)[A-Za-z0-9_-]{0,40})",
    re.IGNORECASE | re.ASCII)


def _not_placeholder(value: str) -> bool:
    return _PLACEHOLDER.fullmatch(value) is None


_DIGIT = re.compile(r"[0-9]")
_LOWER = re.compile(r"[a-z]")
_UPPER = re.compile(r"[A-Z]")
_SYMBOL = re.compile(r"[^A-Za-z0-9_-]")
_LETTER = re.compile(r"[A-Za-z]")


def looks_secret(value: str) -> bool:
    """A value after a label ("password=", "Bearer ") that reads as a credential,
    not a word, an identifier or a path: a digit and a letter, then either
    three character classes or a long single-case token, and enough entropy."""
    if len(value) < 8 or _PLACEHOLDER.fullmatch(value):
        return False
    if value[0] in "/~":
        return False
    digits = len(_DIGIT.findall(value))
    lower = len(_LOWER.findall(value))
    upper = len(_UPPER.findall(value))
    symbols = len(_SYMBOL.findall(value))
    if not digits or not (lower + upper):
        return False
    classes = sum(1 for n in (digits, lower, upper, symbols) if n)
    if classes < 3:
        token = len(value) >= 16 and digits >= 4 and lower + upper >= 4 and digits + lower + upper == len(value)
        if not token:
            return False
    return entropy(value) >= 3.0


def _mixed(value: str) -> bool:
    return bool(_DIGIT.search(value)) and bool(_LETTER.search(value))


def _has_digit(value: str) -> bool:
    return bool(_DIGIT.search(value))


# Country code and total length, from the IBAN registry.
_IBAN_LENGTHS = (
    "AD24AE23AL28AT20AZ28BA20BE16BG22BH22BR29BY28CH21CR22CY28CZ24DE22DK18DO28EE20EG29ES24FI18FO18FR27GB22GE22GI23GL18"
    "GR27GT28HR21HU28IE22IL23IQ23IS26IT27JO30KW30KZ20LB28LC32LI21LT20LU20LV21MC27MD24ME22MK19MR27MT31MU30NL18NO15PK24"
    "PL28PS29PT25QA29RO24RS22SA24SC31SE24SI19SK24SM27ST25SV28TL23TN24TR26UA29VA22VG24XK20")
_IBAN_LENGTH = {_IBAN_LENGTHS[i:i + 2]: int(_IBAN_LENGTHS[i + 2:i + 4]) for i in range(0, len(_IBAN_LENGTHS), 4)}


def iban_valid(compact: str) -> bool:
    """ISO 13616: the right length for the country, and mod 97 of the rearranged number is 1."""
    if len(compact) != _IBAN_LENGTH.get(compact[:2], 0):
        return False
    rem = 0
    for ch in compact[4:] + compact[:4]:
        code = ord(ch)
        n = code - 55 if code >= 65 else code - 48
        rem = (rem * 100 + n) % 97 if n > 9 else (rem * 10 + n) % 97
    return rem == 1


def _iban(match: str) -> bool | str:
    """The leading part of a candidate that is a valid IBAN (the pattern can run into the next word)."""
    candidate = match
    while True:
        if iban_valid(candidate.replace(" ", "")):
            return candidate
        cut = candidate.rfind(" ")
        if cut < 15:
            return False
        candidate = candidate[:cut]


def _ipv6(match: str) -> bool:
    """A full or "::"-compressed IPv6 address; hex-only words like "ab::cd" need a digit or a third colon."""
    groups = match.split(":")
    colons = len(groups) - 1
    if colons < 2 or colons > 7:
        return False
    if any(len(g) > 4 for g in groups):
        return False
    if match.find("::") != match.rfind("::") or ":::" in match:
        return False
    if "::" not in match:
        return colons == 7 and all(groups)
    if (match.startswith(":") and not match.startswith("::")) or (match.endswith(":") and not match.endswith("::")):
        return False
    return colons >= 3 or bool(_DIGIT.search(match))


# ── Rules ──

_B = r"(?<![A-Za-z0-9_-])"
_I = re.IGNORECASE | re.ASCII


def _rx(source: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(source, flags)


#: Credentials, most specific first: on overlap the earlier rule keeps the span.
SECRET_RULES: tuple[Rule, ...] = (
    Rule(_rx(r"(?<![A-Za-z0-9_.-])eyJ[A-Za-z0-9_-]{10,4096}\.eyJ[A-Za-z0-9_-]{10,8192}\.[A-Za-z0-9_-]{10,4096}"), "jwt"),
    Rule(_rx(_B + r"sk-ant-[A-Za-z0-9_-]{20,256}"), "anthropic_api_key"),
    Rule(_rx(_B + r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,256}"), "openai_api_key"),
    # A digit somewhere: hyphenated names ("sk-button-primary-large-rounded") are not keys.
    Rule(_rx(_B + r"sk-[A-Za-z0-9_-]{20,256}"), "sk_api_key", fit=_has_digit),
    Rule(_rx(_B + r"[sr]k_live_[A-Za-z0-9]{16,256}"), "stripe_key"),
    Rule(_rx(_B + r"whsec_[A-Za-z0-9]{24,256}"), "stripe_webhook_secret"),
    Rule(_rx(r"(?:AKIA|ASIA)[0-9A-Z]{16}[^A-Za-z0-9/+]{1,40}([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"), "aws_secret_key", group=True),
    Rule(_rx(r"""secret[_-]?access[_-]?key["']?[ \t]{0,3}(?::|=>?)[ \t]{0,3}["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])""", _I),
         "aws_secret_key", group=True),
    Rule(_rx(_B + r"(?:AKIA|ASIA)[0-9A-Z]{16}"), "aws_access_key"),
    Rule(_rx(_B + r"(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})"), "github_token"),
    Rule(_rx(_B + r"glpat-[A-Za-z0-9_-]{20,64}"), "gitlab_token"),
    Rule(_rx(_B + r"xox[abprs]-[A-Za-z0-9-]{10,255}"), "slack_token"),
    Rule(_rx(r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/-]{20,200}"), "slack_webhook"),
    Rule(_rx(_B + r"(?:sct|scak)_[A-Za-z0-9_-]{16,256}"), "scute_key"),
    Rule(_rx(_B + r"AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"), "google_api_key"),
    Rule(_rx(_B + r"GOCSPX-[A-Za-z0-9_-]{24,64}"), "google_oauth_secret"),
    Rule(_rx(r"(?:AccountKey|SharedAccessKey)=([A-Za-z0-9+/]{43,128}={0,2})"), "azure_access_key", group=True),
    Rule(_rx(r"(?<![A-Za-z0-9])sv=[0-9]{4}-[0-9]{2}-[0-9]{2}[A-Za-z0-9%&=:.+/_-]{0,400}?&sig=([A-Za-z0-9%+/_-]{43,100}={0,2})"),
         "azure_sas", group=True),
    Rule(_rx(r"[?&;]sig=([A-Za-z0-9%+/_-]{43,100}={0,2})(?=&[A-Za-z0-9%&=:.+/_-]{0,400}?sv=[0-9]{4}-[0-9]{2}-[0-9]{2})"),
         "azure_sas", group=True),
    Rule(_rx(_B + r"npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])"), "npm_token", fit=_mixed),
    Rule(_rx(_B + r"pypi-Ag[A-Za-z0-9_-]{60,512}"), "pypi_token"),
    Rule(_rx(_B + r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"), "sendgrid_key"),
    Rule(_rx(_B + r"SK[0-9a-f]{32}(?![A-Za-z0-9])"), "twilio_key"),
    Rule(_rx(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,20}://[^ \t\r\n:@/?#]{0,128}:([^ \t\r\n@/?#]{1,256})(?=@[A-Za-z0-9\[])"),
         "url_credentials", group=True, fit=_not_placeholder),
    Rule(_rx(_B + r"(?:bearer|basic)[ \t]{1,3}([A-Za-z0-9._~+/-]{16,4096}={0,2})(?![A-Za-z0-9._~+/=-])", _I),
         "authorization", group=True, fit=looks_secret),
    Rule(_rx(r"(?:passwd|password|passphrase|secret|api[_-]?key|(?:access|refresh|auth|bearer|session|id|api)[_-]?token"
             r"|(?<![A-Za-z0-9_-])token|access[_-]?key|private[_-]?key|secret[_-]?key)"
             r"""["']?[ \t]{0,3}(?::|=>?)[ \t]{0,3}["']?([A-Za-z0-9_+/=!@#%^*~-]{8,256})(?![^ \t\r\n"',;&)}\]])""", _I),
         "assignment", group=True, fit=looks_secret),
)

_DATE = (r"(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,2}[/.-][0-9]{1,2}[/.-](?:[0-9]{4}|[0-9]{2})"
         r"|[0-9]{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]{0,6} [0-9]{4}"
         r"|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]{0,6} [0-9]{1,2},? [0-9]{4})")

_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"

PII_RULES: dict[str, tuple[Rule, ...]] = {
    "ssn": (Rule(re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")),),
    "card": (Rule(re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?!\d)"), fit=_card),),
    "email": (Rule(re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}"
                              r"(?![A-Za-z0-9-])")),),
    "phone": (Rule(re.compile(r"(?<![\d+])(?:\+\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)")),),
    "iban": (Rule(_rx(r"(?<![A-Za-z0-9])[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){11,30}(?![A-Za-z0-9])"), fit=_iban),),
    "ip": (
        Rule(_rx(r"(?<![A-Za-z0-9.])" + _OCTET + r"(?:\." + _OCTET + r"){3}(?![0-9])(?!\.[0-9])")),
        Rule(_rx(r"(?<![A-Za-z0-9:.])[0-9A-Fa-f:]{2,39}(?![A-Za-z0-9:.])"), fit=_ipv6),
    ),
    # Only a date that follows a birth label: a bare date is not a date of birth.
    "dob": (
        Rule(_rx(r"""(?<![A-Za-z])(?:date[ _-]?of[ _-]?birth|birth[ _-]?date|birthday|dob|born(?: on)?)["']?[ \t]{0,3}[:=]?"""
                 r"""[ \t]{0,3}["']?(""" + _DATE + r")(?![0-9])", _I), group=True),
    ),
}

_PEM_HEADER = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----")
_PEM_FOOTER = re.compile(r"-----END [A-Z ]{0,40}PRIVATE KEY-----")
#: The longest key body redacted as one block; past this only the header line is.
PEM_MAX = 16384
_PEM_LABEL_NOISE = str.maketrans("", "", " \t\\")


def _pem_blocks(text: str) -> tuple[list[Span], int]:
    """Private key blocks, header through footer. Footers are searched once,
    left to right, so a text full of headers stays linear. A header with no
    footer in reach is reported alone (and as open_from, for streams)."""
    spans: list[Span] = []
    open_from = -1
    if "-----BEGIN " not in text:
        return spans, open_from
    footers = _PEM_FOOTER.finditer(text)
    footer = next(footers, None)
    last = 0
    for header in _PEM_HEADER.finditer(text):
        start, body_start = header.start(), header.end()
        if start < last:
            continue
        while footer is not None and footer.start() < body_start:
            footer = next(footers, None)
        before = text[max(0, start - 32):start].translate(_PEM_LABEL_NOISE)
        sub = "gcp_service_account_key" if before.endswith('"private_key":"') else "private_key"
        if footer is not None and footer.start() - body_start <= PEM_MAX:
            last = footer.end()
            spans.append(Span("secret", start, last, sub))
        else:
            if footer is None and open_from < 0:
                open_from = start
            last = body_start
            spans.append(Span("secret", start, body_start, sub))
    return spans, open_from


_Ranked = tuple[int, int, Span]  # start, rank, span


def _matches(text: str, rule: Rule, kind: str, rank: int, out: list[_Ranked]) -> None:
    for m in rule.pattern.finditer(text):
        value = m.group(1) if rule.group else m.group(0)
        # A group always ends its match, so its start follows from the end.
        start = m.end() - len(value)
        if rule.fit is not None:
            fitted = rule.fit(value)
            if fitted is False:
                continue
            if isinstance(fitted, str):
                value = fitted
        if not value:
            continue
        out.append((start, rank, Span(kind, start, start + len(value), rule.sub)))


def _sweep(found: list[_Ranked]) -> list[Span]:
    """Left to right; where two start together the lower rank wins, and anything overlapping a kept span is dropped."""
    found.sort(key=lambda f: (f[0], f[1]))
    kept: list[Span] = []
    end = 0
    for _, _, span in found:
        if span.start < end:
            continue
        kept.append(span)
        end = span.end
    return kept


def detect(text: str, *, secrets: bool = True, pii: Sequence[str] = ()) -> tuple[list[Span], int]:
    """Everything the configured detectors find in a text, left to right and
    without overlaps, and where an unfinished private key block starts (-1:
    none). Credentials win over personal data; among credentials the more
    specific rule wins, among PII kinds the one asked for first."""
    open_from = -1
    if not text:
        return [], open_from
    credentials: list[Span] = []
    if secrets:
        blocks, open_from = _pem_blocks(text)
        ranked: list[_Ranked] = [(s.start, 0, s) for s in blocks]
        for i, rule in enumerate(SECRET_RULES):
            _matches(text, rule, "secret", i + 1, ranked)
        credentials = _sweep(ranked)
    personal: list[_Ranked] = []
    for i, kind in enumerate(pii):
        for rule in PII_RULES[kind]:
            _matches(text, rule, kind, i, personal)

    spans = list(credentials)
    s = 0
    for span in _sweep(personal):
        while s < len(credentials) and credentials[s].end <= span.start:
            s += 1
        if s < len(credentials) and credentials[s].start < span.end:
            continue
        spans.append(span)
    spans.sort(key=lambda sp: sp.start)
    return spans, open_from


def placeholder(kind: str, sub: str | None, detailed: bool) -> str:
    """ "[secret removed]", or "[secret:aws_access_key removed]" when detailed."""
    return f"[{kind}:{sub} removed]" if detailed and sub else f"[{kind} removed]"


def redact(text: str, spans: Sequence[Span], detailed: bool = False) -> str:
    """The text with each span replaced by its placeholder. Spans are sorted and don't overlap."""
    if not spans:
        return text
    out: list[str] = []
    at = 0
    for span in spans:
        out.append(text[at:span.start])
        out.append(placeholder(span.kind, span.sub, detailed))
        at = span.end
    out.append(text[at:])
    return "".join(out)


def kind_key(kind: str, sub: str | None = None) -> str:
    """The key a finding is counted under: "ssn", "secret:aws_access_key"."""
    return f"{kind}:{sub}" if sub else kind
