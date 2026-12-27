"""No way into the dashboard with a token that somebody can guess: not by the command, not by Python."""
import base64
import hashlib
import os
import random
import re
import secrets
import string
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from _sample_tokens import sample_token
from treatmind_security_engine.agent import sign_in, web_dashboard
from treatmind_security_engine.agent.runtime import SQLiteAssessmentRepository
from treatmind_security_engine.agent.sign_in import SignInGuard, new_token, validate_token
from treatmind_security_engine.agent.token_strength import _LETTERS, _PAIR_BITS, REQUIRED_BITS, strength
from treatmind_security_engine.agent.web_dashboard import create_dashboard_server

ROOT = Path(__file__).resolve().parents[1]
NAMED = "ThreatMind-Dashboard-Token-2026-12-24"  # the phrase from the review: an earlier rule accepted it
GUESSABLE = {
    "the reviewed phrase": [NAMED, NAMED.lower(), NAMED.upper(), NAMED.replace("-", "_"), NAMED.replace("-", ""), NAMED[::-1], "ThreatMind-Dashboard-Token-2027-01-31"],
    "long passphrases": [
        "correct horse battery staple extra", "CorrectHorseBatteryStapleExtraWords", "TheQuickBrownFoxJumpsOverTheLazyDog2026!",
        "to-be-or-not-to-be-that-is-the-question-whether-tis-nobler-in-the-mind-to-suffer", "MaryHadALittleLambItsFleeceWasWhite",
        "my-super-secret-dashboard-token-do-not-share", "MyDog8Is7Called6Rex5And4Eats3Meat2Now", "IloveMyCatFluffySheIsTheBestCatEver!",
        "InTheBeginningGodCreatedTheHeaven11", "FourScoreAndSevenYearsAgoOurFathers"],
    "other languages": [
        "mein-geheimes-passwort-fuer-das-dashboard-2026", "NiederbayerischeWeihnachtsmarkt2025!", "MiContrasenaSeguraParaElServidor2026",
        "motdepassetressecretpourmonserveur1234", "allahuakbar-bismillah-alhamdulillah-786"],
    "common passwords": [
        "passwordpasswordpassword12345678", "P4ssw0rd-P4ssw0rd-P4ssw0rd-2026-Xx", "Password1!Password2!Password3!Password4!", "Summer2026!Summer2026!Autumn2026!!",
        "letmein-letmein-letmein-letmein-please", "admin@company.example:Welcome2026!!!", "Tr0ub4dor&3Tr0ub4dor&3Tr0ub4dor&3Tr0", "S3cur1ty!sMyP4ss10n#2026#ThreatMind",
        "Th1s1sMyV3ryS3cur3P4ssw0rdF0rTh3S3rv3r", "drowssap-drowssap-nekot-draobhsad-xyz", "yM-gOd-Si-dRaOb-hSaD-nEkOt-sIhT-2026"],
    "names, places, teams": [
        "MohamedOsamaThreatMindDashboard2026", "ahmed-hassan-mahmoud-ibrahim-youssef-2025", "John.Smith.Birthday.24.12.1990.London",
        "CairoUniversityFacultyOfComputers2024", "Barcelona-Champions-League-Final-2015-Messi", "YouShallNotPassGandalfTheGrey2001LOTR"],
    "dates and numbers": [
        "2026-12-24-2026-12-25-2026-12-26-2027", "24.12.2026-25.12.2026-26.12.2026-1990", "19900101199001021990010319900104", "20261224T120000-20261225T120000-2026",
        "+201001234567-+201117654321-+2012345", "2468101214161820222426283032343638404"],
    "sequences and repetitions": [
        "a" * 40, "ab" * 16, "abc" * 12, "12345678" * 4, "change-me-" * 4, "0123456789abcdef0123456789abcdef", "abcdefghijklmnopqrstuvwxyz0123456789",
        "zyxwvutsrqponmlkjihgfedcba987654", "qwertyuiopasdfghjklzxcvbnm1234567890", "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8",
        "aB3" * 12, "aaaaaaaabbbbbbbbccccccccdddddddd11112222", "deadbeefdeadbeefdeadbeefcafebabe", "00000000-0000-0000-0000-000000000001", "9876543210987654321098765432109876"],
    "a short random part is not enough": ["password-" + "k7Qx2mVz9R" + "-dashboard-2026", "Tj4vQ9xL" * 5, "treatmind-dashboard-9f3a7c21e8b04d56"]}
ALL = [token for tokens in GUESSABLE.values() for token in tokens]


def characters(text, count):
    return lambda: "".join(secrets.choice(text) for _ in range(count))


def looks_like_a_uuid(digits):
    """In the usual order of the bytes, or in the one of Windows."""
    return (digits[12] in "12345678" or digits[14] in "12345678") and digits[16] in "89ab"


def hexadecimal_16():
    """16 random bytes. 3 in 16 have the form of some UUID; those have a test of their own."""
    while looks_like_a_uuid(digits := secrets.token_hex(16)):
        pass
    return digits


def in_groups(text, size, separator="-"):
    return separator.join(text[start:start + size] for start in range(0, len(text), size))


def fixed(size, label=0):
    """The same bytes in every run. They look random, so the assessment must count them fully."""
    return hashlib.shake_256(f"treatmind test bytes {label}".encode()).digest(size)


def url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def standard(raw):
    return base64.b64encode(raw).decode()


def base32(raw):
    return base64.b32encode(raw).decode()


def written_like_a_generated_one(body):
    return f"tmd1_{body}_{sign_in._check_characters(body)}"


RANDOM = {
    "secrets.token_urlsafe(32), as the README said before": lambda: secrets.token_urlsafe(32), "secrets.token_urlsafe(24)": lambda: secrets.token_urlsafe(24),
    "openssl rand -hex 16": lambda: hexadecimal_16(), "secrets.token_hex(32)": lambda: secrets.token_hex(32),
    "hexadecimal in groups": lambda: in_groups(hexadecimal_16(), 4), "a name and token_hex(16)": lambda: "treatmind-" + hexadecimal_16(),
    "capital hex": lambda: secrets.token_hex(24).upper(), "letters and digits": characters(string.ascii_letters + string.digits, 32),
    "openssl rand -base64 32": lambda: base64.b64encode(secrets.token_bytes(32)).decode(), "with a name in front": lambda: "treatmind_dashboard_" + secrets.token_urlsafe(24),
    "password manager": characters(string.ascii_letters + string.digits + "!#$%&*+-=?@^_", 40), "treatmind-web-dashboard --new-token": new_token}


# ---------------------------------------------------------------- the assessment
@pytest.mark.parametrize("token", ALL)
def test_guessable_tokens_are_refused(token):
    assert strength(token) < REQUIRED_BITS
    with pytest.raises(ValueError, match="too easy to guess") as caught:
        validate_token(token)
    assert token not in str(caught.value) and "--new-token" in str(caught.value)


@pytest.mark.parametrize("kind", RANDOM)
def test_strong_existing_tokens_are_still_accepted(kind, monkeypatch):
    """Always the same 150 tokens of each kind, so the result does not depend on chance. Up to 1 in 100 contain a pattern by chance, see SECURITY.md."""
    chooser = random.Random(kind)
    monkeypatch.setattr(secrets, "token_bytes", lambda size=32: chooser.randbytes(size or 32))
    monkeypatch.setattr(secrets, "choice", chooser.choice)
    tokens = [RANDOM[kind]() for _ in range(150)]
    assert len(set(tokens)) == 150 and sum(strength(token) < REQUIRED_BITS for token in tokens) <= 4


def test_written_text_is_refused_in_any_usual_spelling():
    """Fragments of this project's own documents, which the assessment was not adjusted to."""
    words = re.findall("[A-Za-z]{2,}", (ROOT / "README.md").read_text(encoding="utf-8"))
    chooser, accepted, count = random.Random(5), 0, 0
    spellings = (lambda part: "-".join(part).lower() + "-2026", lambda part: "".join(map(str.capitalize, part)) + "2026!", " ".join, lambda part: "".join(part).lower(),
                 lambda part: "_".join(part).lower().translate(str.maketrans("aeios", "43105")))
    for spelling in spellings:
        for _ in range(60):
            start, size = chooser.randrange(len(words) - 60), 3
            while len(spelling(words[start:start + size])) < 32:
                size += 1
            count, accepted = count + 1, accepted + (strength(spelling(words[start:start + size])[:256]) >= REQUIRED_BITS)
    assert count == 300 and accepted <= 3


def test_the_largest_random_part_counts_and_not_the_length():
    part = "9d1f0c7be25a83c6417fb08e6d3529ca"
    assert strength(part) == strength("password-" + part) == strength(part[:8] + "-" + part[8:16] + "-" + part[16:]) == 128
    assert strength("password-" + part[:16]) < 80 and strength("the same text again and again, " * 8) < 80


# ---------------------------------------------------------------- entropy, not length
UUID4 = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
UUID_SPELLINGS = {
    "usual": str, "capital": lambda text: text.upper(), "without hyphens": lambda text: text.replace("-", ""), "capital without hyphens": lambda text: text.replace("-", "").upper(),
    "other separators": lambda text: text.replace("-", "_"), "groups of 4": lambda text: in_groups(text.replace("-", ""), 4), "colons": lambda text: in_groups(text.replace("-", ""), 2, ":"),
    "urn": lambda text: "urn:uuid:" + text, "braces": lambda text: "{" + text + "}", "a name in front": lambda text: "treatmind-" + text, "a word behind": lambda text: text + "-dashboard",
    "a name in front, without hyphens": lambda text: "treatmind_" + text.replace("-", "")}


@pytest.mark.parametrize("spelling", UUID_SPELLINGS)
def test_a_random_uuid_has_122_random_bits_and_is_refused(spelling):
    """32 hexadecimal digits are 128 bits long, but the version takes 4 of them and the variant 2."""
    assert strength(UUID_SPELLINGS[spelling](UUID4)) == 122
    for token in (UUID_SPELLINGS[spelling](str(uuid.uuid4())) for _ in range(60)):
        assert strength(token) <= 122
        with pytest.raises(ValueError, match="too easy to guess: its largest random part has about [0-9]+ bits of entropy, and 128 are needed"):
            validate_token(token)


def test_the_fixed_fields_count_nothing_wherever_the_random_ones_are():
    """The same digits without the two fixed fields are worth exactly what they are long."""
    digits = UUID4.replace("-", "")
    assert strength(digits) == 122 and strength(digits[:12] + "0" + digits[13:]) == 128  # another version: not a UUID of this kind
    assert strength(digits[:16] + "7" + digits[17:]) == 128                             # another variant


@pytest.mark.parametrize("make, most", [
    (lambda: str(uuid.uuid1()), 14), (lambda: uuid.uuid1().hex, 14), (lambda: str(uuid.uuid5(uuid.NAMESPACE_DNS, secrets.token_hex(8))), 122),
    (lambda: "0193f8a2-7c3e-7" + secrets.token_hex(2)[:3] + "-b" + secrets.token_hex(2)[:3] + "-" + secrets.token_hex(6), 74)], ids=["time", "time, without hyphens", "from a name", "version 7"])
def test_other_uuids_are_worth_even_less(make, most):
    assert all(strength(make()) <= most for _ in range(40))


@pytest.mark.parametrize("encode", [base64.urlsafe_b64encode, base64.b32encode], ids=["base64", "base32"])
def test_a_random_uuid_as_encoded_bytes_is_refused_too(encode):
    values = [uuid.UUID(UUID4), *(uuid.UUID(bytes=fixed(16, number), version=4) for number in range(60))]
    assert max(strength("treatmind_" + encode(value.bytes).decode().rstrip("=")) for value in values) <= 122


def test_two_random_uuids_together_are_enough():
    assert strength(f"{UUID4}-{'0f8fad5b-d9cb-469f-a165-70867728950e'}") == 244


def test_16_random_bytes_that_look_like_a_uuid_get_the_lower_value():
    """Documented limit: nobody can tell them apart, so 3 in 16 tokens of ``openssl rand -hex 16`` are refused. Longer ones are not affected."""
    tokens = [fixed(16, f"form {number}").hex() for number in range(800)]
    alike = [token for token in tokens if looks_like_a_uuid(token)]
    assert 120 <= len(alike) <= 180 and max(map(strength, alike)) <= 122
    assert sum(strength(token) == 128 for token in tokens if token not in alike) >= 0.99 * (800 - len(alike))


# ---------------------------------------------------------------- what an encoding can hold is not what it holds
WRITTEN = {
    "base64url": url, "base64 with padding": standard, "hexadecimal": bytes.hex, "capital hexadecimal": lambda raw: raw.hex().upper(), "base32": base32,
    "a name in front": lambda raw: "treatmind_" + url(raw), "a name in front and behind": lambda raw: "treatmind:" + standard(raw) + "-dashboard", "short labels": lambda raw: "sk_live_" + url(raw) + "_v1",
    "hexadecimal with a name": lambda raw: "treatmind-" + raw.hex(), "hexadecimal in groups": lambda raw: in_groups(raw.hex(), 8)}


@pytest.mark.parametrize("way", WRITTEN)
def test_32_random_bytes_are_exactly_256_bits(way):
    """43 characters of base64 could hold 258 bits. The last one holds 4 bits of the content, not 6."""
    values = [strength(WRITTEN[way](fixed(32, number))) for number in range(100)]
    assert max(values) == 256 and values.count(256) >= 95  # never more. By chance, up to 1 in 100 contains a pattern and counts less


@pytest.mark.parametrize("make", [new_token, lambda: written_like_a_generated_one(url(fixed(32, 5))), lambda: "my-" + written_like_a_generated_one(url(fixed(32, 5))) + "-key"],
                         ids=["the command", "by hand", "with labels"])
def test_the_beginning_and_the_check_characters_of_a_generated_token_add_nothing(make):
    values = sorted(strength(make()) for _ in range(25))
    assert values[-1] == values[12] == 256


@pytest.mark.parametrize("digit", "0123456789abcdef")
def test_check_characters_never_add_entropy_right_or_wrong(digit):
    body = url(fixed(32, 5))
    assert strength(f"tmd1_{body}_{digit * 8}") == strength(f"tmd1_{body}_{hashlib.sha256(digit.encode()).hexdigest()[:8]}") == strength(body) == 256


BOUNDARY = [  # (name, token, entropy, accepted)
    ("124, 31 hexadecimal digits", "treatmind-" + "9d1f0c7be25a83c6417fb08e6d3529c", 124, False), ("128, 32 hexadecimal digits", "treatmind-" + "9d1f0c7be25a83c6417fb08e6d3529ca", 128, True),
    ("132, 33 hexadecimal digits", "treatmind-" + "9d1f0c7be25a83c6417fb08e6d3529ca7", 132, True), ("120, 15 bytes", "treatmind-dashboard_" + url(fixed(15, 3)), 120, False),
    ("128, 16 bytes", "treatmind_" + url(fixed(16, 4)), 128, True), ("136, 17 bytes", "treatmind_" + url(fixed(17, 3)), 136, True),
    ("120, 15 bytes in base32", "treatmind:" + base32(fixed(15, 3)), 120, False), ("128, 16 bytes in base32", "treatmind:" + base32(fixed(16, 4)), 128, True),
    ("126, 38 digits", "93850271640385927160482739501628473905", 126, False), ("130, 39 digits", "938502716403859271604827395016284739056", 130, True),
    ("122, random UUID", UUID4, 122, False)]


@pytest.mark.parametrize("token, bits, accepted", [item[1:] for item in BOUNDARY], ids=[item[0] for item in BOUNDARY])
def test_the_limit_is_exactly_128_bits(token, bits, accepted):
    assert len(token) >= 32 and bits - 3 <= int(strength(token)) <= bits and (strength(token) >= REQUIRED_BITS) is accepted
    if accepted:
        assert validate_token(token) == token
    else:
        with pytest.raises(ValueError, match="too easy to guess"):
            validate_token(token)


PREDICTABLE = {
    "0 to 31": bytes(range(32)), "31 to 0": bytes(range(31, -1, -1)), "steps of 7": bytes(item * 7 % 256 for item in range(32)), "squares": bytes(item * item % 256 for item in range(32)),
    "zeros": bytes(32), "one value": b"\xc2" * 32, "one number": (1234567890123).to_bytes(32, "big"), "counter of 2 bytes": b"".join(item.to_bytes(2, "big") for item in range(1000, 1016)),
    "counter of 4 bytes": b"".join(item.to_bytes(4, "little") for item in range(99, 107)), "repeated": fixed(6) * 6, "few values": bytes((84, 1, 0, 255)[item % 4] for item in fixed(32)),
    "a sentence": b"ThreatMind dashboard token 2026!", "a line": b"my secret dashboard password is\n", "the reviewed phrase": NAMED.encode(), "Arabic": "لوحة تحكم آمنة للمشروع ٢٠٢٦".encode(),
    "two bytes for each letter": "ThreatMind token".encode("utf-16-le"), "a sentence in base64": standard(b"ThreatMind dashboard token 2026!").encode(), "a name and 8 random bytes": b"ThreatMind dashboard key" + fixed(8)}


@pytest.mark.parametrize("way", [*WRITTEN, "like a generated token"])
@pytest.mark.parametrize("content", PREDICTABLE)
def test_predictable_content_stays_predictable_in_every_encoding(content, way):
    raw = PREDICTABLE[content]
    token = written_like_a_generated_one(url(raw[:32].ljust(32, b"."))) if way == "like a generated token" else WRITTEN[way](raw)
    assert strength(token) < REQUIRED_BITS
    with pytest.raises(ValueError, match="too easy to guess"):
        validate_token(token)


def test_a_random_token_in_another_encoding_keeps_its_entropy():
    """``openssl rand -hex 16 | base64`` is 44 characters long, and still 128 bits."""
    digits = "9d1f0c7be25a83c6417fb08e6d3529ca"
    assert strength(digits) == strength(standard(digits.encode())) == strength(standard(digits.encode() + b"\n")) == 128
    assert strength(standard(digits[:-1].encode())) == 124


def base58(raw):
    number, text = int.from_bytes(raw, "big"), ""
    while number:
        number, rest = divmod(number, 58)
        text = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[rest] + text
    return text


def alternating(text):
    return "".join(item.upper() if index % 3 else item.lower() for index, item in enumerate(text))


CROCKFORD = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "0123456789ABCDEFGHJKMNPQRSTVWXYZ")
BASE32HEX = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "0123456789ABCDEFGHIJKLMNOPQRSTUV")
WRITTEN_LESS_OFTEN = {
    "base32 small": lambda raw: base32(raw).lower(), "base32 in both cases": lambda raw: alternating(base32(raw)), "base32hex": lambda raw: base32(raw).translate(BASE32HEX),
    "Crockford": lambda raw: base32(raw).rstrip("=").translate(CROCKFORD), "base58": base58, "base85": lambda raw: base64.b85encode(raw).decode(),
    "a name and base85": lambda raw: "treatmind:" + base64.b85encode(raw).decode(), "Ascii85": lambda raw: base64.a85encode(raw).decode(),
    "one decimal number": lambda raw: str(int.from_bytes(raw, "big")), "base64 backwards": lambda raw: standard(raw)[::-1], "hexadecimal backwards": lambda raw: raw.hex()[::-1]}


@pytest.mark.parametrize("way", WRITTEN_LESS_OFTEN)
@pytest.mark.parametrize("content", PREDICTABLE)
def test_predictable_content_is_found_in_less_usual_encodings_too(content, way):
    token = WRITTEN_LESS_OFTEN[way](PREDICTABLE[content])
    assert strength(token) < REQUIRED_BITS
    with pytest.raises(ValueError):  # a few are shorter than 32 characters, because a number has no zeros in front
        validate_token(token)


def test_what_the_assessment_cannot_know_is_documented_and_still_true():
    """These weak tokens are accepted. If that ever changes, SECURITY.md must change too."""
    alphabet, number, base62 = string.digits + string.ascii_letters, uuid.UUID(UUID4).int, ""
    while number:
        number, rest = divmod(number, 62)
        base62 = alphabet[rest] + base62
    for token in (hashlib.sha256(b"password").hexdigest(), "treatmind-" + hashlib.md5(b"admin", usedforsecurity=False).hexdigest(), random.Random(1).randbytes(32).hex(),
                  "treatmind-" + base62, "treatmind-" + UUID4.replace("-", "")[::-1], "xq" + base32(uuid.UUID(UUID4).bytes).lower().rstrip("=") + "xq7k"):
        assert strength(token) >= REQUIRED_BITS
    assert "It can never show that a token was chosen at random." in (ROOT / "SECURITY.md").read_text(encoding="utf-8")


# ---------------------------------------------------------------- the same UUID in every spelling
REVIEWED_UUID = "treatmind_qcmvk2lx2ja3nl2pib6vfxan44"  # the token from the review of version 4: a random UUID in small base32
UUID_WRITTEN = {
    "standard": lambda raw: str(uuid.UUID(bytes=raw)), "standard, capital": lambda raw: str(uuid.UUID(bytes=raw)).upper(), "standard, both cases": lambda raw: alternating(str(uuid.UUID(bytes=raw))),
    "hexadecimal": bytes.hex, "hexadecimal, both cases": lambda raw: alternating(raw.hex()), "base32 capital, padded": base32, "base32 capital": lambda raw: base32(raw).rstrip("="),
    "base32 small, padded": lambda raw: base32(raw).lower(), "base32 small": lambda raw: base32(raw).lower().rstrip("="), "base32 both cases, padded": lambda raw: alternating(base32(raw)),
    "base32 both cases": lambda raw: alternating(base32(raw).rstrip("=")), "base32 with a capital first": lambda raw: base32(raw).rstrip("=").capitalize(), "base32 with too much padding": lambda raw: base32(raw) + "====",
    "base32 capital, in groups": lambda raw: in_groups(base32(raw).rstrip("="), 4), "base32 small, in groups": lambda raw: in_groups(base32(raw).lower().rstrip("="), 5),
    "base32hex": lambda raw: base32(raw).rstrip("=").translate(BASE32HEX), "Crockford small": lambda raw: base32(raw).rstrip("=").translate(CROCKFORD).lower(),
    "base64, padded": standard, "base64": lambda raw: standard(raw).rstrip("="), "base64url, padded": lambda raw: base64.urlsafe_b64encode(raw).decode(), "base64url": url,
    "base64 as Windows stores it": lambda raw: standard(uuid.UUID(bytes=raw).bytes_le), "hexadecimal as Windows stores it": lambda raw: uuid.UUID(bytes=raw).bytes_le.hex(),
    "base32 as Windows stores it": lambda raw: base32(uuid.UUID(bytes=raw).bytes_le).lower(), "slashes between the groups": lambda raw: str(uuid.UUID(bytes=raw)).replace("-", "/"),
    "base58": base58, "one decimal number": lambda raw: str(int.from_bytes(raw, "big")),
    "base85": lambda raw: base64.b85encode(raw).decode(), "the text in base64": lambda raw: standard(str(uuid.UUID(bytes=raw)).encode()), "the text in small base32": lambda raw: base32(raw.hex().encode()).lower()}
UUID_WRAPPED = {"alone": "{}", "a name in front": "treatmind_{}", "a name in front and behind": "treatmind-{}-dashboard", "short labels": "sk_live_{}_v1", "points": "app.{}.prod", "braces": "{{{}}}", "brackets and a name": "treatmind('{}')", "no separator": "treatmind{}"}


def random_uuids(count, seed=2026):
    """Always the same ones. Only tests may do this: the program itself never uses a generator with a known start."""
    chooser = random.Random(seed)
    return [uuid.UUID(int=chooser.getrandbits(128), version=4).bytes for _ in range(count)]


def assert_refused(token):
    assert strength(token) <= 122
    with pytest.raises(ValueError, match="too easy to guess" if 32 <= len(token) <= 256 else "must be configured as 32-256"):
        validate_token(token)


@pytest.mark.parametrize("wrapped", UUID_WRAPPED)
@pytest.mark.parametrize("written", UUID_WRITTEN)
def test_no_spelling_of_a_random_uuid_has_more_than_122_bits(written, wrapped):
    for raw in [uuid.UUID(UUID4).bytes, *random_uuids(5)]:
        assert_refused(UUID_WRAPPED[wrapped].format(UUID_WRITTEN[written](raw)))


UUID_BESIDE = ["treatmind_{}_20261224", "{}-2026-12-24", "{}_12345", "v2:{}:98765", "ahmed.{}.cairo.eg", "{}@example.com", "user1234_{}", "{}-prod-eu-west-1", "2026/12/24 {} 10:15:30",
               "{}#1", "id={}&user=ahmed", "https://host.example/{}?a=1", "{}\\n"]


@pytest.mark.parametrize("beside", UUID_BESIDE)
def test_a_date_a_number_or_an_address_does_not_lift_a_uuid_over_the_limit(beside):
    """Found while version 5 was reviewed: an identifier and a few characters more is no strong token."""
    for written in UUID_WRITTEN:
        for raw in random_uuids(2, seed=7):
            assert_refused(beside.format(UUID_WRITTEN[written](raw)))


def test_a_uuid_with_a_few_unknown_characters_beside_it_is_refused_but_not_everything_that_contains_one():
    for written in ("standard", "hexadecimal", "base32 small", "base32 capital", "base64url", "base58"):
        text = UUID_WRITTEN[written](uuid.UUID(UUID4).bytes)
        assert_refused(f"treatmind_{text}_x7Kq9")
        assert strength(f"{text}_{url(fixed(32, 9))}") >= 250  # the rest is strong on its own


def test_what_stands_beside_a_uuid_decides_as_the_documentation_says():
    """The table "When is a UUID or an ULID recognized?" in SECURITY.md: always with a sign or a known word, not reliably with unknown letters attached."""
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "**Unknown letters or digits directly attached, without a sign**" in text and "It is no proof that a token contains none." in text
    raws, written = random_uuids(12, seed=3), ("standard", "hexadecimal", "base32 small", "base64url")
    for form in ("{}", "my_{}", "acme-{}", "{}_20261224", 'key="{}"', "Kq7xZ2pW9_{}", "treatmind{}", "dashboard{}"):
        for name in written:
            assert all(strength(form.format(UUID_WRITTEN[name](raw))) <= 122 for raw in raws), (form, name)
    for form in ("acme{}", "ab7{}"):  # if these are ever recognized reliably, the documentation must change
        assert any(strength(form.format(UUID_WRITTEN[name](raw))) >= REQUIRED_BITS for name in written for raw in raws)


def test_the_token_of_the_review_of_version_4_is_a_uuid_and_refused():
    raw = base64.b32decode(REVIEWED_UUID.removeprefix("treatmind_").upper() + "======")
    assert uuid.UUID(bytes=raw).version == 4 and REVIEWED_UUID == "treatmind_" + UUID_WRITTEN["base32 small"](raw)
    assert_refused(REVIEWED_UUID)


@pytest.mark.parametrize("change", [str.upper, str.lower, alternating], ids=["capital", "small", "both cases"])
def test_1000_random_uuids_in_base32(change):
    for number, raw in enumerate(random_uuids(1000)):
        text = change(base32(raw) if number % 2 else base32(raw).rstrip("="))
        assert_refused(("treatmind_{}", "treatmind-{}-key", "{}-dashboard", "my_{}_v1")[number % 4].format(text))


def test_a_uuid_inside_the_form_of_a_generated_token_is_still_a_uuid():
    for raw in random_uuids(60):
        for body in (UUID_WRITTEN["base32 small"](raw) + "-dashboard-token_", "treatmind-dashboard__" + url(raw)):
            assert len(body) == 43
            assert_refused(written_like_a_generated_one(body))


def test_the_version_and_the_variant_decide_and_not_the_length():
    """Other values in the fixed fields are no UUID. They are worth what 16 random bytes are worth: this is no general mistrust of base32."""
    raw = bytearray(fixed(16))
    raw[6], raw[7], raw[8] = 0x45, 0x0D, 0x94  # version 4. Byte 7 has the version in the order of Windows, where 0 means none
    for place, value, most in ((6, 0x05, 128), (8, 0x14, 128), (6, 0x45, 122), (8, 0x94, 122)):
        changed = bytearray(raw)
        changed[place] = value
        for change in (str.upper, str.lower):
            assert (strength("treatmind_" + change(base32(bytes(changed)))) >= REQUIRED_BITS) is (most == 128)


def test_an_ulid_has_80_random_bits():
    """48 of its 128 bits are the time."""
    text = "01JFYZ8Q4V" + "7M3KX9RT2WBN5HCD"
    for token in ("treatmind_" + text, "treatmind_" + text.lower()):
        assert strength(token) <= 80 and pytest.raises(ValueError, validate_token, token)


# ---------------------------------------------------------------- every version, every time
def uuid_with(version, number, time=None):
    """A UUID from the 128 bits of ``number``. ``time``: milliseconds since 1970 (version 7) or steps of 100 ns since 1582 (1, 2 and 6)."""
    if version == 7 and time is not None:
        number = time << 80 | number & (1 << 80) - 1
    elif version == 6 and time is not None:
        number = time >> 12 << 80 | (time & 0xFFF) << 64 | number & (1 << 64) - 1
    elif time is not None:
        number = (time & 0xFFFFFFFF) << 96 | (time >> 32 & 0xFFFF) << 80 | time >> 48 << 64 | number & (1 << 64) - 1
    return uuid.UUID(int=number & ~(0xF << 76) & ~(3 << 62) | version << 76 | 2 << 62)


RANDOM_BITS = {1: 14, 2: 6, 3: 122, 4: 122, 5: 122, 6: 14, 7: 74, 8: 122}  # at most. Everything else in a UUID is fixed, a time or a network card
UNIX_TIMES = {"1970, the first": 0, "1970": 86_400_000, "1994": 757_382_400_000, "1994, the last": 788_918_399_999, "1995, the first": 788_918_400_000, "2049, the last": 2_524_607_999_999,
              "2050, the first": 2_524_608_000_000, "2050": 2_530_000_000_000, "10889, nearly the last": 2 ** 48 - 2, "10889, the last": 2 ** 48 - 1}
SINCE_1582 = {"1582, the first": 0, "1970": 122_192_928_000_000_000, "1994": 129_700_000_000_000_000, "just before 1995": 130_015_999_999_999_999, "1995": 130_016_000_000_000_000, "2026": 140_000_000_000_000_000,
              "2049": 147_372_999_999_999_999, "2050": 147_373_000_000_000_000, "5236, the last": 2 ** 60 - 1}
UUID_FORMS = {
    "in groups": str, "without groups": lambda value: value.hex, "without groups, capital": lambda value: value.hex.upper(), "other groups": lambda value: in_groups(value.hex, 4), "other groups with a name": lambda value: "treatmind-" + in_groups(value.hex, 4),
    "without groups, order of Windows": lambda value: "treatmind_" + value.bytes_le.hex(), "base64, order of Windows": lambda value: "treatmind:" + standard(value.bytes_le), "slashes": lambda value: str(value).replace("-", "/"),
    "groups with a name": "treatmind_{}".format, "a name in front": lambda value: "treatmind_" + value.hex, "a name behind": lambda value: value.hex + "-dashboard", "a date behind": lambda value: value.hex + "_20261224",
    "base32 capital": lambda value: "treatmind_" + base32(value.bytes), "base32 small": lambda value: "treatmind_" + base32(value.bytes).lower().rstrip("="), "base32 both cases": lambda value: "treatmind_" + alternating(base32(value.bytes)),
    "base32 with a name behind": lambda value: base32(value.bytes).lower().rstrip("=") + "-dashboard", "base64": lambda value: "treatmind:" + standard(value.bytes), "base64url": lambda value: "treatmind_" + url(value.bytes),
    "base64url with a name behind": lambda value: url(value.bytes) + "-dashboard", "base58": lambda value: "treatmind_" + base58(value.bytes), "base85": lambda value: "treatmind:" + base64.b85encode(value.bytes).decode(),
    "one decimal number": lambda value: "treatmind:" + str(value.int)}


def assert_worth_at_most(token, bits):
    assert strength(token) <= bits, token
    with pytest.raises(ValueError):
        validate_token(token)


@pytest.mark.parametrize("token", ["treatmind_00b7af3373ff700499be7192dc03da85", "treatmind_024bce5cf0007e1c9fc585dc7b05d68c"], ids=["1994", "2050"])
def test_the_tokens_of_the_review_of_version_5_have_at_most_74_random_bits(token):
    """The second one can also be read as version 1 in the order of Windows, so only 14 bits count: the lowest reading."""
    assert uuid.UUID(token[-32:]).version == 7 and strength(token) == (14 if "024bce5c" in token else 74)
    for use in (validate_token, SignInGuard):
        with pytest.raises(ValueError, match="too easy to guess"):
            use(token)


@pytest.mark.parametrize("form", UUID_FORMS)
@pytest.mark.parametrize("moment", UNIX_TIMES)
def test_uuid_version_7_has_74_random_bits_at_any_time(moment, form):
    for number in range(2):
        assert_worth_at_most(UUID_FORMS[form](uuid_with(7, int.from_bytes(fixed(16, f"7 {moment} {number}"), "big"), UNIX_TIMES[moment])), 74)


@pytest.mark.parametrize("version", [1, 2, 6])
@pytest.mark.parametrize("moment", SINCE_1582)
def test_uuids_with_a_time_and_a_network_card_at_any_time(moment, version):
    """Only the clock sequence can be random: 14 bits, and 6 in version 2."""
    for number, form in enumerate(UUID_FORMS):
        assert_worth_at_most(UUID_FORMS[form](uuid_with(version, int.from_bytes(fixed(16, f"{version} {moment} {number}"), "big"), SINCE_1582[moment])), RANDOM_BITS[version])


@pytest.mark.parametrize("version", RANDOM_BITS)
def test_all_versions_count_the_same_with_and_without_groups(version):
    for number in range(40):
        value = uuid_with(version, int.from_bytes(fixed(16, f"all {version} {number}"), "big"))
        assert value.version == version and strength(str(value)) == strength(value.hex) == strength("treatmind_" + value.hex) <= RANDOM_BITS[version]
        for form in UUID_FORMS if number < 6 else ():
            assert_worth_at_most(UUID_FORMS[form](value), RANDOM_BITS[version])


@pytest.mark.parametrize("version", [1, 2, 6])
def test_two_uuids_with_a_time_together_are_not_enough(version):
    """Two times 14 or 6 random bits. Two of version 4 or 7 are enough, because they have 244 and 148."""
    for number in range(12):
        one, two = (uuid_with(version, int.from_bytes(fixed(16, f"pair {version} {number} {half}"), "big")) for half in "ab")
        for text in (one.hex + two.hex, f"{one.hex}_{two.hex}", f"{one}-{two}", standard(one.bytes + two.bytes), base32(one.bytes + two.bytes).lower()):
            assert_worth_at_most(text, 2 * RANDOM_BITS[version])


@pytest.mark.parametrize("text", ["ffffffff-ffff-ffff-ffff-ffffffffffff", "treatmind_" + "f" * 32, "treatmind_" + "0" * 32, "00000000-0000-0000-0000-000000000000"])
def test_the_uuids_with_only_ones_or_zeros_are_worth_nothing(text):
    assert_worth_at_most(text, 0)


def test_10000_uuids_of_version_7_over_the_whole_range_of_the_time():
    """The seed is fixed. The time has 48 bits; a part of the values has a small one, because evenly chosen ones hardly ever are before the year 2100."""
    chooser, forms = random.Random(7), list(UUID_FORMS)
    for number in range(10_000):
        moment = chooser.getrandbits(48) if number % 3 else chooser.randrange(5_000_000_000_000)  # the second: 1970 to 2128
        value = uuid_with(7, chooser.getrandbits(128), moment)
        assert_worth_at_most(UUID_FORMS[forms[number % len(forms)]](value), 74)


@pytest.mark.parametrize("beside", UUID_BESIDE)
def test_a_date_or_an_address_beside_any_version_counts_nothing(beside):
    for version, most in RANDOM_BITS.items():
        for number, form in enumerate(("in groups", "without groups")):
            value = uuid_with(version, int.from_bytes(fixed(16, f"{beside} {version} {number}"), "big"))
            for text in (UUID_FORMS[form](value), base32(value.bytes).lower().rstrip("="), url(value.bytes)):
                assert_worth_at_most(beside.format(text), most)


@pytest.mark.parametrize("moment", UNIX_TIMES)
def test_an_ulid_has_80_random_bits_at_any_time(moment):
    for number in range(6):
        value, text = UNIX_TIMES[moment] << 80 | int.from_bytes(fixed(10, f"ulid {moment} {number}"), "big"), ""
        for _ in range(26):
            value, rest = divmod(value, 32)
            text = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"[rest] + text
        for token in (f"treatmind_{text}", f"treatmind_{text.lower()}", f"{text}-dashboard"):
            assert_worth_at_most(token, 80)


def test_longer_hexadecimal_tokens_are_not_taken_for_a_uuid():
    """In both, 32 digits in the middle have the form of a UUID, but the groups go on."""
    for token, bits in (("2bea-5353-d27e-1377-2f67-be11-f571-1142-8c50-548d", 160), ("ad02-677c-dfd0-0902-362f-553e-a4ec-8ef1-e576-c11e-32ee-3554", 192)):
        assert strength(token) == strength(token.replace("-", "")) == bits
    digits = "09d1f0c7be25083c6417fb08e6d3529c"  # 26 digits from the middle are valid Crockford base32, like an ULID
    assert {strength(in_groups(digits, size, ":")) for size in (2, 4, 8)} == {128}


# ---------------------------------------------------------------- base85 without capital letters
WORDS_OF_FOUR = ("pass word root user test year zone wifi type table text time true view wait week with work your page part path play post pull push quit read real role rule safe same save self send ship "
                 "show side sign site size some sort stop take talk task team tell then they this tool town tree turn unit upon used very want warm wash water well went were west what when whom wide wife "
                 "wild will wind wine wing wise wish wood yard").split()
WITHOUT_CAPITALS = {"base85": base64.b85encode, "Ascii85": base64.a85encode}


@pytest.mark.parametrize("name", WITHOUT_CAPITALS)
def test_text_in_base85_without_capital_letters_is_found(name):
    """Four characters of text are five of base85. Some words come out without a capital letter, so a whole token can."""
    encode, chooser = WITHOUT_CAPITALS[name], random.Random(85)
    words = [(form(word) + end)[:4].encode() for word in WORDS_OF_FOUR for form in (str, str.upper, str.title) for end in " -_"]
    words += [(word[:3] + end).encode() for word in WORDS_OF_FOUR for end in " -_.,!2"]  # shortened, with a sign behind it
    words += [f"{number:04}".encode() for number in range(1950, 2050)]
    usable = [word for word in dict.fromkeys(words) if len(word) == 4 and not re.search("[A-Z]", encode(word).decode())]
    assert len(usable) >= 12
    for _ in range(60):
        text = b"".join(chooser.sample(usable, 8))
        token = encode(text).decode()
        assert len(token) == 40 and not re.search("[A-Z]", token)
        for form in ("{}", "treatmind:{}", "{}-dashboard"):
            assert_worth_at_most(form.format(token), 100)


@pytest.mark.parametrize("name", WITHOUT_CAPITALS)
def test_bytes_in_base85_without_capital_letters_are_found(name):
    """Counters in steps of 4 bytes, chosen so that no capital letter appears."""
    encode, chooser, found = WITHOUT_CAPITALS[name], random.Random(58), 0
    while found < 25:
        start, step = chooser.getrandbits(32), chooser.randrange(1, 60)
        raw = b"".join(((start + step * number) % 2 ** 32).to_bytes(4, "big") for number in range(8))
        token = encode(raw).decode()
        if len(token) == 40 and re.search("[a-z]", token) and not re.search("[A-Z]", token):
            found += 1
            assert_worth_at_most(token, 100)


@pytest.mark.parametrize("name", WITHOUT_CAPITALS)
def test_a_uuid_in_base85_without_capital_letters_is_found(name):
    encode, found = WITHOUT_CAPITALS[name], 0
    for raw in random_uuids(12_000, seed=85):
        token = encode(raw).decode()
        if not re.search("[A-Z]", token):
            found += 1
            assert_worth_at_most("treatmind:" + token, 122)
    assert found >= 3


# ---------------------------------------------------------------- more than one encoding fits
@pytest.mark.parametrize("change", [str.upper, str.lower, alternating], ids=["capital", "small", "both cases"])
def test_the_case_of_base32_adds_nothing_and_takes_nothing(change):
    """5 bits for each character, whatever its case. Strong content stays strong."""
    for size, needed in ((15, False), (20, True), (32, True)):
        values = [strength("treatmind:" + change(base32(fixed(size, number)))) for number in range(60)]
        assert max(values) == 8 * size and values.count(8 * size) >= 55  # never more
        accepted = sum(value >= REQUIRED_BITS for value in values)
        assert accepted >= 58 if needed else accepted == 0  # a strong one can contain a pattern by chance, about 1 in 300


def test_the_lowest_reading_counts():
    """24 letters in both cases are 15 bytes in base32 or 18 bytes in base64. Nobody can tell, so 120 bits count and not 144."""
    text = alternating(base32(fixed(15, 1)))
    assert len(text) == len(standard(base64.b64decode(text))) == 24 and strength("treatmind:" + text) == 120


# ---------------------------------------------------------------- damaged and unusual input
STRONG = url(fixed(32, 1))
BROKEN = {
    "empty": "", "one character": "a", "only padding": "=" * 40, "only separators": "-_.: " * 10, "padding in front": "====" + "treatmind" * 4, "base32 with 0, 1, 8 and 9": "A1B8C9D0" * 5,
    "impossible length": "treatmind_" + base32(fixed(15))[:-1] + "=", "letters after the padding": "treatmind_MFRGG===MFRGG===MFRGG===", "accents": "é" * 40, "Arabic": "رمز" * 14, "wide letters": "ＡＢＣ" * 14,
    "half a character": "\ud800" * 40, "zero bytes": "\0" * 40, "one character repeated": "Q" * 256, "encoded repetition": standard(b"\xf0" * 100), "a sequence": "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
    "an encoded sequence": base32(bytes(range(150))).lower(), "groups of one": "-".join("q7fk2mzx" * 16), "pairs": "A2" * 128, "brackets only": "{}" * 128, "a million characters": "a" * 1_000_000, "a random million": random.Random(3).randbytes(500_000).hex()}


@pytest.mark.parametrize("kind", BROKEN)
def test_damaged_input_is_refused_without_a_crash_and_quickly(kind):
    import time
    began = time.monotonic()
    assert strength(BROKEN[kind]) < REQUIRED_BITS or len(BROKEN[kind]) > 256
    with pytest.raises(ValueError) as caught:
        validate_token(BROKEN[kind])
    assert str(caught.value).startswith("access_token ") and time.monotonic() - began < 1.5  # a sentence for people, no internal error. Measured: below 0.2


@pytest.mark.parametrize("added", ["\n", "\r\n", "\t", "\0", "\x1b[2J", "\x7f", "é", "\u202e", "\ud800"])
def test_control_and_foreign_characters_are_refused_in_a_strong_token(added):
    assert strength(STRONG) >= REQUIRED_BITS and validate_token(STRONG) == STRONG
    for token in (STRONG + added, added + STRONG, STRONG[:20] + added + STRONG[20:]):
        with pytest.raises(ValueError, match="must be configured as 32-256 ASCII characters without control characters"):
            validate_token(token)


def test_additions_do_not_make_a_token_stronger():
    for text in (url(fixed(32, 7)), base32(fixed(20, 7)).lower(), fixed(16, 7).hex()):
        most = strength(text)
        for form in ("{}=", "{}======", "{}========================", "treatmind_{}", "{}-dashboard", "sk_live_{}", "{}--------", "::::{}::::", "{{{}}}", "({})", "<<{}>>", "token={{{}}}", "my-key=\"{}\";", "Authorization: Bearer {}", "['{}']", '"{}"', "treatmind treatmind {} treatmind"):
            assert strength(form.format(text)) <= most


def test_content_that_is_encoded_many_times_is_assessed_quickly():
    """Each layer is decoded. The time must not multiply with the number of layers."""
    import time
    raw = fixed(80, 2)
    for _ in range(4):
        raw = base64.b64encode(raw)
    began = time.monotonic()
    strength(raw.decode()[:256])
    assert time.monotonic() - began < 1.5  # measured: below 0.2


def test_text_that_nobody_can_use_as_a_token_is_not_even_assessed(monkeypatch):
    monkeypatch.setattr(sign_in, "strength", lambda token: pytest.fail("assessed"))
    for token in ("a" * 31, "a" * 257, "a" * 10_000_000, "é" * 40, STRONG + "\n"):
        with pytest.raises(ValueError, match="must be configured"):
            validate_token(token)


SHORT = {  # less than 128 random bits, although every one of these has at least 32 characters
    "31 hexadecimal digits, 124": lambda: "treatmind-" + secrets.token_hex(16)[:31], "the same in groups": lambda: in_groups(secrets.token_hex(16)[:31], 4),
    "a hyphen after each digit": lambda: in_groups(secrets.token_hex(12), 1), "21 of base64, 126": lambda: "my-treatmind_" + characters(string.ascii_letters + string.digits + "-_", 21)(),
    "21 letters and digits in groups, 125": lambda: in_groups(characters(string.ascii_letters + string.digits, 21)(), 3) + "-abcdef",
    "2 letters and 28 hexadecimal digits, 124": lambda: characters(string.ascii_letters, 2)() + secrets.token_hex(14) + "--",
    "licence key of 25 characters, 125": lambda: in_groups(characters(string.ascii_uppercase + "234567", 25)(), 5) + "====", "38 digits, 126": characters(string.digits, 38),
    "21 of base64 in brackets, 126": lambda: "my_dashboard_token={" + characters(string.ascii_letters + string.digits + "-_", 21)() + "}",
    "21 of base64 between other words, 126": lambda: 'apikey="' + characters(string.ascii_letters + string.digits + "-_", 21)() + '"; expires',
    "15 bytes of base32 as a setting, 120": lambda: 'my_token="' + base32(secrets.token_bytes(15)) + '";', "20 hexadecimal digits next to letters": lambda: "Zq" + secrets.token_hex(10) + "-dashboard"}


@pytest.mark.parametrize("kind", SHORT)
def test_length_separators_and_padding_do_not_add_entropy(kind):
    tokens = [SHORT[kind]() for _ in range(80)]
    assert all(len(token) >= 32 for token in tokens) and max(map(strength, tokens)) < REQUIRED_BITS


@pytest.mark.parametrize("separator", ["-", "_", ":", ".", " "])
def test_separators_change_nothing_for_hexadecimal_tokens(separator):
    digits = "9d1f0c7be25a83c6417fb08e6d3529ca"
    assert strength(digits) == strength(in_groups(digits, 4, separator)) == strength(in_groups(digits, 8, separator)) == 128
    assert strength(digits[:-1]) == strength(in_groups(digits[:-1], 4, separator)) == 124


EXAMPLES = {  # the rows of the table in SECURITY.md: (start of the row, token, lowest and highest value, accepted)
    "`treatmind-web-dashboard --new-token` | 256 | Accepted": (new_token, 256, 256), "token_urlsafe(32))\"`, as the README said before | 256 | Accepted": (lambda: secrets.token_urlsafe(32), 256, 256),
    "`openssl rand -hex 32` | 256 | Accepted": (lambda: secrets.token_hex(32), 256, 256), "from a password manager | 191 | Accepted": (characters(string.ascii_letters + string.digits, 32), 150, 191),
    "`openssl rand -hex 16`, also with a name in front, for example `treatmind_` | 128 | Accepted": (lambda: "treatmind_" + hexadecimal_16(), 128, 128),
    "A random UUID (version 4), with or without hyphens, or with a name in front | 122 | **Refused**": (lambda: str(uuid.uuid4()), 90, 122), "32 random digits | 106 | Refused": (characters(string.digits, 32), 0, 107)}


@pytest.mark.parametrize("row", EXAMPLES)
def test_the_examples_in_the_documentation_agree_with_the_program(row):
    make, lowest, highest = EXAMPLES[row]
    assert (ROOT / "SECURITY.md").read_text(encoding="utf-8").count(row) == 1
    values = sorted(strength(make()) for _ in range(40))
    assert lowest <= values[20] <= highest and (values[20] >= REQUIRED_BITS) is ("Accepted" in row)
    assert "Accepted" in row or values[-1] < REQUIRED_BITS


def test_the_padding_of_base64_counts_nothing():
    text = standard(fixed(32, 1))
    assert text.endswith("=") and strength(text) == strength(text.rstrip("=")) == strength(text + "-dashboard") == strength("treatmind." + text) == 256


def test_the_letter_statistic_is_a_probability():
    for before in "^" + _LETTERS:
        assert sum(2 ** -_PAIR_BITS[before, after] for after in _LETTERS + "$" if (before, after) in _PAIR_BITS) <= 1
    assert len(_PAIR_BITS) == 27 * 27


def test_the_longest_token_is_assessed_quickly():
    import time
    began = time.monotonic()
    strength(("Ab3-" * 64)[:256])
    strength(characters(string.ascii_letters, 256)())
    assert time.monotonic() - began < 2  # measured: 0.1. More in test_token_performance.py


# ---------------------------------------------------------------- every way in
REVIEWED_TIMES = ("treatmind_00b7af3373ff700499be7192dc03da85", "treatmind_024bce5cf0007e1c9fc585dc7b05d68c")  # version 7, from the review of version 5
FORGED = written_like_a_generated_one(url(bytes(range(32))))  # the token from the review of version 3


@pytest.fixture
def database(tmp_path):
    SQLiteAssessmentRepository(tmp_path / "new.db", local_filesystem_confirmed=True).close()
    return tmp_path / "new.db"


@pytest.mark.parametrize("token", [NAMED, *(tokens[0] for tokens in GUESSABLE.values()), "T" * 40, UUID4, UUID4.replace("-", ""), FORGED, url(bytes(range(32))), REVIEWED_UUID, REVIEWED_UUID.upper(), *REVIEWED_TIMES])
def test_the_python_api_refuses_a_guessable_token(database, monkeypatch, token):
    opened = []
    monkeypatch.setattr(web_dashboard, "SQLiteAssessmentReader", lambda *args, **options: opened.append(args))
    with pytest.raises(ValueError, match="access_token is too easy to guess") as caught:
        create_dashboard_server(database, port=0, access_token=token, local_filesystem_confirmed=True)
    assert token not in str(caught.value) and opened == []  # refused before anything was opened


@pytest.mark.parametrize("token", [None, "", "short", "é" * 40, "x" * 257, b"x" * 40, 5])
def test_the_python_api_still_refuses_tokens_of_a_wrong_form(database, token):
    with pytest.raises(ValueError, match="access_token must be configured as 32-256 ASCII characters"):
        create_dashboard_server(database, port=0, access_token=token, local_filesystem_confirmed=True)


@pytest.mark.parametrize("kind", RANDOM)
def test_the_python_api_accepts_strong_tokens(database, kind):
    server = create_dashboard_server(database, port=0, access_token=next(token for token in iter(RANDOM[kind], None) if strength(token) >= REQUIRED_BITS),
                                     local_filesystem_confirmed=True)
    server.server_close()


def test_the_part_that_checks_sign_ins_refuses_a_guessable_token_itself():
    """Also a program that skips ``create_dashboard_server`` gets no working sign-in with it."""
    for token in (NAMED, UUID4, UUID4.replace("-", ""), FORGED, url(bytes(range(32))), REVIEWED_UUID, alternating(REVIEWED_UUID), *REVIEWED_TIMES):
        with pytest.raises(ValueError, match="too easy to guess"):
            SignInGuard(token)
    with pytest.raises(ValueError, match="32-256 ASCII"):
        SignInGuard("short")


def start(folder, token):
    return subprocess.run([sys.executable, "-m", "treatmind_security_engine.agent.web_dashboard", "--database", "new.db", "--confirm-local-filesystem", "--port", "0",
                           "--enable-operation", "nmap.no_such"], cwd=folder, capture_output=True, text=True, timeout=60,
                          env={**os.environ, "PYTHONPATH": str(ROOT), "TREATMIND_DASHBOARD_TOKEN": token})


@pytest.mark.parametrize("token", [NAMED, *(tokens[-1] for tokens in GUESSABLE.values()), UUID4, UUID4.replace("-", ""), FORGED, url(bytes(range(32))), REVIEWED_UUID, REVIEWED_UUID.upper(), *REVIEWED_TIMES])
def test_the_command_refuses_a_guessable_token(tmp_path, token):
    done = start(tmp_path, token)
    assert done.returncode == 2 and "TREATMIND_DASHBOARD_TOKEN is too easy to guess" in done.stderr and "treatmind-web-dashboard --new-token" in done.stderr
    assert token not in done.stdout + done.stderr and not (tmp_path / "new.db").exists()


def test_the_command_accepts_a_strong_existing_token(tmp_path):
    done = start(tmp_path, sample_token("command"))  # an unknown operation ends the start after the token was accepted
    assert "unknown operation" in done.stderr and "too easy" not in done.stderr


def test_both_ways_use_the_same_check(database, monkeypatch, capsys):
    asked = []

    def refuse(token, name="access_token"):
        asked.append(name)
        raise ValueError(f"{name} refused by the one check")
    monkeypatch.setattr(web_dashboard, "validate_token", refuse)
    monkeypatch.setattr(sign_in, "validate_token", refuse)
    monkeypatch.setenv("TREATMIND_DASHBOARD_TOKEN", sample_token("x"))
    with pytest.raises(ValueError, match="the one check"):
        create_dashboard_server(database, port=0, access_token=sample_token("x"), local_filesystem_confirmed=True)
    assert web_dashboard.main(["--database", str(database)]) == 2 and "the one check" in capsys.readouterr().err
    with pytest.raises(ValueError, match="the one check"):
        SignInGuard(sample_token("x"))
    assert asked == ["access_token", "TREATMIND_DASHBOARD_TOKEN", "access_token"]


def test_there_is_no_switch_that_turns_the_check_off():
    code = "".join((ROOT / "treatmind_security_engine" / "agent" / name).read_text(encoding="utf-8") for name in ("sign_in.py", "token_strength.py", "web_dashboard.py"))
    assert not re.search(r"allow_weak|skip_(?:token|validation|strength)|TREATMIND_[A-Z_]*WEAK", code)
    assert code.count("def validate_token(") == 1 and len(re.findall(r"SignInGuard\(", code)) == 1
