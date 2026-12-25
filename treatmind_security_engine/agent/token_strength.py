"""How strong a dashboard token is: whether it contains enough characters that no known pattern explains.

Nobody can prove that a text is random. But a text that follows a pattern can be described more briefly than a random
one, and that can be calculated. A pattern is cut into words and word-like letters in any case, also backwards and
with digits for letters (``P4ssw0rd``), frequent passwords, dates, years, numbers, repetitions, keyboard and alphabet
sequences, and separators.

First, every part of the token that a single pattern describes with at least ``_CLEAR`` bits less than random
characters is taken out: it is worth nothing.

Then every connected part of what is left is compared with random characters of the smallest usual format that contains
it: digits, hexadecimal, one kind of letters, letters with digits, base64, or printable characters. It counts only if the
shortest pattern for it is clearly not shorter. It must need at least this many times the bits: 1.07 with small and
capital letters; 1.2 without mixed case, because people write that way and random generators mostly do not; 0.9 for
digits and hexadecimal characters, in which hardly anybody writes words.

``strength`` estimates the entropy of the largest such part. That is neither its length nor what its characters could
hold. Worth nothing:

* separators between groups, padding, and short labels such as ``my_`` or ``sk_live_`` at the edges;
* the beginning and the check characters of ``sign_in.new_token``. Anybody can add them to any content;
* bits that an encoding leaves empty. 32 bytes are 256 bits. Base64 writes them with 43 characters that could hold 258;
* the version and the variant of a UUID. A random one (version 4) has 122 random bits, not 128;
* predictable content behind hexadecimal, base32, base58, base64, base85 or a decimal number: the bytes are decoded, and
  text, counters, repetitions and small numbers in them are found.

Often several encodings fit, and base32 has no case. Then every one is tried, and the lowest result counts. An encoding
in which nothing is found lowers nothing, because by chance it nearly always fits strong tokens too.

Each remaining character counts log2 of the size of the smallest format of its own section: 4 bits for a hexadecimal
digit, also next to other characters. ``REQUIRED_BITS`` is the usual size of a strong key.

The result is an estimate. It can show that a token is weak, never that it was chosen at random: the output of a hash
function or of a bad random generator looks the same.

Random words are not accepted, however many there are: the program cannot tell them from a known sentence.
"""
from __future__ import annotations

import math
import re
from functools import lru_cache, reduce
from itertools import accumulate, groupby
from operator import or_

REQUIRED_BITS = 128
LONGEST = 256
# The form of sign_in.new_token. It says nothing about the origin of a token, because anybody can write it.
GENERATED_FORMAT = re.compile("tmd1_([A-Za-z0-9_-]{43})_([0-9a-f]{8})")
_MIXED_CASE, _ONE_CASE, _HEXADECIMAL = 1.07, 1.2, 0.9
_CLEAR = 16.0  # by chance, about 1 in 65,000 for each place in a random token

# Half bits for each pair of letters, in base 36. Rows: the start of a word, then a to z. Columns: a to z, then the end.
# Counted in English texts and in the translations of programs into 13 other European languages.
_PAIRS = (
    "8a9899cd8hcaa999ia87bbbjgfz dcaalfcicfc7a6eco687cdhhde6 7ech5kjm79q7lh9ho9ce7lmp8k9 7ldi7ln78f99hl5ilac7aonshe9 "
    "8hfd4ilm7jkdif7jsdcfbjjmgi4 bha9ddchdheab7jdg689iehbfg4 8khh89ip5jobmg5lpagc9qnmgp5 9jki5kdc8jnbhabko9ad7eoscj4 "
    "6qni3loo7hldhh8hschaelnsjn7 bc9b9ablggc8958dkb78gblgid9 5smc4gisbjd8id8kohbe9flsne7 6jhj5igq9k9bid7hqb9a9hgshp5 "
    "7gia5dgh6ig8gf8epib9agkobg6 5bjg4nnm8qjebf87rfdhbnnsgk6 8ja78d8h9iefhc9hnja7bemsdh4 ecb9fadidica85dan69aadcjke6 "
    "6leg6ijgaoj8kh7ar6e89gnrbk8 glsjsnsnnssjlhnssfgs1sssss9 7hcb5gbh7jeebb9ihc9abegrdf5 ambj6hjd8kddgfabkj96akiqdd4 "
    "7jfi6im67mieii8gr8bbajgocj5 cdcd8bck9gd786eap777ehjijf8 4iko3mmr5soije7mpeghgjrrmp9 6kgg7iq74smelb7gsabhgqilai7 "
    "8j7j8flj8soffme7mde4gmsgfa6 9fbeahgfbhecbb97oea7egdpgg3 5fde5mek7sfc99ahnggbahcs9e7"
).split()
_LETTERS = "abcdefghijklmnopqrstuvwxyz"
_PAIR_BITS = {(before, after): int(value, 36) / 2 for before, row in zip("^" + _LETTERS, _PAIRS) for after, value in zip(_LETTERS + "$", row)}

# Frequent parts of passwords, and names of this project. Everything else that looks like a word is found by its letters.
_COMMON = frozenset((
    "password passwort passwd pass pwd secret token dashboard treatmind threatmind threat treat mind agent security secure admin administrator root "
    "user login signin welcome changeme change letmein master dragon monkey shadow sunshine princess football baseball iloveyou love test testing "
    "demo example sample default temp server local localhost access key api auth bearer private public company project production prod staging dev "
    "qwerty qwertz azerty asdf abc xyz january february march april may june july august september october november december monday tuesday "
    "wednesday thursday friday saturday sunday spring summer autumn winter correct horse battery staple kali linux windows github nmap scan scanner "
    "report of to in is it that he was for on are as with his they at be this have from or one had by word but not what all were we when your can "
    "said there use an each which she do how their if will up other about out many then them these so some her would make like him into time has "
    "look two more write go see number no way could people my than first water been call who oil its now find long down day did get come made part "
    "over new sound take only little work know place year live me back give most very after thing our just name good sentence man think say great "
    "where help through much before line right too mean old any same tell boy follow came want show also around form three small set put end does "
    "another well large must big even such because turn here why ask went men read need land different home us move try kind hand picture again off "
    "play spell air away animal house point page letter mother answer found study still learn should world high every near add food between own "
    "below country plant last school father keep tree never start city earth eye light thought head under story saw left few while along might "
    "close something seem next hard open begin life always those both paper together got group often run important until children side feet car "
    "mile night walk white sea began grow took river four carry state once book hear stop without second late miss idea enough eat face watch far "
    "really almost let above girl sometimes mountain cut young talk soon list song being leave family body music color stand sun question fish area "
    "mark dog since ever piece told usually friend easy heard order red door sure become top ship across today during short better best however low "
    "hours black products happened whole measure remember early waves reached listen wind rock space covered fast several hold himself toward five "
    "step morning passed vowel true hundred against pattern numeral table north slowly money map farm pulled cat fox quick brown jumps jump lazy "
    "meat eats happy birthday king queen god lord jesus allah mohamed mohammed muhammad ahmed ali omar hassan hussein mahmoud ibrahim osama youssef "
    "mostafa john james robert michael william david maria anna peter thomas alex daniel sarah smith cairo egypt london paris berlin real madrid "
    "barcelona liverpool star wars potter harry gandalf super hero ninja hello forever darling baby heart service token123 university computer "
    "science engineering student mine yours nobody everybody please thank thanks dont share").split())
_SEQUENCES = tuple(item + item[::-1] for item in (
    "abcdefghijklmnopqrstuvwxyz" * 2, "0123456789" * 4, "qwertyuiopasdfghjklzxcvbnm", "qwertzuiopasdfghjklyxcvbnm", "azertyuiopqsdfghjklmwxcvbn",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p", "1q2w3e4r5t6y7u8i9o0p", "!@#$%^&*()", "147258369", "159357"))
_COMMON_BITS = math.log2(len(_COMMON))
_LOOKALIKES = {"0": "o", "1": "il", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s", "!": "i"}
_READINGS = tuple(str.maketrans({digit: letters[min(which, len(letters) - 1)] for digit, letters in _LOOKALIKES.items()}) for which in (0, 1))
_DATE = re.compile(
    r"(?:19|20)\d\d([-_./ ]?)(?:0?[1-9]|1[0-2])\1(?:0?[1-9]|[12]\d|3[01])|(?:0?[1-9]|[12]\d|3[01])([-_./ ]?)(?:0?[1-9]|1[0-2])\2(?:19|20)?\d\d"
    r"|(?:0?[1-9]|1[0-2])([-_./ ]?)(?:0?[1-9]|[12]\d|3[01])\3(?:19|20)?\d\d|(?:[01]?\d|2[0-3])[:.]?[0-5]\d(?:[:.]?[0-5]\d)?")

_SEPARATORS = "-_.: "
_EDGES = "{}()[]<>\"' .:,;|="  # around a token, they are worth nothing either
_DIGITS = "0123456789"
_FORMATS = tuple((frozenset(text), math.log2(len(set(text)))) for text in (
    _DIGITS, _DIGITS + "abcdef", _DIGITS + "ABCDEF", _LETTERS, _LETTERS.upper(), _LETTERS.upper() + "234567", _DIGITS + _LETTERS, _DIGITS + _LETTERS.upper(),
    _DIGITS + _LETTERS + _LETTERS.upper(), _DIGITS + _LETTERS + _LETTERS.upper() + "-_", _DIGITS + _LETTERS + _LETTERS.upper() + "+/",
    "".join(map(chr, range(32, 127)))))
_MOST_BITS = max(bits for _, bits in _FORMATS)
# Bits for the kind of the next part of a pattern. Together, the kinds have a probability below 1.
_WORD, _SEPARATOR, _KNOWN, _NUMBER, _REPEAT, _SEQUENCE, _YEAR, _DATED = 1.5, 2.0, 3.0, 4.0, 4.0, 4.0, 5.0, 5.0


class _Case:
    """Bits for the capital letters of any part of a token. Counted once for the whole token, so that a part takes constant time."""

    def __init__(self, token: str):
        capitals = [item.isupper() for item in token if item.isalpha()]
        self._letters = [0, *accumulate(map(str.isalpha, token))]  # letters before each place
        self._capitals = [0, *accumulate(capitals)]
        self._changes = [0, 0, *accumulate(before != after for before, after in zip(capitals, capitals[1:]))]  # before each letter
        self._is_capital = capitals

    def bits(self, start: int, end: int) -> float:
        first, last = self._letters[start], self._letters[end]
        count, capitals = last - first, self._capitals[last] - self._capitals[first]
        if not capitals:
            return 0.0
        if capitals == count or capitals == 1 and self._is_capital[first]:
            return 0.5
        changes = self._changes[last] - self._changes[first + 1]
        return 3.0 if changes == count - 1 else 2.0 + 1.5 * changes  # 3.0: regularly alternating


def _words(token: str, start: int, case: _Case):
    """(end, cost) for word-like letters from ``start``."""
    states = {"^": 0.0}  # last letter: bits so far. Several, because a digit can stand for more than one letter
    for end in range(start + 1, min(len(token), start + 24) + 1):
        character = token[end - 1].lower()
        meant = character if character in _LETTERS else _LOOKALIKES.get(character, "")
        extra = 0.0 if character in _LETTERS else 1.0
        after: dict[str, float] = {}
        for letter in meant:
            after[letter] = min(bits + extra + _PAIR_BITS[last, letter] for last, bits in states.items())
        if not after:
            return
        states = after
        yield end, min(bits + _PAIR_BITS[last, "$"] for last, bits in states.items()) + case.bits(start, end)


def _pattern_parts(token: str) -> list[list[tuple[int, float]]]:
    """For each place, (end, bits) for every part of a pattern that begins there."""
    size, lower, case = len(token), token.lower(), _Case(token)
    logarithm = [0.0, *map(math.log2, range(1, size + 1))]
    found = []
    for start, character in enumerate(token):
        parts = []
        if not character.isalnum():
            parts.append((start + 1, _SEPARATOR + (0.5 if token[start - 1:start] == character else 2.5 if character in _SEPARATORS else 5.0)))
        parts += [(end, _WORD + bits) for end, bits in _words(token, start, case)]
        for end in range(start + 2, min(size, start + 16) + 1):
            text = lower[start:end]
            if text in _COMMON:
                parts.append((end, _KNOWN + _COMMON_BITS + case.bits(start, end)))
            elif any(text.translate(table) in _COMMON for table in _READINGS):
                parts.append((end, _KNOWN + _COMMON_BITS + 3.0 + case.bits(start, end)))
        if character.isdigit():
            digits = len(re.match(r"\d{1,4}", token[start:start + 4])[0])
            parts += [(start + length, _NUMBER + 2.0 + length * math.log2(10)) for length in range(1, digits + 1)]
            if re.match(r"(?:19|20)\d\d", token[start:start + 4]):
                parts.append((start + 4, _YEAR + 6.5))
            parts += [(end, _DATED + 13.0) for end in range(start + 4, min(size, start + 19) + 1) if _DATE.fullmatch(token[start:end])]
        # The same text as before, or its mirror image. It may overlap itself, as in "aaaa" or "abcabcabc".
        end, mirrored = start + 2, lower[:start][::-1]
        while end <= size and start and (lower.find(lower[start:end], 0, end - 1) >= 0 or lower[start:end] in mirrored):
            parts.append((end, _REPEAT + 1.0 + logarithm[size] + logarithm[end - start] + case.bits(start, end)))
            end += 1
        end = start + 3
        while end <= size and any(lower[start:end] in item for item in _SEQUENCES):
            parts.append((end, _SEQUENCE + 7.0 + logarithm[end - start] + case.bits(start, end)))
            end += 1
        end = start + 6  # two sequences that take turns, as in "a1b2c3"
        while end <= size and all(any(half in item for item in _SEQUENCES) for half in (lower[start:end:2], lower[start + 1:end:2])):
            parts.append((end, _SEQUENCE + 14.0 + logarithm[end - start]))
            end += 1
        found.append(parts)
    return found


def _pattern_costs(parts: list[list[tuple[int, float]]], first: int, last: int) -> list[float]:
    """For each end up to ``last``, the bits of the shortest pattern for the part that begins at ``first``."""
    best = [math.inf] * (last + 1)
    best[first] = 0.0
    for start in range(first, last):
        before = best[start]
        if before < math.inf:
            for end, bits in parts[start]:
                if end <= last and before + bits < best[end]:
                    best[end] = before + bits
    return best


def _bits(text: str) -> float:
    """Bits of one random character in the smallest usual format that contains ``text``."""
    return min(bits for letters, bits in _FORMATS if letters.issuperset(text))


# --------------------------------------------------------------------------- entropy instead of length
_UUID = re.compile("[0-9a-f]{8}([-_.: /\\\\|,;+~])[0-9a-f]{4}\\1[0-9a-f]{4}\\1[0-9a-f]{4}\\1[0-9a-f]{12}", re.I)
_FREE, _NOTHING = math.inf, 0.0
_SEPARATOR_INSIDE = 8.0
_NEW_SECTION = 16.0  # bits for saying that another format begins, so that it is not said for a few characters


_WINDOWS_ORDER = [2 * byte + half for byte in (3, 2, 1, 0, 5, 4, 7, 6, *range(8, 16)) for half in (0, 1)]  # Windows and .NET store the first three groups turned


def _uuid_limits(digits: str) -> list[float] | None:
    """The most that each of 32 hexadecimal digits can be worth if they have the form of a UUID, or None if they have not.

    Only the form decides: the version (1 to 8) and the variant. No time is implausible, because every value of the time
    fields is valid, and it makes no difference whether the digits are written in groups. Both orders of the bytes are
    tried. By chance, 3 in 16 values of 16 random bytes have this form too. Nobody can tell them apart, so the lower value
    counts.
    """
    found = []
    for order in (range(32), _WINDOWS_ORDER):
        version, variant = digits[order[12]], digits[order[16]].lower()
        if version not in "12345678" or variant not in "89ab":
            continue
        limits = [_FREE] * 32
        limits[12], limits[16] = _NOTHING, 2.0  # version and variant. In versions 3, 4, 5 and 8, at most the other 122 bits are free
        if version == "7":
            limits[:12] = [_NOTHING] * 12  # milliseconds since 1970: 74 bits are left
        elif version in "126":
            limits[:12], limits[13:16], limits[20:] = [_NOTHING] * 12, [_NOTHING] * 3, [_NOTHING] * 12  # time and network card: 14 bits are left
            if version == "2":
                limits[18:20] = [_NOTHING] * 2  # the kind of the account: 6 bits are left
        found.append([limits[order[index]] for index in range(32)])  # turned twice, the bytes stand as before
    return min(found, key=_uuid_bits, default=None)


def _uuid_bits(limits: list[float]) -> float:
    return sum(min(4.0, limit) for limit in limits)


def _plain_uuids(token: str) -> tuple[str, list[float]]:
    """The token with every grouped UUID as 32 digits in a row, and the most that each character can be worth."""
    text, limits, last = "", [], 0
    for found in _UUID.finditer(token):
        digits = found[0].replace(found[1], "")
        text += token[last:found.start()] + digits
        limits += [_FREE] * (found.start() - last) + (_uuid_limits(digits) or [_FREE] * 32)
        last = found.end()
    return text + token[last:], limits + [_FREE] * (len(token) - last)


def _limit_hidden_uuids(token: str, limits: list[float], explained: list[bool]) -> None:
    """The same for 32 hexadecimal digits in a row that have the form of a UUID."""
    for hexadecimal, group in groupby(range(len(token)), lambda index: not explained[index] and token[index] in "0123456789abcdefABCDEF"):
        places = list(group)
        if hexadecimal and len(places) == 32:
            for index, limit in zip(places, _uuid_limits("".join(token[index] for index in places)) or ()):
                limits[index] = min(limits[index], limit)


# --------------------------------------------------------------------------- encoded bytes
_CAPITALS = _LETTERS.upper()


def _values(alphabet: str, *, any_case: bool = False) -> dict[str, int]:
    values = {item: index for index, item in enumerate(alphabet)}
    return {**{item.lower(): index for item, index in values.items()}, **values} if any_case else values


_HEX = _values("0123456789ABCDEF", any_case=True)
_BASE32 = tuple(_values(item, any_case=True) for item in (  # base32 has no case: "qcmv" and "QCMV" are the same bytes
    _CAPITALS + "234567", _DIGITS + _CAPITALS[:22], "0123456789ABCDEFGHJKMNPQRSTVWXYZ"))  # usual, "base32hex", Crockford
_BASE64 = {**_values(_CAPITALS + _LETTERS + _DIGITS + "+/"), "-": 62, "_": 63}
_BASE58 = _values("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
_BASE85 = (_values(_DIGITS + _CAPITALS + _LETTERS + "!#$%&()*+-;<=>?@^_`{|}~"), _values("".join(map(chr, range(33, 118)))))  # RFC 1924, Ascii85
_ENCODINGS = (  # (bits of a character, values, how a long enough text looks, whether it often fits by chance, so that only long patterns count)
    (4, _HEX, re.compile("[0-9a-fA-F](?:[-_.: ]?[0-9a-fA-F]){15,}"), False),
    (5, _BASE32[0], re.compile("[A-Z2-7](?:[-_.: ]?[A-Z2-7]){15,}|[a-z2-7]{16,}"), False),
    (5, _BASE32[0], re.compile("[A-Za-z2-7](?:[-_.: ]?[A-Za-z2-7]){15,}"), True),
    (5, _BASE32[1], re.compile("[0-9A-Va-v](?:[-_.: ]?[0-9A-Va-v]){15,}"), True),
    (5, _BASE32[2], re.compile("[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z](?:[-_.: ]?[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]){15,}"), True),
    (6, _BASE64, re.compile("[A-Za-z0-9+/_-]{16,}"), False))
_TEXT = re.compile(rb"(?:[\t\n\r -~]\x00?){12,}")
_OTHER_TEXT = re.compile(rb"(?:[\t\n\r -~]*(?:[\xc3-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3})){5,}[\t\n\r -~]*")  # UTF-8, for example Arabic


_THREE_ZEROS, _EIGHT_ZEROS = re.compile(rb"\0{3,}"), re.compile(rb"\0{8,}")
_ZERO_BITS = [8 - bin(item).count("1") for item in range(256)]


def _byte_shares(raw: bytes, *, text: bool = False) -> list[float]:
    """For each byte, the share of its bits that no pattern explains. Random bytes match one by chance in about 1 of 1,000 tokens.

    ``text``: some of the bytes are a text, whose few different characters are judged elsewhere. Then only long patterns count.
    """
    size, shares = len(raw), [1.0] * len(raw)
    long_enough = _EIGHT_ZEROS if text else _THREE_ZEROS  # 3 bytes that follow from others are 24 bits

    def lower(first: int, last: int, share: float) -> None:
        shares[first:last] = [min(item, share) for item in shares[first:last]]

    def equal(values: bytes, step: int, before: int) -> None:
        """Mark runs in which each value is the same as the one ``step`` places earlier."""
        rest = len(values) - step
        if rest > 0:
            different = (int.from_bytes(values[step:], "big") ^ int.from_bytes(values[:rest], "big")).to_bytes(rest, "big")
            for found in long_enough.finditer(different):
                first = size - rest + found.start()
                lower(first - before, first + found.end() - found.start(), 0.0)

    def differences(values: bytes, step: int) -> bytes:
        return bytes((after - before) & 255 for before, after in zip(values, values[step:]))
    for step in range(1, min(9, size)):  # counters and equal steps, also in numbers of several bytes
        steps = differences(raw, step)
        equal(steps, step, 2 * step)
        if step == 1:
            equal(differences(steps, 1), 1, 3)  # squares
    for step in range(1, size):
        equal(raw, step, 0)
    if not text and size >= 13:  # bits that never change
        changed = [before ^ after for before, after in zip(raw, raw[1:])]
        for width, constant in ((13, 2), (25, 1)):
            for first in range(size - width + 1):
                same = _ZERO_BITS[reduce(or_, changed[first:first + width - 1])]
                if same >= constant:
                    lower(first, first + width, (8 - same) / 8)
    for width, most in ((32, 6),) if text else ((16, 9), (32, 19)):  # only a few different values
        for first in range(size - width + 1):
            different = len(set(raw[first:first + width]))
            if different <= most:
                lower(first, first + width, math.log2(different) / 8)
    return shares


def _text_share(raw: bytes) -> float:
    """The same for bytes that are a text. For other languages than those in the table, a text is worth nothing."""
    try:
        text = " ".join(raw.replace(b"\0", b"").decode("ascii").split())
    except UnicodeDecodeError:
        return 0.0
    return min(1.0, strength(text) / (8 * len(raw)))


def _limit_encoded(token: str, limits: list[float], explained: list[bool], judged: dict[int, int], *, turned: bool = False) -> None:
    """Lower what the characters of predictable bytes are worth. The place where the bytes begin is unknown, so every one is tried.

    Every encoding that fits is tried too, and the lowest result counts. ``judged`` collects the characters that belong to a
    text, with its length. For ``turned`` ones, written backwards, a text counts only if it is not shorter than the one forwards.
    """
    def lower(used: list[int], bits: int, shares: list[float], but: set[int]) -> None:
        if min(shares, default=1.0) == 1.0 and (bits == 6 or by_chance):
            return  # nothing was found
        for order, index in enumerate(used):
            if index not in but and (bits == 4 or index not in certain):
                worth = sum(shares[min(bit // 8, len(shares) - 1)] for bit in range(order * bits, (order + 1) * bits))
                # A long section of hexadecimal or of base32 in one case hardly ever happens by chance. For the rest, only a pattern says something.
                if worth < bits or bits < 6 and not by_chance:
                    limits[index] = min(limits[index], worth)
                    explained[index] = explained[index] or worth == 0
    certain = {index for found in re.finditer("[0-9a-f]{20,}|[0-9A-F]{20,}", token) for index in range(*found.span())}  # hexadecimal, nothing else
    for bits, values, form, by_chance in _ENCODINGS:
        for found in form.finditer(token):
            if bits > 4 and not re.search("[g-zG-Z]", found[0]):
                continue  # hexadecimal
            doubtful = turned or by_chance or bits == 6 and (found[0].islower() or found[0].isupper())  # base64 mostly has both
            places = [index for index in range(*found.span()) if token[index] in values]
            views, texts, read = [], [], set()  # read: characters that belong to a text
            whole = _number("".join(token[index] for index in places), values, 1 << bits)
            for skipped in range(8 // math.gcd(bits, 8)):
                used = places[skipped:]
                size = len(used) * bits // 8
                raw = ((whole & (1 << len(used) * bits) - 1) >> (len(used) * bits - size * 8)).to_bytes(size, "big")
                views.append((used, raw))
                texts += [(match.start() - match.end(), *match.span(), used, raw) for form_ in (_TEXT, _OTHER_TEXT) for match in form_.finditer(raw)]
            for _, first, last, used, raw in sorted(texts, key=lambda item: item[0]):  # the longest first
                inside = used[first * 8 // bits:-(-last * 8 // bits)]
                if read.isdisjoint(inside) and not (turned and any(judged.get(index, 0) > len(inside) for index in inside)):
                    lower(used, bits, [1.0] * first + [_text_share(raw[first:last])] * (last - first) + [1.0] * (len(raw) - last), read)
                    read.update(inside)
                    if not turned:
                        judged.update({index: max(len(inside), judged.get(index, 0)) for index in inside})
            for used, raw in views:
                if not doubtful:
                    lower(used, bits, _byte_shares(raw), read)
                if read or doubtful:
                    lower(used, bits, _byte_shares(raw, text=True), set())


def _number(text: str, values: dict[str, int], base: int) -> int:
    return reduce(lambda before, item: before * base + values[item], text, 0)


def _all_shares(raw: bytes, *, doubtful: bool = False) -> list[float]:
    """For each byte, the share of its bits that no pattern and no text explains, if the place where the bytes begin is known.

    ``doubtful``: the encoding may be another one, so only text and long patterns count.
    """
    texts = [found.span() for form in (_TEXT, _OTHER_TEXT) for found in form.finditer(raw)]
    shares = _byte_shares(raw, text=doubtful or bool(texts))
    for first, last in texts:
        share = _text_share(raw[first:last])
        shares[first:last] = [min(item, share) for item in shares[first:last]]
    return shares


def _in_base85(text: str, values: dict[str, int]) -> bytes | None:
    """Five characters are four bytes, and a shorter rest is filled up."""
    if len(text) % 5 == 1 or not all(item in values for item in text):
        return None
    rest = -len(text) % 5
    numbers = [_number(text[start:start + 5].ljust(5, "~" if values is _BASE85[0] else "u"), values, 85) for start in range(0, len(text), 5)]
    return b"".join(item.to_bytes(4, "big") for item in numbers)[:len(numbers) * 4 - rest] if max(numbers, default=0) < 1 << 32 else None


def _identifiers(text: str, *, grouped: bool = False) -> list[float]:
    """What ``text`` is worth if it is a UUID or an ULID, once for every encoding that fits. Case and padding make no difference.

    ``grouped``: separators were taken out. In base64, base58 and base85, nobody writes groups, and "-" and "_" can be characters.
    """
    numbers, others = [], []
    grouped = grouped or re.fullmatch("[-0-9a-f]+|[-0-9A-F]+", text) is not None  # hexadecimal groups are not base64 or base85
    if len(text) in (43, 48, 52, 58):  # the written UUID, encoded once more
        for values, bits in ((_BASE64, 6), (_BASE32[0], 5)):
            digits = (_decoded(text, values, bits) or b"").decode("latin-1").replace("-", "")
            if re.fullmatch("[0-9a-fA-F]{32}", digits):
                return _identifiers(digits)
    if len(text) in (43, 52, 64):  # two UUIDs of the same version with a time and a network card, one directly behind the other
        for values, bits in ((_BASE64, 6), (_BASE32[0], 5), (_HEX, 4)):
            digits = (_decoded(text, values, bits) or b"").hex()
            if len(digits) == 64 and digits[12] == digits[44] and digits[12] in "126" and digits[16] in "89ab" and digits[48] in "89ab":
                others.append(sum(_uuid_bits(_uuid_limits(half) or []) for half in (digits[:32], digits[32:])))
    if not grouped and len(text) == 22 and all(item in _BASE64 for item in text) and _BASE64[text[-1]] % 16 == 0:
        numbers.append(_number(text, _BASE64, 64) >> 4)
    if not grouped and 12 <= len(text) <= 22 and all(item in _BASE58 for item in text):
        numbers.append(_number(text, _BASE58, 58))
    if len(text) == 26:
        for values in _BASE32:
            if all(item in values for item in text):
                number = _number(text, values, 32)
                numbers += [number >> 2] * (number % 4 == 0) + [number]  # the empty bits are at the end or at the beginning
        if all(item in _BASE32[2] for item in text) and _BASE32[2][text[0]] < 8:
            others.append(80.0)  # ULID: 48 bits of time, any value of it, and 80 random bits
    if len(text) == 32 and all(item in _HEX for item in text):
        numbers.append(int(text, 16))
    if 22 <= len(text) <= 39 and text.isdigit():  # a number has no zeros in front, so an early time makes it shorter
        numbers.append(int(text))
    if not grouped and len(text) == 20:
        numbers += [int.from_bytes(raw, "big") for raw in (_in_base85(text, values) for values in _BASE85) if raw]
    fixed = [_uuid_limits(f"{number:032x}") for number in numbers if number < 1 << 128]
    return others + [_uuid_bits(item) for item in fixed if item]


def _limit_identifiers(token: str, limits: list[float], explained: list[bool]) -> float:
    """The most that the token is worth if it is a UUID or an ULID with little else around it, for example a name, a date or an address.

    That is worth nothing then, whatever it is: an identifier with a few characters more is no strong token.
    """
    size = len(token)
    fields = [found.span() for found in re.finditer("[A-Za-z0-9]+", token)]

    def little(first: int, last: int) -> bool:
        """Whether at most 9 characters stand outside of ``first`` to ``last`` that are neither known, nor a separator, a label or a short number."""
        label, most = (_WORD_LABEL, 4) if last - first == 20 else (_LABEL, 9)  # nearly every 20 characters are valid base85, so there less may stand beside it
        outside = [(begin, min(end, first)) for begin, end in fields if begin < first] + [(max(begin, last), end) for begin, end in fields if end > last]
        signs = sum(not item.isalnum() and item not in _SEPARATORS + "=" for item in token[:first] + token[last:])
        unknown = sum(sum(not explained[index] for index in range(begin, end)) for begin, end in outside
                      if not re.fullmatch(label + r"\d{0,4}|\d{1,8}", token[begin:end]))
        return unknown <= most and unknown + signs <= 9

    def border(place: int) -> bool:
        """Whether something can begin or end here: at the edges, at every sign, or directly behind or in front of a known word."""
        if place in (0, size) or not token[place - 1].isalnum() or not token[place].isalnum():
            return True
        before, behind = re.search("[A-Za-z]{3,}$", token[:place]), re.match("[A-Za-z]{3,}(?![A-Za-z0-9])", token[place:])
        return bool(before and any(explained[before.start():before.start() + 3]) or behind and any(explained[place + behind.end() - 3:place + behind.end()]))

    def longer(first: int, last: int) -> bool:
        """Whether this is hexadecimal, and groups of the same size go on before ``first`` or behind ``last``."""
        width = next((end - begin for begin, end in fields if begin == first), 0)
        beside = [token[begin:end] for begin, end in fields if end == first - 1 or begin == last + 1]
        return (all(sign in _HEX or sign in _SEPARATORS for sign in token[first:last])
                and any(len(item) == width and all(sign in _HEX for sign in item) for item in beside))

    borders = [place for place in range(size + 1) if border(place)]
    windows = [list(range(first, last)) for first in borders for last in borders if 12 <= last - first <= 39 or last - first in (43, 48, 52, 58, 64)]
    signs = [0, *accumulate(item not in _SEPARATORS for item in token)]  # characters before each place that are no separators
    for first in borders:  # cut into groups
        for last in borders:
            if (26 < last - first <= 80 and signs[last] - signs[first] in (26, 32, 36, 37, 38, 39) and signs[last] - signs[first] < last - first
                    and token[first].isalnum() and token[last - 1].isalnum() and not longer(first, last)):
                windows.append([index for index in range(first, last) if token[index] not in _SEPARATORS])
    hits = [(places, bits) for places in windows for bits in _identifiers("".join(token[index] for index in places), grouped=len(places) <= places[-1] - places[0])]
    alone = [(places, bits) for places, bits in hits if little(places[0], places[-1] + 1)]
    if not alone:
        for places, bits in hits:  # part of something longer, which counts too
            by_chance = len(places) < 22 or len(places) == 26 and _is_mixed("".join(token[index] for index in places))
            for index in places if not by_chance else ():  # pieces of longer random tokens often look like that by chance
                limits[index] = min(limits[index], bits / len(places))
        return math.inf
    places, most = min(alone, key=lambda item: item[1])
    for index in (*range(places[0]), *range(places[-1] + 1, size)):
        limits[index], explained[index] = 0.0, True
    return most


def _limit_whole(token: str, limits: list[float], explained: list[bool]) -> None:
    """The same for parts between separators, words and the ends of the token, if only the whole part can be decoded."""
    def lower(places: list[int], most: float) -> None:
        """At most ``most`` bits for all these characters together."""
        for index in places:
            limits[index] = min(limits[index], most / len(places))
            explained[index] = explained[index] or most == 0
    parts = [found.span() for found in re.finditer(f"[^{re.escape(_SEPARATORS + _EDGES)}]+", token)]
    for first, last in parts:
        text, places = token[first:last], list(range(first, last))
        if len(text) >= 16:
            for values, base in ((_BASE58, 58), (_values(_DIGITS), 10)):
                if all(item in values for item in text) and (base == 58 or len(text) >= 30):
                    number = _number(text, values, base)
                    shares = _all_shares(number.to_bytes((number.bit_length() + 7) // 8 or 1, "big"))
                    if min(shares) < 1:
                        lower(places, sum(shares) / len(shares) * len(text) * math.log2(base))
            if _decoded(text, _BASE32[0], 5) and all(part == (first, last) or re.fullmatch(_LABEL, token[slice(*part)]) or all(explained[slice(*part)]) for part in parts):
                for index in places:  # valid base32: 5 bits for each character, whatever its case
                    limits[index] = min(limits[index], 5.0)
                if _is_mixed(text):
                    limits[last - 1] = min(limits[last - 1], 5.0 - len(text) * 5 % 8)
    for values in _BASE85:  # whatever the letters are: base85 can come out without capital or without small ones
        for skipped in range(5):
            blocks = [_in_base85(token[start:start + 5], values) for start in range(skipped, len(token), 5)]
            for valid, group in groupby(range(len(blocks)), lambda index: blocks[index] is not None):
                numbers = list(group)
                shares = _all_shares(b"".join(blocks[index] or b"" for index in numbers), doubtful=not _is_mixed(token)) if valid and len(numbers) > 2 else []
                for order, index in enumerate(numbers if shares else ()):
                    places = list(range(skipped + index * 5, min(skipped + index * 5 + 5, len(token))))
                    share = shares[order * 4:order * 4 + 4]
                    if min(share) < 1:
                        lower(places, sum(share) * 8)


def _decoded(part: str, values: dict[str, int], bits: int) -> bytes | None:
    """The bytes that ``part`` encodes, or None if its length or its last character shows that it encodes none."""
    if not part or not all(item in values for item in part):
        return None
    size, empty = divmod(len(part) * bits, 8)
    number = _number(part, values, 1 << bits)
    return (number >> empty).to_bytes(size, "big") if empty < bits and number % (1 << empty) == 0 else None


def _is_mixed(part: str) -> bool:
    return any(map(str.islower, part)) and any(map(str.isupper, part))


# These expressions must fit a text in one way only. With two ways for each label, the time would double with every label.
_LABEL = r"(?:[A-Za-z][a-z]{0,9}|[A-Z]{2,10})\d{0,2}"
_WORD_LABEL = "(?:[A-Za-z][a-z]{2,9}|[A-Z]{3,10})"  # next to other signs, as in "key={", shorter ones are often random
_ANY = f"[-_{re.escape(_EDGES)}]+"
_LABELS_BEFORE = re.compile(rf"(?:{_LABEL}[-_.: =]+|{_WORD_LABEL}{_ANY})+")
# The same for the end, written backwards. So one pass from the end is enough, instead of a search from every place.
_LABELS_BEHIND = re.compile(rf"(?:(?:[a-z]{{2,9}}[A-Za-z]|[A-Z]{{3,10}}){_ANY}|\d{{0,2}}(?:[a-z]{{0,9}}[A-Za-z]|[A-Z]{{2,10}})[-_.: =]+)+")


def _alone(token: str, first: int, last: int, explained: list[bool]) -> bool:
    return all(not 0 <= index < len(token) or explained[index] or token[index] in _SEPARATORS for index in (first - 1, last))


def _without_labels(token: str, first: int, last: int, explained: list[bool]) -> tuple[int, int]:
    """The part without words such as ``my_`` at its edges. Exactly 16 or 32 encoded bytes stay as they are, and so do groups of equal length."""
    part = token[first:last]
    groups = re.split("[-_.: ]", part)
    regular = (len(groups) > 3 and len(set(map(len, groups[:-1]))) == 1 and len(groups[-1]) <= len(groups[0])
               and len({item for item in part if not item.isalnum()}) == 1)  # a licence key uses one kind of separator
    if regular or len(part) in (22, 43) and _alone(token, first, last, explained) and _is_mixed(part) and _decoded(part, _BASE64, 6):
        return first, last
    begin, end = first, last  # the whole words at the edges, also if the part begins or ends inside one
    while begin and token[begin - 1].isalnum():
        begin -= 1
    while end < len(token) and token[end].isalnum():
        end += 1
    for place in (begin, first):
        before = _LABELS_BEFORE.match(token, place, last)
        first = max(first, before.end()) if before else first
    turned, size = token[::-1], len(token)
    for place in (end, last):
        behind = _LABELS_BEHIND.match(turned, size - place, size - first)
        last = min(last, size - behind.end()) if behind else last
    return first, last


# --------------------------------------------------------------------------- the result
def _separators_count(part: str) -> bool:
    """Whether "-" and "_" in ``part`` are characters of base64 and not separators between groups."""
    groups = re.split("[-_]", part)
    regular = len(groups) > 2 and len(set(map(len, groups[:-1]))) == 1
    return not regular and (len(groups) - 1) * 5 <= len(part) and _is_mixed(part)


def _entropy(part: str, limits: list[float]) -> float:
    """Bits of ``part`` as random characters. Each section counts in the smallest format that contains it."""
    separators = " .:" if _separators_count(part) else _SEPARATORS
    encoded = [(character, limit) for character, limit in zip(part, limits) if character not in separators]
    text = "".join(character for character, _ in encoded)
    values, bits = (_BASE64, 6) if _is_mixed(text) else (_BASE32[0], 5)
    raw = _decoded(text, values, bits)
    states: dict[int, tuple[float, float]] = {}  # format: (bits needed, bits that count)
    for character, limit in zip(part, limits):
        if character in separators:
            continue
        other = min(states.values(), default=(-_NEW_SECTION, 0.0))
        after = {index: (before[0] + bits, before[1] + min(bits, limit)) for index, (letters, bits) in enumerate(_FORMATS) if character in letters
                  for before in [min(states.get(index, (math.inf, 0.0)), (other[0] + _NEW_SECTION, other[1]))]}
        if character in _SEPARATORS:  # it can also separate two sections, and is worth nothing then
            for index, (needed, worth) in states.items():
                after[index] = min(after.get(index, (math.inf, 0.0)), (needed + _SEPARATOR_INSIDE, worth))
        states = after
    counted = min(states.values(), default=(0.0, 0.0))[1]
    if raw is None:
        return counted
    used = 8 * len(raw) - bits * (len(encoded) - 1)  # bits of the last character. The rest of it is empty
    return min(counted, sum(min(bits, limit) for _, limit in encoded[:-1]) + used * min(1.0, encoded[-1][1] / bits))


def _largest_random_part(token: str, limits: list[float]) -> float:
    size, turned = len(token), token[::-1]
    parts, turned_parts = _pattern_parts(token), _pattern_parts(turned)
    explained, usual = [False] * size, [_bits(token)] * size
    for form, bits in (("[A-Z2-7]{16,}|[a-z2-7]{16,}", 5.0), ("[0-9a-f]{16,}|[0-9A-F]{16,}", 4.0)):  # a section of base32 or hexadecimal inside another format
        for found in re.finditer(form, token):
            if bits == 4 or sum(map(str.isdigit, found[0])) > 1 and (found[0].isupper() or usual[0] > 6):
                usual[slice(*found.span())] = [min(usual[0], bits)] * len(found[0])
    before = [0.0, *accumulate(usual)]
    for start in range(size):  # only the longest one counts, because it contains the others
        end = max((end for end, bits in parts[start] if before[end] - before[start] - bits >= _CLEAR), default=start)
        explained[start:end] = [True] * (end - start)
        end = max((end for end, bits in turned_parts[start] if before[size - start] - before[size - end] - bits - 1.0 >= _CLEAR), default=start)
        explained[size - end:size - start] = [True] * (end - start)
    for found in re.finditer("(?<=[A-Za-z0-9+/_-]{16})(?:={2,}|=(?![A-Za-z0-9+/=]))", token):  # padding inside the token
        explained[slice(*found.span())] = [True] * len(found[0])
    judged: dict[int, int] = {}
    _limit_encoded(token, limits, explained, judged)
    turned_limits, turned_explained = limits[::-1], explained[::-1]
    _limit_encoded(turned, turned_limits, turned_explained, {size - 1 - index: length for index, length in judged.items()}, turned=True)
    limits[:], explained[:] = turned_limits[::-1], turned_explained[::-1]
    _limit_whole(token, limits, explained)
    most = _limit_identifiers(token, limits, explained)
    _limit_hidden_uuids(token, limits, explained)
    # What each character can add at most. A separator adds nothing, except in base64, which has small and capital letters.
    nothing = " .:" if _is_mixed(token) else _SEPARATORS
    together = [0.0, *accumulate(0.0 if item in nothing else min(limit, _MOST_BITS) for item, limit in zip(token, limits))]
    largest, counted = 0.0, {}
    for open_part, group in groupby(range(size), lambda index: not explained[index]):
        places = list(group)
        if not open_part:
            continue
        begin, stop, turned_costs = places[0], places[-1] + 1, {}
        for start in places:
            if together[stop] - together[start] <= largest:
                break  # what begins later is shorter
            candidates, formats = [], list(_FORMATS)
            for end in range(start + 1, stop + 1):
                formats = [item for item in formats if token[end - 1] in item[0]]
                if not formats:
                    break
                candidates.append((end, formats))
            costs = None
            for end, formats in reversed(candidates):  # the longest first: mostly, it already is the largest, and the others need no look
                if together[end] - together[start] <= largest:
                    break
                written = (end - start) * min(item[1] for item in formats)  # the entropy is never larger
                if written <= largest:
                    continue
                part = token[start:end]
                needed = written * (_HEXADECIMAL if any(item[1] <= 4 for item in formats) else _ONE_CASE if part in (part.lower(), part.upper()) else _MIXED_CASE)
                costs = costs or _pattern_costs(parts, start, stop)
                if costs[end] < needed:
                    continue
                if end not in turned_costs:
                    turned_costs[end] = _pattern_costs(turned_parts, size - end, size - begin)
                if turned_costs[end][size - start] + 1.0 < needed:
                    continue
                # A separator next to the rest of the token only separates.
                area = start + (start > 0 and part[0] in _SEPARATORS), end - (end < size and part[-1] in _SEPARATORS)
                passed = []
                while area not in counted:  # many candidates lead to the same area, which is looked at once
                    passed.append(area)
                    first, last = area
                    part = token[first:last]
                    first, last = first + len(part) - len(part.lstrip(_EDGES)), last - len(part) + len(part.rstrip(_EDGES))
                    area = _without_labels(token, first, max(first, last), explained)
                    if area == passed[-1]:  # labels and punctuation came in any order, for example "token={my_...}"
                        possible = together[area[1]] - together[area[0]]
                        counted[area] = _entropy(token[slice(*area)], limits[slice(*area)]) if possible > largest else 0.0
                counted.update(dict.fromkeys(passed, counted[area]))
                largest = max(largest, counted[area])
    return min(largest, most)


@lru_cache(maxsize=16)
def strength(token: str) -> float:
    """Estimated entropy in bits of the largest part that no pattern explains. See the note at the top.

    Only the first ``LONGEST`` characters are looked at, so that the time stays limited. Characters outside printable ASCII are worth nothing.
    """
    token = "".join(item if " " <= item <= "~" else " " for item in token[:LONGEST])
    written = GENERATED_FORMAT.search(token)
    if written:  # the beginning is fixed, and the check characters follow from the content. This only ever lowers the result
        return max(map(strength, (token[:written.start()], written[1], token[written.end():])))
    without_padding = token.rstrip("=")
    if not without_padding or len(without_padding) == len(token) or re.fullmatch("[A-Za-z0-9+/_.: -]+", without_padding):
        return _assess(without_padding)
    return min(_assess(token), _assess(without_padding))  # in base85, "=" is a character like others


def _assess(token: str) -> float:
    token, limits = _plain_uuids(token)
    joined, most = re.sub("[-_.: ]", "", token), math.inf
    if re.fullmatch("[0-9a-f]+|[0-9A-F]+", joined):  # hexadecimal groups: they stay one part, and the separators are worth nothing
        most = _limit_identifiers(token, [_FREE] * len(token), [False] * len(token))  # a UUID with a date behind it, for example
        _limit_hidden_uuids(token, limits, [False] * len(token))  # several of them with a sign in between
        limits = [limit for character, limit in zip(token, limits) if character not in _SEPARATORS]
        token = joined
    return round(min(most, _largest_random_part(token, limits)), 6)  # 128 must not become 127.99999999999999
