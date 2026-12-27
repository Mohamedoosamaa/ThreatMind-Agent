"""The assessment of a token takes a short, predictable time, whatever the token looks like."""
import base64
import gc
import random
import re
import statistics
import string
import time

import pytest

from _sample_tokens import sample_token
from treatmind_security_engine.agent import sign_in, token_strength
from treatmind_security_engine.agent.token_strength import LONGEST, strength

# Seconds. The slowest input takes about a third of this on the machine that these limits were chosen on, so that slower ones pass too.
LIMITS = {32: 0.1, 64: 0.2, 128: 0.4, 192: 0.7, 256: 1.0}
LETTERS, BASE85 = string.ascii_letters + string.digits, string.digits + string.ascii_letters + "!#$%&()*+-;<=>?@^_`{|}~"


def inputs(size):
    """The same ones in every run."""
    chooser = random.Random(size)

    def pick(characters, count=size):
        return "".join(chooser.choice(characters) for _ in range(count))

    def repeat(text):
        return (text * (size // len(text) + 1))[:size]

    def labels(separators, lengths, tail=""):
        text = "".join(chooser.choice(separators) + pick("bcdfghjklmnpqrstvwxz", chooser.choice(lengths)) for _ in range(size))
        return text[:size - len(tail)] + tail
    return {
        "random letters and digits": pick(LETTERS), "random small letters and digits": pick(string.ascii_lowercase + string.digits), "random hexadecimal": pick("0123456789abcdef"), "random digits": pick(string.digits),
        "repeated hexadecimal": repeat("deadbeef01"), "repeated 32 hexadecimal digits": repeat("9d1f0c7be25a83c6417fb08e6d3529ca"), "UUIDs in a row": repeat("7c9e6679-7425-40de-944b-e07fc1f90ae7-"),
        "random base85": pick(BASE85), "text in base85": base64.b85encode(b"ThreatMind dashboard " * 20).decode()[:size], "repeated base85": repeat("a!B2~"), "zeros in base85": repeat("0" * 5), "Ascii85 signs": repeat("!\"#$%"),
        "letter, sign": repeat("a!"), "letters and digits in turn": repeat("A2"), "small and capital in turn": repeat("aB"), "a-1-": repeat("a-1-"), "two characters, hyphen": "-".join(pick(LETTERS, 2) for _ in range(size))[:size],
        "three characters, underscore": "_".join(pick(LETTERS, 3) for _ in range(size))[:size], "only separators": repeat("-_.: "), "only brackets": repeat("{}"), "one character": "x" * size,
        "labels": labels("-", [3]), "labels, then random": labels("-", [3], pick(LETTERS, 16)), "labels of one letter": labels("-", [1], "9!"), "labels with many signs": labels("-_{ .=", [1, 2, 3, 3, 4, 7]),
        "text in base64": base64.b64encode(b"ThreatMind dashboard token " * 10).decode()[:size], "base64 three times": base64.b64encode(base64.b64encode(base64.b64encode(chooser.randbytes(110)))).decode()[:size],
        "broken base64": (pick(LETTERS + "+/", size - 10) + "=*=!=%=^=="), "broken base32": repeat("A1B8C9D0"), "padding everywhere": repeat("aaaaaaaaaaaaaaaa="), "printable characters": pick("".join(map(chr, range(33, 127))))}


KINDS = list(inputs(32))


def seconds(token, runs=5):
    """The median, each run without the stored result. Two of five runs may be disturbed by other programs without changing it."""
    times, collecting = [], gc.isenabled()
    gc.disable()
    try:
        for _ in range(runs):
            strength.cache_clear()
            began = time.perf_counter()
            strength(token)
            times.append(time.perf_counter() - began)
    finally:
        if collecting:
            gc.enable()
    return statistics.median(times)


@pytest.mark.parametrize("size", LIMITS)
@pytest.mark.parametrize("kind", KINDS)
def test_every_kind_of_input_is_assessed_within_the_limit(kind, size):
    token = inputs(size)[kind]
    assert len(token) == size and seconds(token) < LIMITS[size]


@pytest.mark.parametrize("kind", KINDS)
def test_the_expensive_steps_are_not_repeated(kind, monkeypatch):
    """Independent of the machine: how often the expensive parts run for the longest token."""
    calls = {name: 0 for name in ("_entropy", "_pattern_costs", "_pattern_parts", "_without_labels", "_byte_shares")}

    def counted(name, original):
        def call(*arguments, **options):
            calls[name] += 1
            return original(*arguments, **options)
        return call
    for name in calls:
        monkeypatch.setattr(token_strength, name, counted(name, getattr(token_strength, name)))
    strength.cache_clear()
    strength(inputs(LONGEST)[kind])
    strength.cache_clear()
    # Measured at most: 924, 399, 6, 1792 and 532. Before the assessment became faster, "_entropy" ran up to 3979 times and "_without_labels" 5239 times.
    assert calls["_entropy"] <= 1200 and calls["_pattern_costs"] <= 600 and calls["_pattern_parts"] <= 12 and calls["_without_labels"] <= 3000 and calls["_byte_shares"] <= 700, calls


@pytest.mark.parametrize("label", ["-qzx", "-Q", "_Zq1", "{qzx", "={QZX", ". qz"])
def test_the_time_does_not_double_with_every_label(label):
    """Found while version 7 was made: an ambiguous expression took 0.6 seconds for 20 labels, and would have taken minutes for 30.

    The number of labels grows in small steps, so that such an error fails here within seconds instead of blocking the run."""
    chooser = random.Random(7)
    most = (LONGEST - 20) // len(label)
    changed = ["".join(chooser.choice("bcdfghjklmnpqrstvwxz") if sign == "q" else chooser.choice("BCDFGHJKLMNPQRSTVWXZ") if sign == "Q" else sign for sign in label) for _ in range(most)]
    for count in (*range(12, min(most, 32), 2), most):
        for tail in ("9x7!", "K7pQ2mZx9RtW4vB8"):
            token = "".join(changed[:count]) + tail
            limit = next(LIMITS[size] for size in LIMITS if len(token) <= size)
            assert seconds(token, runs=1) < limit or seconds(token, runs=3) < limit, count


@pytest.mark.parametrize("name", [name for name, value in vars(token_strength).items() if isinstance(value, re.Pattern)])
def test_no_expression_takes_exponential_time(name):
    """Each expression alone, forwards and backwards. The whole assessment reaches the slow case of an expression only with some tokens."""
    expression = getattr(token_strength, name)
    for label in ("-abc", "-A", "-a", "_Zq1", "{abc", "={ABC", ". ab", "a", "A", "1", "-", "="):
        for tail in ("", "9x7!", "!", "K7pQ2mZx9RtW4vB8"):
            for count in (*range(12, 41, 2), LONGEST // len(label)):
                for text in (label * count + tail, (label * count + tail)[::-1]):
                    text = text if isinstance(expression.pattern, str) else text.encode()
                    times = []
                    while len(times) < 3 and (not times or times[-1] >= 0.1):  # measured: at most 0.002. Only a slow one is measured again.
                        began = time.perf_counter()
                        expression.search(text), expression.match(text), expression.fullmatch(text)
                        times.append(time.perf_counter() - began)
                    assert min(times) < 0.1, (label, count, tail)


def test_only_the_supported_length_is_assessed_and_longer_tokens_are_refused_at_once():
    strong = "".join(sample_token(str(number)) for number in range(8))
    assert strength(strong) == strength(strong[:LONGEST]) and sign_in.validate_token(strong[:LONGEST])
    began = time.perf_counter()
    for token in (strong[:LONGEST + 1], "a" * 5_000_000, "-abc" * 1_000_000):
        with pytest.raises(ValueError, match="must be configured as 32-256 ASCII characters"):
            sign_in.validate_token(token)
    assert time.perf_counter() - began < 1


def test_a_second_call_costs_nothing():
    """The start command and the server check the same token one after the other."""
    token = sample_token("again")
    strength(token)
    began = time.perf_counter()
    for _ in range(1000):
        strength(token)
    assert time.perf_counter() - began < 0.1


# Measured with version 6, before the assessment became faster. The results must stay the same.
BEFORE = {
    "random letters and digits, 32": 190.534282, "random small letters and digits, 32": 165.4376, "random hexadecimal, 32": 128, "random digits, 32": 106.301699,
    "repeated hexadecimal, 32": 0, "repeated 32 hexadecimal digits, 32": 128, "UUIDs in a row, 32": 112, "random base85, 32": 210.235379, "text in base85, 32": 2.406625,
    "repeated base85, 32": 0, "zeros in base85, 32": 0, "Ascii85 signs, 32": 0, "letter, sign, 32": 0, "letters and digits in turn, 32": 0, "small and capital in turn, 32": 0,
    "a-1-, 32": 0, "two characters, hyphen, 32": 130.992319, "three characters, underscore, 32": 142.900711, "only separators, 32": 0, "only brackets, 32": 0, "one character, 32": 0,
    "labels, 32": 6, "labels, then random, 32": 113.12973, "labels of one letter, 32": 51.704837, "labels with many signs, 32": 18.801759, "text in base64, 32": 14.101319,
    "base64 three times, 32": 107.175534, "broken base64, 32": 130.992319, "broken base32, 32": 0, "padding everywhere, 32": 0, "printable characters, 32": 203.665524,
    "random letters and digits, 64": 381.068564, "random small letters and digits, 64": 323.73835, "random hexadecimal, 64": 256, "random digits, 64": 212.603398,
    "repeated hexadecimal, 64": 0, "repeated 32 hexadecimal digits, 64": 0, "UUIDs in a row, 64": 36, "random base85, 64": 420.470759, "text in base85, 64": 0, "repeated base85, 64": 0,
    "zeros in base85, 64": 0, "Ascii85 signs, 64": 0, "letter, sign, 64": 0, "letters and digits in turn, 64": 0, "small and capital in turn, 64": 0, "a-1-, 64": 0,
    "two characters, hyphen, 64": 256.030441, "three characters, underscore, 64": 285.801423, "only separators, 64": 0, "only brackets, 64": 0, "one character, 64": 0, "labels, 64": 6,
    "labels, then random, 64": 6, "labels of one letter, 64": 19.709567, "labels with many signs, 64": 32.903078, "text in base64, 64": 0, "base64 three times, 64": 216,
    "broken base64, 64": 324, "broken base32, 64": 0, "padding everywhere, 64": 0, "printable characters, 64": 413.900903, "random letters and digits, 128": 762.137128,
    "random small letters and digits, 128": 659.0316, "random hexadecimal, 128": 512, "random digits, 128": 425.206796, "repeated hexadecimal, 128": 0,
    "repeated 32 hexadecimal digits, 128": 0, "UUIDs in a row, 128": 0, "random base85, 128": 834.371662, "text in base85, 128": 0, "repeated base85, 128": 0, "zeros in base85, 128": 0,
    "Ascii85 signs, 128": 0, "letter, sign, 128": 0, "letters and digits in turn, 128": 0, "small and capital in turn, 128": 0, "a-1-, 128": 0, "two characters, hyphen, 128": 14,
    "three characters, underscore, 128": 571.602846, "only separators, 128": 0, "only brackets, 128": 0, "one character, 128": 0, "labels, 128": 6, "labels, then random, 128": 112,
    "labels of one letter, 128": 4.70044, "labels with many signs, 128": 426.240407, "text in base64, 128": 0, "base64 three times, 128": 432, "broken base64, 128": 708,
    "broken base32, 128": 0, "padding everywhere, 128": 0, "printable characters, 128": 814.662095,
}


@pytest.mark.parametrize("name", BEFORE)
def test_the_results_are_the_same_as_before(name):
    kind, _, size = name.rpartition(", ")
    assert strength(inputs(int(size))[kind]) == pytest.approx(BEFORE[name], abs=2e-6)


if __name__ == "__main__":  # the table of the report: PYTHONPATH=. python tests/test_token_performance.py
    print("| Input, median of 5 in ms | " + " | ".join(map(str, LIMITS)) + " |\n|---" + "|---" * len(LIMITS) + "|")
    for kind in KINDS:
        print(f"| {kind} | " + " | ".join(f"{seconds(inputs(size)[kind]) * 1000:.0f}" for size in LIMITS) + " |")
