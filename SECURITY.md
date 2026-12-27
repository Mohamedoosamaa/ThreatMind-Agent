# Security

## Reporting a weakness

Please do not describe a weakness in a public issue. If the *Security* tab of this repository offers **Report a vulnerability**, use it.
Otherwise open an issue that only says that you want to report something, without details, and wait for a private contact.

Only the newest state of `main` receives fixes. There are no released versions yet.

## What TreatMind protects, and what it does not

| Area | Protection | Limit |
|---|---|---|
| Users | One dashboard token for one user | No separate users. Whoever has the token sees and does everything |
| Sign-in | Guessable tokens are refused, a generated one has 256 random bits, and wrong attempts are limited for every token | New browsers and programs may have to wait during an attack |
| Dashboard | Only on this machine, plain HTTP, sessions of 8 hours. The session cookie alone opens no data | Whoever can read the memory or variables of your programs can read the token |
| Files | Databases, reports and audit copies are readable for their owner only | Not encrypted. On Windows, files keep the rights of their folder |
| Keys | Each tool and the programs it starts get their own keys only | No protection from a hostile program under the same user account |
| Tools | Approvals, consents, audit records, and a limit for each tool | Eight tools are limited only by their arguments. The limits are described in `docs/PLATFORM_ARCHITECTURE.md` |

TreatMind does not make an attack on a system legal. Test only what you are allowed to test.

## The dashboard token

Make one, and keep it like a password:

```bash
export TREATMIND_DASHBOARD_TOKEN="$(treatmind-web-dashboard --new-token)"
```

In Windows PowerShell:

```powershell
$env:TREATMIND_DASHBOARD_TOKEN = (treatmind-web-dashboard --new-token)
```

To change it, or to replace one that is refused, do the same and start the dashboard again. All sessions and known browsers end, programs need the new token, and no data is lost.

### Which tokens are accepted

The same check applies to the command, to `create_dashboard_server()` in Python, and to the part that checks sign-ins. There is no switch that turns it off. A token
must meet all of these:

1. It has 32 to 256 ASCII characters and no control characters, for example no line break. Anything else is refused at once, without an assessment. So the time stays short:
   below a second for the slowest token of 256 characters.
2. If it contains hexadecimal, base32, base58, base64, base85 or a large decimal number, the encoded bytes are assessed, not their characters. Text, counters, equal steps,
   repetitions and small numbers in them count nothing. The same goes for hexadecimal and base64 written backwards.
3. After all clearly recognizable words, frequent passwords, names, dates, years, numbers, repetitions and keyboard or alphabet sequences are taken out, one connected
   part with an estimated entropy of **at least 128 bits** is left.
4. That part does not look like text or another pattern: describing it as a pattern must need at least 1.07 times as many bits as describing it as random
   characters (1.2 times without mixed small and capital letters, 0.9 times for digits and hexadecimal characters).

**Entropy is not length.** Four different things are easily mixed up:

| Term | Meaning | A random UUID (version 4) as an example |
|---|---|---|
| Characters | How long the token is. TreatMind only uses this for rule 1 | 36 |
| Encoded length | What the characters could hold. A hexadecimal digit holds 4 bits | 32 digits, 128 bits |
| Fixed or reserved bits | Given by the format, the same for everybody: separators, padding, version and variant | 4 hyphens, and 6 of the 128 bits |
| **Entropy** | The bits that were really chosen at random. **Only these count** | **122 bits, so it is refused** |

**The lowest reading counts.** Often more than one encoding fits. For example, `ABCDEFGH` can be base32 or base64, and base32 means the same in capital and small letters. TreatMind tries
every encoding that fits, and in every one it looks for text, patterns, UUIDs and ULIDs. The lowest result counts, not the most favorable one. If only the number of
characters differs, the lower value counts for valid base32 too. An encoding that finds nothing special does not lower a strong token.

**A UUID that is recognized is refused, whatever its version and its time.** Only the form decides: a version from 1 to 8 and the usual variant, with or without groups, in the usual order of the bytes or
in the one of Windows. A time is never "implausible": also a UUID from 1970 or from the year 9000 is a UUID.

| Version | Random bits at most | The rest |
|---|---|---|
| 1 and 6 | 14 | time and network card |
| 2 | 6 | time, account and network card |
| 3 and 5 | 122 | calculated from a name, so whoever knows the name knows all of it |
| 4 | 122 | version and variant |
| 7 | 74 | time |
| 8 | 122 | up to the program that made it |

An ULID has 80 random bits, at any time. Two UUIDs of version 1, 2 or 6 together are not enough either. (While this check was developed, it accepted a UUID in small base32, and later UUIDs without groups
whose time was before 1995 or after 2049. Tests cover both.)

**When is a UUID or an ULID recognized?** Not always. It depends on what stands beside it:

| Beside the UUID | Example | Recognized? |
|---|---|---|
| Nothing, padding, capital or small letters, other groups | `7C9E6679…`, `7c9e-6679-…` | Yes, in the encodings of rule 2 |
| A sign (`-`, `_`, `.`, `:`, `=`, a space, a bracket, a quotation mark) and then a label, a date, an address or up to 9 other characters | `my_…`, `acme-…`, `…_20261224`, `key="…"` | Yes. What stands beside it counts nothing. In base85, only up to 4 other characters |
| A sign, and then more unknown characters | `Kq7xZ2pW9mLr4_…` | Not as a whole. The other characters count as random, so the token can be accepted |
| A word that TreatMind knows, **without** a sign | `treatmind…`, `dashboard…` | Yes |
| **Unknown letters or digits directly attached, without a sign** | `acme…`, `xq…`, `ab7…` | **No, not reliably.** Such a token is often accepted, although it has only the bits of the UUID |
| Another alphabet or form | base62, written backwards, the old Microsoft variant, encrypted | No |

So the check catches the usual ways to use a UUID as a token. It is no proof that a token contains none.

**32 random bytes are 256 bits,** in hexadecimal, base32 and base64. Base64 writes them with 43 characters. The first 42 hold 6 bits each, 252 together, and the last one holds the remaining
4. The 43 characters could hold 258 bits, but 2 of them are always empty and do not count. In base58 and base85, up to 3 in 100 bits too
many are counted, because these characters cannot be told from other random ones. That does not lift a whole number of bytes over the limit.

Each random character counts with the smallest usual format of its own section: 4 bits for a hexadecimal digit, also next to other characters, 3.3 for a digit, about
5.2 for small letters with digits, 6 for small and capital letters with digits. Separators between groups, padding, short labels such as `my_`, and the beginning and the
check characters of a generated token count nothing.

| Token | Entropy in bits | Result |
|---|---|---|
| `treatmind-web-dashboard --new-token` | 256 | Accepted |
| `python -c "import secrets; print(secrets.token_urlsafe(32))"`, as the README said before | 256 | Accepted |
| `openssl rand -hex 32` | 256 | Accepted |
| 32 random letters and digits from a password manager | 191 | Accepted |
| `openssl rand -hex 16`, also with a name in front, for example `treatmind_` | 128 | Accepted, except for about 1 in 5, see below. **Better: `openssl rand -hex 32`** |
| A random UUID (version 4), with or without hyphens, or with a name in front | 122 | **Refused**, also in base32, base58, base64, base85 or as a number |
| Every other UUID, for example version 7 with a time | 6 to 122, see above | Refused |
| An ULID, which contains a time | 80 | Refused |
| `ThreatMind dashboard token 2026!`, the numbers 0 to 31 and other predictable content in one of the encodings above | far below 128 | Refused, also when it is written like a generated token |
| 32 random digits | 106 | Refused. At least 39 are needed |
| `ThreatMind-Dashboard-Token-2026-12-24`, sentences, names, dates, `P4ssw0rd` spellings | far below 128 | Refused |
| Random words, for example eight from a list | counted as 0 | Refused, although many random words can be strong: the program cannot tell them from a sentence |

**About 1 in 5 tokens of 16 random bytes are refused.** By chance, 3 in 16 of them have exactly the form of some UUID. Nobody can tell them apart, so the lower value counts. This is intended:
accepting them would mean accepting every UUID that is written without groups. Use `--new-token` or 32 random bytes, for example `openssl rand -hex 32`.

**How reliable is that?** It is an estimate, not a proof. It can show that a token is weak. It can never show that a token was chosen at random. **Four different things:**

| Term | What it says | What TreatMind knows about your token |
|---|---|---|
| Form | How the token is written | Checked. Everybody can write it that way |
| Estimated entropy | How many bits no known pattern explains | Checked, at least 128. This is an upper limit for the patterns that TreatMind knows |
| Origin | Whether a secure random generator made it | **Unknown,** for every token, also for one from `--new-token`. TreatMind stores no record of the tokens it makes |
| Real security | Whether nobody else can know or guess it | **Unknown.** It depends on the origin and on how you keep the token |

These weak tokens are **accepted**, because nobody can tell them from random ones, or because they are written in a way that is not decoded:

- the hash of a password, for example its SHA-256 or a bcrypt text, a signature, and everything else that a program calculates from something you can guess;
- the output of a random generator with a known or guessable start value;
- text or UUIDs in rare alphabets such as base62, and encrypted or compressed text;
- a UUID that is not recognized, see the table above;
- random characters that somebody else knows, for example from a web page or a published key, and some that a person typed at random.

**Your part:** use `--new-token`, or another generator that is made for keys. Do not calculate a token from a name, a password or a time, and do not use an example from a document.

Measured with fragments of existing texts in five to eight spellings each, and with constructed content:

| Sample | Accepted by mistake |
|---|---|
| English licences and program documents | 7 of 10,500, mostly with a random digit after every single word, or lists of abbreviations |
| Texts in 22 other languages | 69 of 8,800, mostly Vietnamese, Polish and Slovak |
| Texts, counters and repetitions in 23 spellings of the encodings in rule 2 | 0 of 4,600 |
| UUIDs of all 8 versions with any time, in 30 spellings, alone or with names, dates, numbers and addresses beside them | 0 of 56,700, none has more bits than the table above says |
| Random tokens with less than 128 bits, in 17 formats, and in quotation marks or brackets | 0 of 36,500 |

In the other direction, some strong tokens are refused, because they contain a pattern by chance:

| Strong token | Refused |
|---|---|
| 32 random bytes in hexadecimal, base32 or base64. `--new-token` checks that before it prints a token | about 1 in 1,000 |
| 20 to 24 random bytes, or 32 letters and digits | about 1 in 100 or fewer |
| 32 random printable characters | about 1 in 35 |
| 32 random small letters with digits | about 1 in 90 |
| 16 random bytes in hexadecimal | about 1 in 5 |
| A name with 16 random bytes in base32 or base64, for example `token_urlsafe(16)` | about 1 in 4 to 1 in 3. More than one encoding fits |

If that happens to you, make a new one.

### The form of a token is no proof of its origin

A token from `--new-token` begins with `tmd1_` and ends with 8 check characters. They only help to notice a typing error; the start then shows a note. **Everybody can calculate
them for any content,** because the rule is public and contains no secret. So the form shows neither who made a token nor how strong it is, and TreatMind trusts no token
for it: the same strength check and the same limits apply to every token.

### Limits for wrong attempts

They apply to **every** token, also to generated ones:

| Counter for wrong attempts | Shared by | At once | Then |
|---|---|---|---|
| New browsers | all browsers without a valid cookie of an earlier sign-in | 10 | 1 in 6 seconds |
| Known browser | nobody; each has its own for 30 days | 10 | 1 in 6 seconds |
| Programs | all programs that send the token | 100 | 1 in a second |

A right token uses nothing up. While a counter is empty, new sign-ins of that kind have to wait, **even with the right token.** Otherwise guessing could go on, and the answer
would tell whether a guess was right. During an attack from this machine, these go on working: sessions, live streams, and browsers that signed in before. A new browser and
programs that send the token with each request may have to wait.

## Sessions and other programs on this machine

Browsers send the cookies of `127.0.0.1` to **every** port of `127.0.0.1`. If you open a page of another local program while you are signed in, that program receives the session cookie of the
dashboard. **No property of a cookie prevents this:** `HttpOnly` hides it from scripts, `SameSite=Strict` treats all ports as the same site, `Path` limits only the address, and `Secure` needs
HTTPS and does not look at the port either.

**So the cookie alone opens nothing.** At the sign-in, the console gets a second secret and keeps it in the storage of its page. Browsers separate that storage by port. The console sends the secret with
every request, in the header `X-TreatMind-Page`.

| Somebody has | What the dashboard gives |
|---|---|
| Only the session cookie | The program files of the console, which contain no data. No data, no live stream, no report, no action |
| Only the second secret, or the secret of another session | Nothing |
| Both | The session |
| The dashboard token, for programs | Everything, as before. They need no cookie and no second secret |

**No other page can show the dashboard inside itself** and trick you into clicking on it. Every answer forbids it twice, with `frame-ancestors 'none'` and with `X-Frame-Options: DENY`. In
Chromium, tests confirm that each of the two is enough alone.

The secret reaches the page in the part of the address behind `#`, which browsers send to no server. The page removes it from the address at once. Signing out deletes it.

**What remains:**

- A hostile program under your user account can read the files of your browser, where cookies and page storage are kept, or the memory of the browser. Nothing in the dashboard prevents that.
- Script that runs inside the console could read the secret. The rules against foreign script (`Content-Security-Policy`) and tests with hostile content reduce that risk.
- After the dashboard has stopped, another program can use its port and show an imitated sign-in page. The old session is worthless then, but **do not enter the token** if you did not start the dashboard.
- The other program can delete or overwrite the cookie. Then you have to sign in again.
- It also receives the cookie that gives a known browser its own counter for wrong attempts, if you open its address `/login`. That cookie opens nothing.

A browser profile of its own for the dashboard removes the exposure of the cookies completely, because the other pages are then opened elsewhere. The separation was tested in Chromium. Firefox and Safari follow the
same standard for page storage, but were not tested.

## Known weaknesses in packages

`requirements/known-advisories.json` lists published weaknesses without a usable update, with the reason why each one is accepted for now and a date for the
next review. The workflow *security* fails for every other one.
