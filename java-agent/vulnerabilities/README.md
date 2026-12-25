# The list of known vulnerabilities

The scripts here list every publicly known vulnerability that is about Java, and say for each kind of them what the agent does. The result for readers is [VULNERABILITIES.md](../docs/VULNERABILITIES.md). This page is for somebody who wants to build the list, look something up in it, or repair it.

## Build it

You need Python 3.11 or newer, git and a connection to the internet. No package has to be installed.

```sh
python3 java-agent/vulnerabilities/download.py /tmp/known          # about 300 MB
python3 java-agent/vulnerabilities/build.py /tmp/known list.csv    # takes a minute or two; also rewrites cells.tsv
python3 java-agent/vulnerabilities/cards.py                        # rewrites VULNERABILITIES.md
```

The list itself is not in the repository, because anybody can build it. The daily run of the workflow [vulnerabilities.yml](../../.github/workflows/vulnerabilities.yml) keeps it as an artifact.

To look up a vulnerability, search for its number:

```sh
grep '^CVE-2021-44228,' list.csv
```

The line shows the product, the cause, the operation and the name of the card. The card `lookup`, for example, is [VULNERABILITIES.md#lookup](../docs/VULNERABILITIES.md#lookup). For a vulnerability that CISA lists as exploited, the last part of that page also says what the agent does about this very one. Entries without a CVE number begin with the address of the page they come from.

## The files

| File | What it is |
|---|---|
| `download.py` | Fetches the public sources. |
| `sources.py`, `products.py`, `labels.py` | Read what was fetched, decide what is about Java, and give each vulnerability its two labels. |
| `products.toml` | Which products are Java, which are not, and which are so in part. Written by hand. |
| `build.py` | Puts the list together and counts it. With `--check` it is the daily run. |
| `corrections.tsv` | Vulnerabilities that the scripts got wrong. Written by hand. |
| `cells.tsv` | How many vulnerabilities each pair of cause and operation has. Written by `build.py`. |
| `cards.toml` | The cards. Written by hand. |
| `exploited.tsv` | What the agent does about each exploited vulnerability, and the test that shows it. Written by hand. |
| `cards.py` | Checks the cards and the tests that they name, and writes VULNERABILITIES.md. |

## Where the list comes from

| Source | What it gives |
|---|---|
| [OSV](https://osv.dev), the archive for Maven | Vulnerabilities of open source libraries and products, with the packages |
| [NVD](https://nvd.nist.gov), all years | Every CVE number with its description, products and CWE numbers |
| [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Which ones have been used in real attacks |
| [Exploit-DB](https://www.exploit-db.com), [Metasploit](https://github.com/rapid7/metasploit-framework), [Vulhub](https://github.com/vulhub/vulhub) | The indexes only: for which ones an exploit is public, and some that never got a number |
| [Awesome-POC](https://github.com/Threekiii/Awesome-POC), [PeiQi-WIKI-Book](https://github.com/PeiQi0/PeiQi-WIKI-Book), [POC](https://github.com/eeeeeeeeee-code/POC), [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates), [afrog](https://github.com/zan8in/afrog) | The names of the files only: most Chinese business products have no CVE number, and these names say which product has which flaw |

No attack code is fetched. What arrives is only read, never run.

## What counts as Java

An advisory about a Maven package does. A record of NVD does when `products.toml` knows its product as Java, when its description uses a word that only Java programs have, such as `.jsp` or "servlet", or when a public exploit for it is one for Java. Left out are a native part of a Java product, a library in another language that a Java product only carries, and what `corrections.tsv` marks as `not Java`. `build.py` prints how many it left out for each reason.

A product that is written in Java, but whose records never say so and which `products.toml` does not name, is missing in the list. Nothing can find it by itself. That is why the daily run also prints what CISA has added lately and the list does not hold.

## The two labels

The **cause** is the first thing that went wrong, for example "data picks a file". The **operation** is what the attacker's input does in the server in the end, for example "file read". `labels.py` finds both from the CWE number and the words of the description. A pair of the two is a cell, and every cell has exactly one card.

This is a guess by numbers and words, and it is sometimes wrong. On 2026-12-25 a random sample of 200 lines was read one by one: 195 were about Java, 180 of these had the right cause, and 175 had the right operation as well. What a rule could mend was mended after that. The usual mistakes are:

- The description tells only the result ("allows remote code execution"). Then the cause is "not disclosed", although an exploit may have shown it long ago.
- The CWE number is wrong. NVD puts CWE-94, code injection, on much that has nothing to do with code.
- Words of the effect stand where the script looks for the cause.

So the numbers of a card are good for its size, not for the last digit. Exploited vulnerabilities do not depend on this: each of them was read, and their labels are in `exploited.tsv`.

## The cards

A card in `cards.toml` answers for one or more cells. It either has a `principle`, which says how an attack is told from ordinary work, or `none`, which says why there is no such principle. `alike` says what ordinary programs do that looks the same. `limits` holds what the principle cannot reach, and `open` what the agent should stop and does not.

Each card names the tests that show it stopping attacks (`attacks`) and leaving ordinary programs alone (`ordinary`). `cards.py` looks each of them up, and fails when it does not exist or shows something else. They are named like this:

| Name | Where it is |
|---|---|
| `mislead_check::steps-behind-a-semicolon` | A [rule case](../docs/RULE-CASES.md): `rules/cases/mislead_check.toml`, the case with this name |
| `JudgeTest.Files.theRequestMayNotLeaveTheDirectory` | A test of the judgement in `core/src/test` |
| `RequestTest.` or `SurroundingsTest.` and a method | A test of the hooks in `agents/java21/src/test` |
| `tomcat/12615-java8.sh` | A script below `acceptance/vulhub` that attacks the real product |
| `probes/` and a name | A small real product below `probes`, used in the ordinary way and attacked |
| `corpus/ordinary/` and a name, then an operation | What the agent saw while a product ran its own tests, see `corpus/summary.txt` |

## When the daily run fails

It fails when one of these two things is new, and its summary says for which vulnerability. It also fails when a source does not answer; then run it again.

**An exploited vulnerability has no answer yet.** Read its public description, not an exploit.

1. If it is not about Java, add a line to `corrections.tsv` with the cause `not Java`. If the whole product is not Java, put it into `products.toml` instead.
2. If it is, find out which operation the attack ends in, and what the request brings. Look for a test that already makes this operation with a request of the same form. If there is none, write one: a rule case, or a method in `JudgeTest`. Use a harmless input such as `touch /tmp/x`.
3. Add a line to `exploited.tsv` with the answer that the test gives. The answers are explained at the [end of VULNERABILITIES.md](../docs/VULNERABILITIES.md#exploited-vulnerabilities). If the agent does not stop it, write that down with the reason. `none` is a proper answer; a test that fits only by the name of its rule is not.
4. If the agent should have stopped it, also add it to `open` of its card, with the exact request.

**A cell has no card.** Labels that never met before have met. Add the operation to the card that holds for it, or write a new one.

Then run `build.py` and `cards.py` as above, and commit what they changed. CISA's catalogue also grows by products that the list does not know. When the summary names one that is written in Java, add it to `products.toml`.
