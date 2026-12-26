#!/usr/bin/env python3
"""What the agent does about each kind of vulnerability, and which test shows it.

  python3 java-agent/vulnerabilities/cards.py            write java-agent/docs/VULNERABILITIES.md from cards.toml, cells.tsv and exploited.tsv
  python3 java-agent/vulnerabilities/cards.py --check    exit non-zero when that document is stale

Both say what is wrong and exit non-zero when a cell has no card, when a test that is named does not exist or shows something
else, and when a card has no ordinary look-alike and does not say why. Only the files of this repository are read.
"""
import csv
import json
import re
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
JAVA_AGENT = HERE.parent
sys.path.insert(0, str(JAVA_AGENT / 'probes/common'))

import labels  # noqa: E402
import rule_cases  # noqa: E402

DOCUMENT = JAVA_AGENT / 'docs/VULNERABILITIES.md'
JAVA_TESTS = ['core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java', 'agents/java21/src/test/java/io/ohmyrasp/agent/hook/RequestTest.java',
              'agents/java21/src/test/java/io/ohmyrasp/agent/hook/KnownVulnerabilitiesTest.java', 'agents/java21/src/test/java/io/ohmyrasp/agent/observe/SurroundingsTest.java']
STOPPED, RECORDED, PASSES = 'stopped', 'only recorded', 'passes'
# What exploited.tsv can say about a vulnerability, and what a test that it names has to show.
ANSWERS = {
    'scenario': ('Shown with the product itself', STOPPED, 'A script attacks the vulnerable product without the agent, which succeeds, and with it, which fails.'),
    'card': ('The same operation is stopped in a test', STOPPED, 'The product itself was not attacked here. The test makes the operation that the description names, with a request of the same form.'),
    'partly': ('Stopped in one way and not in another', STOPPED, 'The reason says which way is left.'),
    'recorded': ('Only recorded', RECORDED, 'The agent sees the operation and writes an event. It does not stop it, because ordinary use looks the same.'),
    'none': ('Not stopped', None, 'The harm is done without an operation that somebody from outside decided, as far as the agent can tell.'),
    'unknown': ('Not known', None, 'What is public does not say enough about the operation.'),
}


def table(name):
    """The rows of a tab-separated file of this directory. Lines that start with # are comments."""
    lines = [line for line in (HERE / name).read_text(encoding='utf-8').splitlines() if line and not line.startswith('#')]
    return list(csv.DictReader(lines, delimiter='\t', quoting=csv.QUOTE_NONE))


def load():
    return tomllib.loads((HERE / 'cards.toml').read_text(encoding='utf-8'))['card']


def cards_of(cards, cause, operation):
    """The cards that say something about a cell. One that names the cause goes before one that is for every cause."""
    fitting = [card for card in cards if operation in card['operations'] and cause in card.get('causes', [cause])]
    return [card for card in fitting if 'causes' in card] or fitting


def card_of(cards, cause, operation):
    return next(iter(cards_of(cards, cause, operation)), None)


class Evidence:
    """The tests that a card can name: what each shows, under which rules, and where it stands."""

    def __init__(self):
        self.rules = {rule['canonical_id'] for rule in json.loads((JAVA_AGENT / 'rules/registry.json').read_text(encoding='utf-8'))['rules']}
        effects = {'block': STOPPED, 'log': RECORDED, 'none': PASSES}
        self.found = {case.id: ({effects[case.effect]}, set(case.rules), f'../rules/cases/{case.rule}.toml') for case in rule_cases.load()}
        for path in JAVA_TESTS:
            for name, body in methods(JAVA_AGENT / path):
                shows = {what for what, call in ((STOPPED, r'isBlocked\(|\brefused\('), (RECORDED, r'isRecorded\('), (PASSES, r'isAllowed\(|\ballowed\(')) if re.search(call, body)}
                self.found[name] = (shows, {choice.lower() for choice in re.findall(r'Choice\.([A-Z_]+)', body)}, f'../{path}')
        for path in (JAVA_AGENT / 'acceptance/vulhub').glob('*/*.sh'):
            code = '\n'.join(line for line in path.read_text(encoding='utf-8').splitlines() if not line.lstrip().startswith('#'))
            named = {rule for rule in self.rules if re.search(rf'\b{rule}\b', code)}
            # One that names no rule shows an attack on a JVM too old for the agent, or a product that cannot be set up.
            self.found[f'{path.parent.name}/{path.name}'] = ({STOPPED} if named else set(), named, f'../acceptance/vulhub/{path.parent.name}/{path.name}')
        for path in (JAVA_AGENT / 'probes').glob('*/probe.toml'):
            self.found[f'probes/{path.parent.name}'] = ({STOPPED, PASSES}, set(), f'../probes/{path.parent.name}/')
        # What the agent let pass while a product ran its own tests: "  Connect ALLOW 141, Connect BLOCK 1, Query ALLOW 5" below the name.
        name = None
        for line in (JAVA_AGENT / 'corpus/summary.txt').read_text(encoding='utf-8').splitlines():
            if heading := re.match(r'(ordinary/[\w-]+): ', line):
                name = heading[1]
            elif name:
                for operation, count in re.findall(r'(\w+) ALLOW (\d+)', line):
                    self.found[f'corpus/{name} {operation}'] = ({PASSES}, set(), f'../corpus/{name}.jsonl.gz')
                name = None

    def problem(self, name, wanted):
        if name not in self.found:
            return f'there is no {name}'
        shows = self.found[name][0]
        return None if shows & wanted else f'{name} shows no such thing (it shows: {", ".join(sorted(shows)) or "nothing about the agent"})'

    def rules_of(self, names):
        return sorted({rule for name in names for rule in self.found[name][1]} & self.rules)

    def link(self, name, usual):
        shows, _, place = self.found[name]
        text = f"tests of {name.split('/')[-1].split(' ')[0]}" if name.startswith('corpus/') else f'`{name}`'
        return f"[{text}]({place})" + ('' if usual in shows else f" ({', '.join(sorted(shows))})")


def methods(path):
    """The test methods of a Java file with their text: JudgeTest.Files.theRequestMayNotLeaveTheDirectory."""
    group, name, body = None, None, []
    for line in path.read_text(encoding='utf-8').splitlines():
        if starts := re.match(r'( *)(?:(?:final|static|private) )*(?:class (\w+)|void (\w+)\(\))', line):
            if name:
                yield name, '\n'.join(body)
            if starts[2]:
                group, name = starts[2] if starts[1] else None, None
            else:
                name = '.'.join(filter(None, [path.stem, group if len(starts[1]) > 2 else None, starts[3]]))
            body = []
        body.append(line)
    if name:
        yield name, '\n'.join(body)


def problems(cards, evidence):
    needed = {'id', 'title', 'operations', 'why', 'facts', 'alike'}
    known = needed | {'causes', 'principle', 'elsewhere', 'none', 'instead', 'limits', 'open', 'attacks', 'ordinary', 'no_ordinary'}
    for card in cards:
        name = f"cards.toml, {card.get('id')}"
        yield from (f'{name}: no {field}' for field in sorted(needed - set(card)))
        yield from (f'{name}: nobody reads {field}' for field in sorted(set(card) - known))
        if not ({'principle', 'elsewhere', 'attacks'} <= set(card) or {'none', 'instead'} <= set(card)) or {'principle', 'none'} <= set(card):
            yield f'{name}: it needs principle, elsewhere and attacks, or none and instead'
        if ('ordinary' in card) == ('no_ordinary' in card):
            yield f'{name}: it needs an ordinary look-alike, or no_ordinary with the reason why there is none'
        for field, wanted in (('attacks', {STOPPED, RECORDED}), ('ordinary', {PASSES, RECORDED})):
            yield from (f'{name}, {field}: {problem}' for each in card.get(field, []) if (problem := evidence.problem(each, wanted)))
    for cause, operation in sorted(labels.cells()):
        held = [card['id'] for card in cards_of(cards, cause, operation)]
        if len(held) != 1:
            yield f"cards.toml: {cause} > {operation} has {'no card' if not held else 'several cards: ' + ', '.join(held)}"
    seen = set()
    for row in table('exploited.tsv'):
        name = f"exploited.tsv, {row['id']}"
        if row['id'] in seen:
            yield f'{name}: it is there twice'
        seen.add(row['id'])
        if (row['cause'], row['operation']) not in labels.cells():
            yield f"{name}: labels.py knows no {row['cause']} > {row['operation']}"
        if row['answer'] not in ANSWERS:
            yield f"{name}: the answer {row['answer']!r} is none of {', '.join(ANSWERS)}"
            continue
        wanted = ANSWERS[row['answer']][1]
        named = list(filter(None, row['evidence'].split(', ')))
        if bool(named) != bool(wanted):
            yield f"{name}: an answer {row['answer']!r} {'needs a test' if wanted else 'has no test'}"
        yield from (f'{name}: {problem}' for each in named if (problem := evidence.problem(each, {wanted})))
        if row['answer'] == 'scenario' and not any(each.endswith('.sh') for each in named):
            yield f'{name}: a scenario is a script'
        if row['answer'] != 'scenario' and not row['reason']:
            yield f'{name}: it needs a reason'


def flat(text):
    return ' '.join(text.split())


def render(cards, evidence):
    counts = {card['id']: {'known': 0, 'exploited': 0, 'public_exploit': 0} for card in cards}
    cells = table('cells.tsv')
    for cell in cells:
        for field, sum_ in (own := counts[card_of(cards, cell['cause'], cell['operation'])['id']]).items():
            own[field] = sum_ + int(cell[field])
    total = {field: sum(own[field] for own in counts.values()) for field in ('known', 'exploited', 'public_exploit')}
    exploited = table('exploited.tsv')
    built = re.search(r'\d{4}-\d\d-\d\d', (HERE / 'cells.tsv').read_text(encoding='utf-8'))[0]
    held = [card for card in cards if 'principle' in card]
    in_held = sum(counts[card['id']]['known'] for card in held)
    out = [
        '# Known vulnerabilities in Java programs, and what the agent does', '',
        '> **Generated** by `java-agent/vulnerabilities/cards.py` from `cards.toml`, `cells.tsv` and `exploited.tsv` in that directory; do not edit.', '',
        f'A script reads the public databases and lists every known vulnerability that is about Java: {total["known"]:,} on {built}. For {total["public_exploit"]:,} of them '
        f'an exploit is public, and {total["exploited"]} have been used in real attacks, according to the American agency CISA. [How the list is made](../vulnerabilities/README.md) also says how to look up one of them.', '',
        'Each vulnerability has two labels: the mistake that caused it, and the operation in which it ends, such as a program that is started. The agent stands in the JVM and sees operations. '
        'So the vulnerabilities that end in the same operation have one answer, and that answer is a card. A card says why this kind of vulnerability happens, what stops it, why that holds for a product '
        'that nobody has heard of, what ordinary programs do that looks the same, and which tests show both.', '',
        'The agent asks one question: who wrote the part of the text that decided what happens? The program, which is the Java application, may decide everything about its own operations. A client, which is whoever sends it something, may fill in values. '
        '[How the agent decides](../../docs/detection.md) explains this from the beginning, with all rules and with what is only recorded for people who are logged in.', '',
        '## Overview', '',
        f'{len(held)} cards rest on that principle and hold {in_held:,} of the {total["known"]:,} vulnerabilities. For the others no principle is known that would tell the attack from ordinary work, and the card says why. '
        'That a card has a principle does not mean that each of its vulnerabilities is stopped: every card also says what it cannot do.', '',
        '| Card | Rests on the principle | Known | Public exploit | Exploited |', '|---|---|---:|---:|---:|']
    for card in sorted(cards, key=lambda card: ('none' in card, -counts[card['id']]['known'])):
        own = counts[card['id']]
        out.append(f"| [{card['title']}](#{card['id']}) | {'yes' if 'principle' in card else 'no'} | {own['known']:,} | {own['public_exploit']:,} | {own['exploited']} |")

    out += ['', '## What should be stopped and is not', '']
    missed = [f"- **[{card['title']}](#{card['id']}).** {flat(each)}" for card in cards for each in card.get('open', [])]
    out += ['The principle of the card holds for these, and the agent misses them all the same. Each was tried on the agent with the request that stands here, unless the text says otherwise.', '', *missed] if missed else [
        'No attack is known at the moment that a card promises to stop and the agent lets through. [Please report one](https://github.com/xuing/oh-my-rasp/issues) when you find it. What the cards do not promise stands in each of them under "What is not stopped".']

    out += ['', '## The cards', '']
    for card in cards:
        own = counts[card['id']]
        out += [f'<a id="{card["id"]}"></a>', '', f"### {card['title']}", '']
        shares = [cell for cell in cells if card_of(cards, cell['cause'], cell['operation']) is card]
        causes = {}
        for cell in shares:
            causes[cell['cause']] = causes.get(cell['cause'], 0) + int(cell['known'])
        out += [f"{own['known']:,} known, {own['exploited']} exploited. Causes: " + ', '.join(f'{cause} ({count:,})' for cause, count in sorted(causes.items(), key=lambda item: -item[1])) + '.', '']
        out += [f"**Why it happens.** {flat(card['why'])}", '', f"**What one has to know.** {flat(card['facts'])}", '']
        if 'principle' in card:
            out += [f"**What stops it.** {flat(card['principle'])}", '', f"**Why this holds for an unknown product.** {flat(card['elsewhere'])}", '']
        else:
            out += [f"**Why no principle stops it.** {flat(card['none'])}", '', f"**What is done instead.** {flat(card['instead'])}", '']
        out += [f"**What ordinary programs do.** {flat(card['alike'])}", '']
        if card.get('limits') or card.get('open'):
            out += ['**What is not stopped.**', '', *(f'- {flat(each)}' for each in card.get('limits', [])), *(f'- It should be, and is not: {flat(each)}' for each in card.get('open', [])), '']
        if card.get('attacks'):
            out += [f"**Shown for attacks**, rules {', '.join(f'`{rule}`' for rule in evidence.rules_of(card['attacks']))}: {', '.join(evidence.link(each, STOPPED) for each in card['attacks'])}.", '']
        out += [f"**Shown for ordinary programs**: {', '.join(evidence.link(each, PASSES) for each in card['ordinary'])}." if 'ordinary' in card else f"**No test for ordinary programs**: {flat(card['no_ordinary'])}", '']

    out += ['## Exploited vulnerabilities', '',
            'These are about Java and stand in the [catalogue of CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), which lists what has been used in real attacks. '
            'A daily run fails when the catalogue has one that is missing here.', '', '| Answer | Vulnerabilities | What it means |', '|---|---:|---|']
    groups = {answer: [row for row in exploited if row['answer'] == answer] for answer in ANSWERS}
    out += [f'| [{title}](#answer-{answer}) | {len(groups[answer])} | {meaning} |' for answer, (title, _, meaning) in ANSWERS.items()]
    for answer, (title, _, _) in ANSWERS.items():
        out += ['', f'<a id="answer-{answer}"></a>', '', f'### {title}', '', '| Vulnerability | Product | Card | Why |' if answer in ('none', 'unknown') else '| Vulnerability | Product | Card | Shown by | Remark |',
                '|---|---|---|---|' if answer in ('none', 'unknown') else '|---|---|---|---|---|']
        for row in sorted(groups[answer], key=lambda row: [-int(part) for part in row['id'].split('-')[1:]]):
            card = card_of(cards, row['cause'], row['operation'])
            shown = [] if answer in ('none', 'unknown') else [', '.join(evidence.link(each, ANSWERS[answer][1]) for each in row['evidence'].split(', '))]
            out.append('| ' + ' | '.join([row['id'], row['product'], f"[{card['title']}](#{card['id']})", *shown, row['reason'].replace('|', '\\|')]) + ' |')
    return '\n'.join(out) + '\n'


def main():
    cards = load()
    evidence = Evidence()
    if found := list(problems(cards, evidence)):
        raise SystemExit('\n'.join(found))
    text = render(cards, evidence)
    if '--check' in sys.argv[1:]:
        if not DOCUMENT.exists() or DOCUMENT.read_text(encoding='utf-8') != text:
            raise SystemExit(f'{DOCUMENT.relative_to(JAVA_AGENT.parent)} is stale; run python3 java-agent/vulnerabilities/cards.py')
        return
    DOCUMENT.write_text(text, encoding='utf-8')
    print(f'wrote {DOCUMENT.relative_to(JAVA_AGENT.parent)}')


if __name__ == '__main__':
    main()
