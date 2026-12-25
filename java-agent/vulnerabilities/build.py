#!/usr/bin/env python3
"""Build the list of all known Java vulnerabilities from what download.py fetched.

  python3 java-agent/vulnerabilities/build.py DOWNLOADS LIST.csv            also rewrites cells.tsv, the numbers per cell
  python3 java-agent/vulnerabilities/build.py DOWNLOADS LIST.csv --check    changes nothing here; exits non-zero when an
      exploited vulnerability is not in exploited.tsv yet, or when a cell of the list has no card in cards.toml
"""
import collections
import csv
import datetime
import re
import sys
from pathlib import Path

import cards
import labels
import products
import sources

HERE = Path(__file__).resolve().parent
COLUMNS = ['id', 'product', 'cause', 'operation', 'card', 'exploited', 'public_exploit', 'severity', 'source', 'text']
CELL_COLUMNS = ['cause', 'operation', 'known', 'exploited', 'public_exploit', 'examples']
NOT_JAVA = 'not Java'

# The title of an entry of an exploit collection that finds or logs in to a product instead of showing a flaw.
ONLY_FINDS = re.compile(r'(version|user|login|service|banner|header) (detect\w*|scanner|enumerat\w*|utility|grabber)|(detect(ion)?|fingerprint|enumeration|panel|scanner|persistence|stager|dumper|gatherer)$|brute[- ]?forc|payload handler', re.I)
FLAW = re.compile(r'漏洞|注入|上传|读取|下载|执行|未授权|泄露|泄漏|绕过|遍历|穿越|反序列|默认|弱口令|XXE|SSRF|XSS|RCE|getshell|inject|upload|disclos|bypass|execut|unauth|travers|default|deserial|read|LFI|sqli|\bsql|leak|expos', re.I)
# Folders of nuclei-templates that hold flaws; the others only tell which product answers.
NUCLEI = re.compile(r'^(http|network|javascript|code)/(vulnerabilities|cnvd|default-logins?|misconfiguration|exposures)/')


class Builder:
    def __init__(self, downloads):
        self.rows = {}
        self.left_out = collections.Counter()
        self.exploited = sources.exploited(downloads)
        self.exploits = list(sources.published_exploits(downloads))
        self.names = list(sources.write_up_names(downloads))
        self.public = {cve for entry in self.exploits for cve in entry['cves']} | {cve for entry in self.names for cve in sources.cves(entry['name'])}
        # An exploit often shows that a product is Java when the record of the vulnerability does not say so.
        self.java_by_exploit = {cve for entry in self.exploits if len(entry['cves']) <= 3 and (entry['java'] or products.title_is_java(entry['title'])) for cve in entry['cves']}
        self.nvd = {record['id']: record for record in sources.nvd(downloads)}

    def add(self, ids, product, why, what, severity, source, text):
        self.rows[ids[0]] = {
            'id': ids[0], 'product': product, 'cause': why, 'operation': what, 'exploited': int(any(i in self.exploited for i in ids)), 'public_exploit': int(source == 'exploit' or any(i in self.public for i in ids)),
            'severity': severity, 'source': source, 'text': re.sub(r'\s+', ' ', text)[:300]}

    def open_source(self, downloads):
        """Returns the CVE numbers that the advisories cover, so that the records of NVD do not repeat them."""
        covered = set()
        for advisory in sources.osv(downloads):
            if advisory['left_out']:
                self.left_out[f"OSV: {advisory['left_out']}"] += 1
                covered |= {i for i in advisory['ids'] if advisory['left_out'].startswith('JavaScript')}
                continue
            record = next((self.nvd[i] for i in advisory['ids'] if i in self.nvd), None)
            why = labels.cause(advisory['cwes'], advisory['text'])
            if why in (labels.NOT_DISCLOSED, labels.NOT_SORTED) and record:
                why = labels.cause(record['cwes'], record['text'])
            if advisory['ids'][0] not in covered:
                self.add(advisory['ids'], advisory['packages'][0] if advisory['packages'] else '', why, labels.operation(why, advisory['text'], self.title(advisory['ids'], advisory['title'])),
                         record and record['severity'] or advisory['severity'], 'osv', advisory['text'])
            covered |= set(advisory['ids'])
        return covered

    def title(self, ids, title=''):
        entry = next((self.exploited[i] for i in ids if i in self.exploited), None)
        return f"{entry['vulnerabilityName']}. {title}" if entry else title

    def national_database(self, covered):
        for cve, record in self.nvd.items():
            if cve in covered:
                continue
            about, product = record['about'], record['product']
            if not about and cve in self.java_by_exploit and product == 'no sign of Java' and not products.OTHER_LANGUAGE.search(record['text']) and not any(products.kind(name) == 'other' for name in record['main']):
                about, product = 'java', next(iter(record['main']), '')
            if not about:
                self.left_out[f'NVD: {product}'] += 1
                continue
            why = labels.cause(record['cwes'], record['text'])
            self.add([cve], product, why, labels.operation(why, record['text'], self.title([cve])), record['severity'], 'nvd', record['text'])

    def without_number(self):
        """Published exploits and write-ups that name no CVE number."""
        titles = set()
        for entry in self.exploits:
            plain = re.sub(r'[^a-z0-9]+', ' ', entry['title'].lower()).strip()
            if entry['cves'] or plain in titles or not (entry['java'] or products.title_is_java(entry['title'])) or ONLY_FINDS.search(entry['title']) or products.OTHER_LANGUAGE.search(entry['title']):
                continue
            titles.add(plain)
            why = labels.cause(set(), entry['title'])
            if why in (labels.NOT_DISCLOSED, labels.NOT_SORTED):
                why = labels.cause(set(), entry['text'])
            self.add([entry['link'].split('//')[1].replace('www.', '')], re.split(r' - | \d', entry['title'])[0], why, labels.operation(why, entry['text'], entry['title']), '', 'exploit', entry['title'])
        found = {}
        for entry in self.names:
            path = re.sub(r'\.\w+$', '', entry['name'])
            title = re.sub(r'[/_]+', ' ', path if re.search(r'(readme|index)$', path, re.I) else path.rsplit('/', 1)[-1])
            product = products.by_name(path.replace('_', ' '))
            if sources.cves(path) or not product or not FLAW.search(title) or 'nuclei-templates' in entry['link'] and not NUCLEI.search(path):
                continue
            why = labels.cause(set(), title.replace('-', ' '))
            what = labels.operation(why, title.replace('-', ' '))
            # Several collections write about the same flaw. The name of the interface tells: it stands in most of the titles.
            interfaces = {word.lower() for word in re.findall(r'[A-Za-z][A-Za-z0-9]{5,}', title)} - COMMON
            same = next((key for key in found if key[:2] == (product, why) and (key[2] & interfaces or not key[2] and not interfaces)), None)
            if not same:
                found[product, why, frozenset(interfaces)] = (entry, what, title)
        for (product, why, _), (entry, what, title) in found.items():
            self.add([entry['link'].split('//')[1]], product, why, what, '', 'exploit', title)

    def by_hand(self):
        """What reading a description showed and the script got wrong. A line with a cause also brings in what the filter left out."""
        for line in cards.table('corrections.tsv') + cards.table('exploited.tsv'):
            if line['cause'] == NOT_JAVA:
                self.left_out['corrections: not Java'] += bool(self.rows.pop(line['id'], None))
                continue
            record = self.nvd.get(line['id'])
            if line['id'] not in self.rows and record:
                self.add([line['id']], next(iter(record['main']), ''), line['cause'], line['operation'], record['severity'], 'nvd', record['text'])
            if line['id'] in self.rows:
                self.rows[line['id']].update({field: line[field] for field in ('cause', 'operation') if line[field]})

    def build(self, downloads):
        self.national_database(self.open_source(downloads))
        self.without_number()
        self.by_hand()
        held = cards.load()
        card = {cell: (cards.card_of(held, *cell) or {}).get('id') for cell in labels.cells()}
        for row in self.rows.values():
            row['card'] = card[row['cause'], row['operation']]
        return sorted(self.rows.values(), key=lambda row: row['id'])


# Words of write-up titles that name no interface.
COMMON = set('''yonyou yongyou ufida weaver ecology landray seeyon zhiyuan wanhu ezoffice esafenet dahua hikvision isecure center hongjing kingdee finereport fanruan smartbi springblade jeecgboot
    ruoyi mingsoft nacos upload fileupload fileread arbitrary injection sqlinjection default password disclosure information unauthorized unauth download traversal execute execution command remote
    bypass vulnerability deserialization system database interface servlet mobile office platform management service config configuration weblogic oracle apache struts tomcat jenkins spring springboot'''.split())


def cells(rows):
    """One line per cell: how many are known, exploited and have a public exploit, and examples from unrelated products."""
    grouped = collections.defaultdict(list)
    for row in rows:
        grouped[row['cause'], row['operation']].append(row)
    for (why, what), group in sorted(grouped.items(), key=lambda item: -len(item[1])):
        examples = {}
        for row in sorted(group, key=lambda row: (-row['exploited'], -row['public_exploit'], row['source'] == 'exploit', row['id'])):
            examples.setdefault(re.split(r'[|.:/ ]', re.sub(r'^(org|com|io|net)\.', '', row['product'].lower()))[0], row['id'])
        yield {'cause': why, 'operation': what, 'known': len(group), 'exploited': sum(row['exploited'] for row in group), 'public_exploit': sum(row['public_exploit'] for row in group), 'examples': ', '.join(list(examples.values())[:3])}


def write_cells(rows):
    with open(HERE / 'cells.tsv', 'w', newline='', encoding='utf-8') as file:
        file.write(f'# How many vulnerabilities each cell has, as build.py counted them on {datetime.date.today()}.\n')
        writer = csv.DictWriter(file, CELL_COLUMNS, delimiter='\t', lineterminator='\n')
        writer.writeheader()
        writer.writerows(cells(rows))


def check(builder, rows):
    """Prints what a person has to look at. Returns whether there is something."""
    answered = {line['id'] for line in cards.table('exploited.tsv')}
    new = [row for row in rows if row['exploited'] and row['id'] not in answered]
    if new:
        print(f'\n{len(new)} exploited, and no line in exploited.tsv says what the agent does about it:')
    for row in new:
        entry = builder.exploited[row['id']]
        print(f"  {row['id']:<16} {entry['dateAdded']}  {entry['vendorProject']} {entry['product']}\n{'':18} {row['cause']} > {row['operation']}\n{'':18} {row['text'][:200]}")
    held = cards.load()
    bare = [cell for cell in cells(rows) if not cards.card_of(held, cell['cause'], cell['operation'])]
    if bare:
        print(f'\n{len(bare)} cells without a card in cards.toml:')
    for cell in bare:
        print(f"  {cell['cause']} > {cell['operation']}: {cell['known']} known, {cell['examples']}")
    if new or bare:
        print('\nWhat to do stands in java-agent/vulnerabilities/README.md, "When the daily run fails".')

    listed = {row['id'] for row in rows}
    gone = sorted(answered - listed)
    if gone:
        print(f"\nIn exploited.tsv and not in the list any more: {', '.join(gone)}")
    newest = max(entry['dateAdded'] for entry in builder.exploited.values())
    since = str(datetime.date.fromisoformat(newest) - datetime.timedelta(days=30))
    others = [(entry['dateAdded'], cve, entry) for cve, entry in builder.exploited.items() if cve not in listed and entry['dateAdded'] > since]
    print(f'\n{len(others)} that CISA added since {since} and that are not in the list, because nothing says that they are about Java:')
    for added, cve, entry in sorted(others, key=lambda other: other[:2]):
        print(f"  {cve:<16} {added}  {entry['vendorProject']} {entry['product']}")
    return bool(new or bare)


def main():
    arguments = [argument for argument in sys.argv[1:] if argument != '--check']
    if len(arguments) != 2:
        raise SystemExit(__doc__)
    downloads, target = map(Path, arguments)
    builder = Builder(downloads)
    rows = builder.build(downloads)
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, 'w', newline='', encoding='utf-8') as file:
        writer = csv.DictWriter(file, COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"{len(rows):,} known vulnerabilities, {sum(row['exploited'] for row in rows)} of them exploited (CISA), {sum(row['public_exploit'] for row in rows):,} with a public exploit")
    print('by source:', ', '.join(f'{source} {count:,}' for source, count in collections.Counter(row['source'] for row in rows).most_common()))
    for reason, count in builder.left_out.most_common():
        print(f'left out: {count:,} {reason}')
    needs_somebody = check(builder, rows)
    if '--check' in sys.argv:
        raise SystemExit(needs_somebody)
    write_cells(rows)
    print('\nWrote cells.tsv. Run java-agent/vulnerabilities/cards.py to bring the document up to date.')


if __name__ == '__main__':
    main()
