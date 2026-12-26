"""Reads what download.py fetched. Every source becomes plain records; nothing in the files is ever run."""
import csv
import gzip
import json
import re
import tomllib
import zipfile
from concurrent.futures import ProcessPoolExecutor

import products

CVE = re.compile(r'CVE[-_ ]?(\d{4})[-_ ](\d{4,7})', re.I)
# How write-ups call these three instead of by their number.
NICKNAMES = [(re.compile(r'shiro[-_ ]?550', re.I), 'CVE-2016-4437'), (re.compile(r'shiro[-_ ]?721', re.I), 'CVE-2019-12422'), (re.compile(r'log4shell', re.I), 'CVE-2021-44228')]


def cves(text):
    found = {f'CVE-{year}-{number}' for year, number in CVE.findall(text or '')}
    return found | {cve for pattern, cve in NICKNAMES if pattern.search(text or '')}


def cwes(names):
    return {int(name[4:]) for name in names if re.fullmatch(r'CWE-\d+', name)}


def osv(directory):
    """The advisories about Maven packages. Withdrawn ones and reports of malicious packages are not vulnerabilities of a program."""
    with zipfile.ZipFile(directory / 'osv/maven.zip') as archive:
        for name in archive.namelist():
            record = json.loads(archive.read(name))
            packages = sorted({each['package']['name'] for each in record.get('affected', []) if each.get('package', {}).get('ecosystem', '').startswith('Maven')})
            details = record.get('database_specific') or {}
            yield {
                'ids': [i for i in [record['id'], *record.get('aliases', [])] if i.startswith('CVE-')] or [record['id']],
                'packages': packages,
                # A web library packed for Maven is JavaScript that runs in the browser.
                'left_out': 'withdrawn' if record.get('withdrawn') else 'a malicious package' if record['id'].startswith('MAL-')
                    else 'JavaScript packed for Maven' if all(package.startswith('org.webjars') for package in packages) else None,
                'cwes': cwes(details.get('cwe_ids') or []), 'severity': (details.get('severity') or '').lower(),
                'title': record.get('summary') or '', 'text': (record.get('summary') or '') + '. ' + (record.get('details') or '')[:1500]}


def _nvd_year(path):
    records = []
    with gzip.open(path) as file:
        for entry in json.load(file)['vulnerabilities']:
            cve = entry['cve']
            if cve.get('vulnStatus') == 'Rejected':
                continue
            text = next((each['value'] for each in cve.get('descriptions', []) if each['lang'] == 'en'), '')
            # The first configuration and the first list of affected products name what is flawed; the later ones also what contains it.
            lists = [[products.norm(*match['criteria'].split(':')[3:5]) for node in configuration['nodes'] for match in node['cpeMatch'] if match.get('vulnerable')]
                     for configuration in cve.get('configurations', [])]
            affected = [[products.norm(each.get('vendor'), each.get('product') or each.get('packageName')) for each in source.get('affectedData', [])]
                        for source in cve.get('affected', [])]
            main = [name for names in (next(filter(None, lists), []), next(iter(affected), [])) for name in names if not name.startswith(('n/a|', 'unknown|', '|'))]
            every = [name for names in lists + affected for name in names]
            scores = [metric['cvssData'].get('baseScore', 0) for metrics in cve.get('metrics', {}).values() for metric in metrics if isinstance(metric, dict) and 'cvssData' in metric]
            weaknesses = cwes({each['value'] for weakness in cve.get('weaknesses', []) for each in weakness['description']})
            about, product = products.of_record(sorted(set(main), key=main.index), sorted(set(every)), text, weaknesses)
            records.append({'id': cve['id'], 'about': about, 'product': product, 'main': main[:1], 'cwes': weaknesses, 'severity': max(scores, default=0) or '', 'text': text[:1500],
                            'published': cve.get('published', '')[:10]})
    return records


def nvd(directory):
    with ProcessPoolExecutor() as pool:
        for records in pool.map(_nvd_year, sorted((directory / 'nvd').glob('*.json.gz'))):
            yield from records


def exploited(directory):
    """CISA's catalogue of vulnerabilities that were really used."""
    with open(directory / 'cisa/exploited.json', encoding='utf-8') as file:
        return {entry['cveID']: entry for entry in json.load(file)['vulnerabilities']}


def published_exploits(directory):
    """Titles, numbers and links from the indexes of three collections of exploits. The exploits themselves are not downloaded."""
    with open(directory / 'exploit-db/index.csv', newline='', encoding='utf-8') as file:
        for entry in csv.DictReader(file):
            yield {'source': 'exploit-db', 'cves': cves(entry['codes']), 'title': entry['description'], 'text': entry['description'], 'java': entry['platform'] in ('java', 'jsp'),
                   'link': 'https://www.exploit-db.com/exploits/' + entry['id']}
    with open(directory / 'metasploit/index.json', encoding='utf-8') as file:
        for name, entry in json.load(file).items():
            if entry.get('type') in ('exploit', 'auxiliary'):
                description = re.sub(r'\s+', ' ', entry.get('description') or '')
                yield {'source': 'metasploit', 'cves': cves(' '.join(entry.get('references', []))), 'title': entry['name'], 'text': entry['name'] + '. ' + description[:900],
                       # An exploit for Firefox can carry Java code to run; that says nothing about the flaw.
                       'java': 'java' in (runs := f"{entry.get('platform')} {entry.get('arch')}".lower()) and 'firefox' not in runs, 'link': 'https://github.com/rapid7/metasploit-framework/blob/master' + entry['path']}
    with open(directory / 'vulhub/index.toml', 'rb') as file:
        for entry in tomllib.load(file)['environment']:
            yield {'source': 'vulhub', 'cves': set(entry.get('cve', [])), 'title': entry['name'], 'text': ' '.join([entry['name'], *entry.get('tags', [])]), 'java': False,
                   'link': 'https://github.com/vulhub/vulhub/tree/master/' + entry['path']}


def write_up_names(directory):
    """The file names of collections of write-ups, most of them about Chinese products that never got a CVE number. Only the names are downloaded."""
    for path in sorted((directory / 'names').glob('*.txt')):
        repository = path.stem.replace('+', '/')
        for name in path.read_text(encoding='utf-8').splitlines():
            if re.search(r'\.(md|ya?ml|py)$', name, re.I):
                yield {'link': f'https://github.com/{repository}/blob/HEAD/{name}', 'name': name}
