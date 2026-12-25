#!/usr/bin/env python3
"""Download what the list of known Java vulnerabilities is made of.

  python3 java-agent/vulnerabilities/download.py DIRECTORY

Only descriptions, numbers, titles and file names: the records of OSV, NVD and CISA, the indexes of Exploit-DB,
Metasploit and Vulhub, and the names of the files in a few collections of write-ups. No attack code: the exploits that
an index points to and the contents of the write-ups are not fetched. What arrives is data; nothing of it is ever run.
"""
import datetime
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

NVD = 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz'
# file, address, and the size in bytes below which something is wrong
FILES = [
    ('osv/maven.zip', 'https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip', 5_000_000),
    ('cisa/exploited.json', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 1_000_000),
    ('exploit-db/index.csv', 'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv', 5_000_000),
    ('metasploit/index.json', 'https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json', 5_000_000),
    ('vulhub/index.toml', 'https://raw.githubusercontent.com/vulhub/vulhub/master/environments.toml', 30_000),
] + [(f'nvd/{year}.json.gz', NVD.format(year), 1_000 if year == datetime.date.today().year else 500_000) for year in range(2002, datetime.date.today().year + 1)]
# GitHub repositories whose file names say which product has which flaw.
NAMES = ['Threekiii/Awesome-POC', 'PeiQi0/PeiQi-WIKI-Book', 'eeeeeeeeee-code/POC', 'projectdiscovery/nuclei-templates', 'zan8in/afrog']


def fetch(address, target, smallest):
    request = urllib.request.Request(address, headers={'User-Agent': 'vulnerability-list/1'})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(request, timeout=120) as answer:
                content = answer.read()
            if len(content) < smallest:
                raise OSError(f'only {len(content)} bytes')
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            return len(content)
        except OSError as problem:
            if attempt == 3:
                raise SystemExit(f'{address}: {problem}')
            time.sleep(5 * 4 ** attempt)


def fetch_names(repository, target):
    """The names of the files of a repository. The filter keeps their contents on the server."""
    with tempfile.TemporaryDirectory() as empty:
        def git(*arguments):
            return subprocess.run(['git', '-C', empty, *arguments], check=True, capture_output=True, timeout=300).stdout
        git('init', '--quiet', '--bare')
        git('fetch', '--quiet', '--depth', '1', '--filter=blob:none', f'https://github.com/{repository}', 'HEAD')
        names = git('ls-tree', '-r', '-z', '--name-only', 'FETCH_HEAD').decode('utf-8', 'replace').split('\0')
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(''.join(name.replace('\n', ' ') + '\n' for name in names if name), encoding='utf-8')
    return len(names) - 1


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    directory = Path(sys.argv[1])
    for name, address, smallest in FILES:
        print(f'{name}: {fetch(address, directory / name, smallest):,} bytes', flush=True)
    for repository in NAMES:
        print(f"{repository}: {fetch_names(repository, directory / 'names' / (repository.replace('/', '+') + '.txt')):,} names", flush=True)


if __name__ == '__main__':
    main()
