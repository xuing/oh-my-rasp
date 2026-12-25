"""The list, its labels and its cards, on a few descriptions as they stand in the sources."""
import contextlib
import gzip
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import build
import cards
import labels
import products


def label(text, *numbers, title=''):
    why = labels.cause(set(numbers), text)
    return f'{why} > {labels.operation(why, text, title)}'


class LabelsTest(unittest.TestCase):
    def test_the_words_name_the_mistake_and_the_operation(self):
        for text, expected in {
            'SQL injection vulnerability in the login page allows remote attackers to execute arbitrary SQL commands via unspecified vectors.': 'text in a database query > SQL query',
            'Directory traversal vulnerability in the servlet allows remote attackers to read arbitrary files via unspecified parameters.': 'data picks a file > file read',
            'An administrator can run any program, because the host name becomes a part of an OS command.': 'text in a system command > program started',
            '用友NC 任意文件上传漏洞': 'data picks a file > file uploaded',
        }.items():
            self.assertEqual(expected, label(text), text)

    def test_a_stored_script_is_told_from_one_that_the_request_brings(self):
        for text, expected in {
            'JBossWeb Bayeux has reflected XSS': 'script in the browser',
            'Zimbra Collaboration 8.7.x - 8.8.11P2 contains non-persistent XSS.': 'script in the browser',
            'Cookie Dump Servlet stored XSS vulnerability in jetty though 6.1.20.': 'stored script in the browser',
            'Synacor Zimbra Collaboration Suite (ZCS) before 8.8.3 has Persistent XSS.': 'stored script in the browser',
            'In JetBrains TeamCity before 2026.2.1, 2026.1.5 stored and reflected XSS in Space project connection dialogs was possible': 'stored script in the browser',
            'An issue was discovered in WSO2 API Manager 2.1.0 and 2.6.0. A DOM-based XSS exists in the store part of the product.': 'script built in the browser',
        }.items():
            self.assertEqual(f'text run by the browser > {expected}', label(text), text)

    def test_a_forged_request_counts_for_what_the_server_does(self):
        for text, expected in {
            'Allows remote attackers to hijack the authentication of administrators for requests that execute arbitrary code via the script parameter to admin/scripting.jsp.': 'code run in the JVM',
            'A cross-site request forgery (CSRF) vulnerability in Jenkins HTMLResource Plugin 1.02 and earlier allows attackers to delete arbitrary files on the Jenkins controller file system.': 'file deleted',
            'Novell iManager 2.7.x before 2.7 SP7 Patch 10 HF1 and NetIQ iManager 3.x before 3.0.3.1 have persistent CSRF in object management.': 'browser sent elsewhere',
            'The vulnerability allows an attacker to send a maliciously crafted URL which could result in redirecting the user to a malicious webpage or downloading a malicious file.': 'browser sent elsewhere',
        }.items():
            self.assertEqual(f'request forged through a browser > {expected}', label(text, 352), text)

    def test_unknown_code_is_not_the_own_code_of_somebody(self):
        self.assertEqual('permission not checked > forbidden action', label('This vulnerability affects unknown code of the file /geoserver/gwc/rest.html.', 862))

    def test_the_number_goes_before_the_words(self):
        self.assertEqual('object rebuilt from data > object built from data', label('Allows a remote attacker to execute an OS command.', 502))

    def test_a_gain_is_no_mistake(self):
        for text in ('Unspecified vulnerability allows remote attackers to execute arbitrary code via unknown vectors.',
                     'Vulnerability in Oracle WebLogic Server. Easily exploitable vulnerability allows unauthenticated attacker with network access via T3 to compromise it. Successful attacks can result in takeover.'):
            self.assertTrue(label(text).startswith('not disclosed > '), label(text))

    def test_an_applet_is_not_in_a_server(self):
        self.assertEqual('text run as code > outside a server', label('Allows an untrusted applet to leave the sandbox.', 94))


class ProductsTest(unittest.TestCase):
    def about(self, main, others, text, *numbers):
        return products.of_record(main, others, text, set(numbers))[0]

    def test_a_part_that_a_java_product_only_carries_is_left_out(self):
        carried = 'Util/PHP/eval-stdin.php in PHPUnit allows remote attackers to execute arbitrary PHP code via HTTP POST data.'
        self.assertIsNone(self.about(['phpunit project|phpunit'], ['oracle|communications diameter signaling router'], carried, 94))
        self.assertEqual('java', self.about(['apache|struts'], ['oracle|webcenter sites'], 'Apache Struts evaluates a header as OGNL.', 94))

    def test_the_native_part_of_a_java_product_is_left_out(self):
        self.assertIsNone(self.about(['vmware|vcenter server'], [], 'vCenter Server contains an out-of-bounds write in the implementation of the DCERPC protocol.', 787))
        self.assertEqual('java', self.about(['vmware|vcenter server'], [], 'The vCenter Server contains a file upload vulnerability in the Analytics service.', 22))

    def test_a_product_that_is_partly_java_counts_with_that_part(self):
        self.assertEqual('java', self.about(['puppet|puppet'], [], 'Deserialization in the report processing of Puppet Server.', 502))
        self.assertIsNone(self.about(['puppet|puppet'], [], 'The user resource of Puppet follows a symlink.', 59))


class CardsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evidence = cards.Evidence()

    def problems(self, change):
        held = {card['id']: card for card in cards.load()}
        change(held)
        return '\n'.join(cards.problems(list(held.values()), self.evidence))

    def test_a_test_has_to_exist(self):
        self.assertIn('there is no command_grammar::gone', self.problems(lambda held: held['program']['attacks'].append('command_grammar::gone')))

    def test_a_test_has_to_show_what_it_is_named_for(self):
        self.assertIn('cards.toml, program, attacks: command_grammar::benign-address shows no such thing',
                      self.problems(lambda held: held['program']['attacks'].append('command_grammar::benign-address')))
        self.assertIn('cards.toml, program, ordinary: command_grammar::address-goes-on-with-a-command shows no such thing',
                      self.problems(lambda held: held['program']['ordinary'].append('command_grammar::address-goes-on-with-a-command')))

    def test_every_cell_needs_a_card(self):
        self.assertIn('text in a system command > program started has no card', self.problems(lambda held: held.pop('program')))

    def test_a_card_needs_a_look_alike_or_the_reason_why_there_is_none(self):
        self.assertIn('cards.toml, program: it needs an ordinary look-alike', self.problems(lambda held: held['program'].pop('ordinary')))


class BuildTest(unittest.TestCase):
    """The daily run, on downloads with three vulnerabilities."""

    def run_on(self, exploited, *arguments):
        with tempfile.TemporaryDirectory() as directory:
            downloads = Path(directory, 'downloads')
            for name in ('osv', 'cisa', 'exploit-db', 'metasploit', 'vulhub', 'nvd', 'names'):
                downloads.joinpath(name).mkdir(parents=True)
            with zipfile.ZipFile(downloads / 'osv/maven.zip', 'w') as archive:
                archive.writestr('GHSA-1.json', json.dumps({'id': 'GHSA-1', 'aliases': ['CVE-2099-0002'], 'summary': 'SQL injection in the report', 'affected': [{'package': {'ecosystem': 'Maven', 'name': 'org.shop:report'}}]}))
            records = [('CVE-2099-0001', 'apache', 'tomcat', 'A parameter becomes a part of an OS command.', 'CWE-78'),
                       ('CVE-2099-0002', 'shop', 'report', 'SQL injection in the report.', 'CWE-89'),
                       ('CVE-2099-0003', 'microsoft', 'word', 'A document runs a macro.', 'CWE-94')]
            with gzip.open(downloads / 'nvd/2099.json.gz', 'wt') as file:
                json.dump({'vulnerabilities': [{'cve': {
                    'id': number, 'descriptions': [{'lang': 'en', 'value': text}], 'weaknesses': [{'description': [{'value': weakness}]}],
                    'configurations': [{'nodes': [{'cpeMatch': [{'vulnerable': True, 'criteria': f'cpe:2.3:a:{vendor}:{product}:1:*'}]}]}]}} for number, vendor, product, text, weakness in records]}, file)
            downloads.joinpath('cisa/exploited.json').write_text(json.dumps({'vulnerabilities': [
                {'cveID': number, 'dateAdded': '2099-01-02', 'vendorProject': 'Somebody', 'product': 'Something', 'vulnerabilityName': 'A flaw'} for number in exploited]}))
            downloads.joinpath('exploit-db/index.csv').write_text('id,description,platform,codes\n1,Tomcat - Command Injection,java,CVE-2099-0001\n')
            downloads.joinpath('metasploit/index.json').write_text('{}')
            downloads.joinpath('vulhub/index.toml').write_text('environment = []')
            output, target = io.StringIO(), Path(directory, 'list.csv')
            with mock.patch('sys.argv', ['build.py', str(downloads), str(target), *arguments]), contextlib.redirect_stdout(output):
                try:
                    build.main()
                    failed = False
                except SystemExit as end:
                    failed = bool(end.code)
            return failed, output.getvalue(), target.read_text(encoding='utf-8')

    def test_a_new_exploited_vulnerability_makes_the_run_fail(self):
        failed, output, _ = self.run_on(['CVE-2099-0001', 'CVE-2099-0003'], '--check')
        self.assertTrue(failed)
        self.assertRegex(output, r'1 exploited, and no line in exploited\.tsv[^\n]*\n +CVE-2099-0001 +2099-01-02 +Somebody Something\n +text in a system command > program started\n')
        self.assertRegex(output, r'not in the list, because nothing says that they are about Java:\n +CVE-2099-0003')

    def test_the_run_passes_when_nothing_is_new(self):
        failed, output, listed = self.run_on(['CVE-2099-0003'], '--check')
        self.assertFalse(failed, output)
        self.assertEqual(['CVE-2099-0001', 'CVE-2099-0002'], [line.split(',')[0] for line in listed.splitlines()[1:]])


if __name__ == '__main__':
    unittest.main()
