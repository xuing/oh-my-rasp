"""Preparation failures must not be confused with a product or agent failure."""
import contextlib
import hashlib
import io
from pathlib import Path
import sys
import unittest
from unittest import mock
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "acceptance" / "everyday"))
import everyday  # noqa: E402
from products import openhab  # noqa: E402


class ProductTest(unittest.TestCase):
    def test_an_unavailable_raw_host_uses_the_same_file_and_tag_via_the_api(self):
        data = b"test schema"
        error = urllib.error.HTTPError("raw", 503, "busy", {}, None)
        with mock.patch.object(everyday.urllib.request, "urlopen", side_effect=[error, io.BytesIO(data)]) as fetch, \
                mock.patch.object(everyday.time, "sleep"):
            self.assertEqual(data, everyday.Product.github_file("a/b", "1.2", "db/schema.sql", hashlib.sha256(data).hexdigest()))
        self.assertEqual("https://raw.githubusercontent.com/a/b/1.2/db/schema.sql", fetch.call_args_list[0].args[0])
        alternate = fetch.call_args_list[1].args[0]
        self.assertEqual("https://api.github.com/repos/a/b/contents/db/schema.sql?ref=1.2", alternate.full_url)
        self.assertEqual("application/vnd.github.raw+json", alternate.get_header("Accept"))

    def test_the_download_must_match_even_on_the_alternate_host(self):
        for replies in ([io.BytesIO(b"changed")], [OSError("busy"), io.BytesIO(b"changed")]):
            with mock.patch.object(everyday.urllib.request, "urlopen", side_effect=replies), mock.patch.object(everyday.time, "sleep"):
                with self.assertRaisesRegex(everyday.Refused, "unexpected contents"):
                    everyday.Product.github_file("a/b", "1.2", "db/schema.sql", hashlib.sha256(b"original").hexdigest())

    def test_no_old_agent_events_after_a_failed_download(self):
        with mock.patch.object(everyday.Product, "download", side_effect=OSError("no schema")), \
                mock.patch.object(everyday.Product, "events") as events, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertFalse(everyday.run("xxljob2", Path("agent.jar"), True, False))
        events.assert_not_called()
        self.assertIn("no schema", out.getvalue())
        self.assertNotIn("the agent did not start", out.getvalue())

    def test_wait_for_both_openhab_services(self):
        admin = mock.Mock()
        admin.get.side_effect = [mock.Mock(**{"json.return_value": ["DSL"]}),
                                 mock.Mock(**{"json.return_value": ["DSL", "JSONPATH"]}),
                                 mock.Mock(text="[]"), mock.Mock(text="http:url")]
        openhab.install_channels(mock.Mock(), admin)
        self.assertEqual(admin.method_calls, [
            mock.call.post("/rest/addons/transformation-jsonpath/install"),
            mock.call.get("/rest/transformations/services"), mock.call.get("/rest/transformations/services"),
            mock.call.post("/rest/addons/binding-http/install"),
            mock.call.get("/rest/thing-types"), mock.call.get("/rest/thing-types")])

    def test_an_absent_service_still_fails_the_product(self):
        admin = mock.Mock()
        admin.get.return_value.json.return_value = ["DSL"]
        with mock.patch.object(openhab.time, "monotonic", side_effect=[0, 201]):
            with self.assertRaisesRegex(AssertionError, "JSONPATH"):
                openhab.install_channels(mock.Mock(), admin)
        admin.post.assert_called_once_with("/rest/addons/transformation-jsonpath/install")
