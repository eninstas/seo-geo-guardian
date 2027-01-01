import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import guardian as g

SITE = "https://example.com/"
HTML = '''<!doctype html><html><head><title>Home</title><meta name="description" content="A sample page">
<link rel="canonical" href="{url}"><script type="application/ld+json">{{"@type":"WebPage"}}</script></head>
<body><main><h1>Home</h1>{content}</main></body></html>'''


def page(url=SITE, content=""):
    return HTML.format(url=url, content=content).encode()


def sitemap(*paths):
    return ('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' +
            ''.join('<url><loc>' + SITE.rstrip('/') + p + '</loc></url>' for p in paths) + '</urlset>')


class ParserTest(unittest.TestCase):
    def test_valid(self):
        row = g.inspect_page(SITE, page(content='<a href="#x">Go</a><p id="x">Example</p>'))
        self.assertEqual(row["issues"], [])
        self.assertEqual(row["anchor_refs"], [(SITE, "x")])
        self.assertEqual(row["schema_types"], ["WebPage"])

    def test_failure_categories(self):
        markup = page("https://example.com/wrong/", '<img src="/missing.png"><span id="x"></span><span id="x"></span><a href="#missing">Go</a>')
        row = g.inspect_page(SITE, markup, headers={"x-robots-tag": "noindex"})
        names = {x["code"] for x in row["issues"]}
        self.assertTrue({"canonical_mismatch", "index_block", "image_alt_missing", "image_dimensions_missing", "duplicate_id", "local_anchor_missing"} <= names)

    def test_relative_canonical_and_external_reference(self):
        row = g.inspect_page(SITE, page("/", '<a href="https://other.example/">external</a>'))
        self.assertEqual(row["canonical"], [SITE])
        self.assertEqual(row["links"], [])

    def test_jsonld_invalid(self):
        row = g.inspect_page(SITE, page().replace(b'{"@type":"WebPage"}', b'{'))
        self.assertIn("jsonld_invalid", [x["code"] for x in row["issues"]])

    def test_fingerprint_volatile_time(self):
        r = g.inspect_page(SITE, page(content="A"))
        self.assertEqual(g.fingerprint(r), g.fingerprint(dict(r, checked_at="later")))
        self.assertNotEqual(g.fingerprint(r), g.fingerprint(g.inspect_page(SITE, page(content="B"))))

    def test_origin_security(self):
        self.assertFalse(g.same_origin("https://example.com.evil.test/", SITE))
        self.assertFalse(g.same_origin("https://example.com:444/", SITE))
        self.assertRaises(ValueError, g.clean_url, "https://user:pw@example.com/")
        with patch("guardian.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
            self.assertRaises(ValueError, g.safe_public_host, SITE)


class OfflineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.site = self.root / "public"
        self.site.mkdir()
        (self.site / "robots.txt").write_text("User-agent: *\nDisallow:\n", encoding="utf-8")
        (self.site / "sitemap.xml").write_text(sitemap("/", "/guide/"), encoding="utf-8")
        (self.site / "index.html").write_bytes(page(content='<a href="/guide/">Guide</a>'))
        (self.site / "guide").mkdir()
        (self.site / "guide" / "index.html").write_bytes(page(SITE+"guide/", '<p>Guide body</p>'))
        self.state, self.report = self.root/"state.json", self.root/"report.json"
        self.args = ["--site", SITE, "--offline", str(self.site), "--state", str(self.state), "--report", str(self.report), "--max-pages", "5"]

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, *suffix):
        return g.main(self.args + list(suffix))

    def test_full_then_incremental(self):
        self.assertEqual(self.call("--full"), 0)
        first = json.loads(self.state.read_text())
        self.assertEqual(len(first["rows"]), 2)
        (self.site/"guide"/"index.html").write_bytes(page(SITE+"guide/", "<p>Changed</p>"))
        changed = self.root/"changed.json"
        changed.write_text(json.dumps([SITE+"guide/"]))
        self.assertEqual(self.call("--changed", str(changed)), 0)
        report = json.loads(self.report.read_text())
        self.assertEqual(report["fresh_checks"], 1)
        self.assertEqual(report["cached_count"], 2)
        self.assertEqual(report["updated_fingerprints"], [SITE+"guide/"])

    def test_broken_image_and_gate(self):
        (self.site/"index.html").write_bytes(page(content='<img src="/missing.png" alt="Example" width="100" height="100">'))
        self.assertEqual(self.call("--full", "--check-refs", "--gate"), 2)
        report = json.loads(self.report.read_text())
        self.assertEqual(report["reference_checks"][0]["http"], 404)
        self.assertEqual(report["issue_counts_fresh"]["image_http"], 1)

    def test_deleted_url(self):
        self.assertEqual(self.call("--full"), 0)
        (self.site/"sitemap.xml").write_text(sitemap("/"))
        (self.site/"guide"/"index.html").unlink()
        changed = self.root/"changed.json"
        changed.write_text("[]")
        self.assertEqual(self.call("--changed", str(changed), "--gate"), 0)
        self.assertEqual(json.loads(self.report.read_text())["deleted_checks"][0]["http"], 404)

    def test_robots_and_traversal(self):
        (self.site/"robots.txt").write_text("User-agent: *\nDisallow: /guide/\n")
        self.assertEqual(self.call("--full", "--gate"), 2)
        transport = g.OfflineTransport(SITE, self.site)
        self.assertRaises(ValueError, transport.request, SITE+"%2e%2e/private.txt")
        self.assertRaises(ValueError, transport.request, "https://other.example/sample")

    def test_sitemap_index(self):
        (self.site/"part.xml").write_text(sitemap("/", "/guide/"))
        (self.site/"sitemap.xml").write_text('<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>https://example.com/part.xml</loc></sitemap></sitemapindex>')
        self.assertEqual(self.call("--full"), 0)
        self.assertEqual(json.loads(self.report.read_text())["scope_count"], 2)

    def test_budget_and_foreign_change(self):
        with self.assertRaises(SystemExit) as e:
            self.call("--full", "--max-pages", "1")
        self.assertEqual(e.exception.code, 1)
        self.assertEqual(self.call("--full"), 0)
        changed = self.root/"changed.json"
        changed.write_text('["https://other.example/"]')
        with self.assertRaises(SystemExit) as e:
            self.call("--changed", str(changed))
        self.assertEqual(e.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
