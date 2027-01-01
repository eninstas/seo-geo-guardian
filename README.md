# SEO/GEO Guardian

A dependency-free Python CLI for incremental, bounded, read-only SEO and generative-engine discoverability checks. Developed from lessons learned operating a real multi-thousand-page information portal, but independent of its codebase, data and infrastructure.

## What it checks

- XML sitemaps and bounded same-origin sitemap indexes.
- HTTP status, redirects, canonical links and index/follow directives.
- Titles, descriptions, H1, duplicate IDs and anchors.
- JSON-LD syntax, types and basic consistency.
- Image source, alt attribute and dimensions; optional same-origin HTTP reference and image MIME checks.
- Duplicate titles/descriptions/content heuristics, cross-page anchors, sitemap-only reachability and orphan candidates.
- Search/AI crawler permission counts from robots.txt.
- Incremental state, explicit change manifests and content fingerprints; JSON and Markdown reports; CI-friendly exit codes.

No AI API calls, analytics modification, uploads, credentials, or search-engine notifications. This tool cannot certify search ranking, indexation, rich results or AI citations.

## Requirements

Python 3.10+; standard library only. Run from the repository directory.

### Offline pre-deployment audit

Use the root of a static site's exported files, including its robots.txt (optional) and sitemap.xml. URLs in XML/HTML should match the final HTTPS origin.

    python guardian.py --site https://example.com/ --offline ./public --full --max-pages 100 --state audit-state-offline.json --report audit-report-offline.json --check-refs --max-refs 200 --gate

Offline transport never accesses the network. A route such as /guide/ maps to public/guide/index.html. Other URLs must map to actual exported files. Query strings map to the same static path.

Try the bundled synthetic example first:

    python guardian.py --site https://example.com/ --offline examples/static-site --full --state audit-state-demo.json --report audit-report-demo.json --check-refs --gate

It consists of two linked pages and requires no network; after inspecting the reports, keep or delete them locally.

### Live audit (only sites you own or are authorized to test)

    python guardian.py --site https://example.com/ --full --max-pages 100 --state audit-state-live.json --report audit-report-live.json --delay 0.5 --check-refs --max-refs 200 --gate

The tool fetches the sitemap and robots.txt, never follows redirects, only requests the specified HTTPS origin, blocks non-public network addresses, disables environment proxies, and applies caps and sequential delays. It is a local CLI for trusted authorized domains, not a network security sandbox or public crawling API.

### Incremental release verification

After an initial full run, write changed.json containing exact canonical URL strings, e.g.

    ["https://example.com/guide/"]

Run the same transport with --changed changed.json instead of --full. New sitemap URLs are automatically included; removed URLs are checked for 404 or 410. Unchanged rows are reused explicitly; a cached row is not a fresh HTTP check. Use a fresh full audit after a shared-template change, configuration change or when you need complete current evidence. Keep separate state files for offline and live checks. Use --conditional to send ETag/Last-Modified validators during live fetches; do not use it to bypass a required fresh content check.

### Output

The JSON report lists fresh findings, cache coverage, crawler policies, referenced-resource results and aggregate diagnostics. A Markdown summary is written alongside it. State files are local artifacts, may contain page metadata, and are excluded by default naming conventions.

Exit codes: 0 completed; 1 input, transport configuration or budget failure; 2 (with --gate) P0/P1 findings in the fresh scope. P0 indicates indexability/critical route failure; P1 is a substantive quality/reference problem; P2 is advisory. Review aggregate/cached issues separately. A green incremental gate is not proof the entire site was freshly checked.

### Scope and limitations

HTMLParser reads the delivered UTF-8 markup, not JavaScript-rendered DOM; CSS resources, srcset, external links and actual image decoding are not checked. Robots parsing is an approximation; a robots-disallowed URL is not fetched. A missing robots.txt is treated as allow-all. Reachability is sitemap-only, not a definitive orphan or duplicate-content assessment. There is no automatic production deployment or IndexNow integration.

### Tests

    python -m unittest discover -s tests -v

Tests use synthetic offline pages; no public network access, site credentials or real website content are needed.

## Project status

Initial standalone, tested release. Examples use example.com and fictional content only. Repository contains no live project files, crawl outputs, sensitive credentials or proprietary source materials.

## License

MIT; see [LICENSE](LICENSE).
