"""Render only results captured by the packaged stock-DuckDB verifier."""
from pathlib import Path
import html,json
HERE=Path(__file__).resolve().parent
NAME=HERE.parents[1].name.removeprefix('vgi-')
r=json.loads((HERE/'results.json').read_text())
a=r['article']
def esc(v):return html.escape('NULL' if v is None else str(v))
display_sql = a['sql']
for token in [' FROM ', ' WHERE ', ' GROUP BY ', ' ORDER BY ', ' FULL JOIN ', ') SELECT ']:
    display_sql = display_sql.replace(token, ('\n' + token.strip() + ' ') if token != ') SELECT ' else ')\nSELECT ')
display_sql = display_sql.replace(', ', ',\n  ')
headings=''.join('<th>'+esc(c)+'</th>' for c in a['columns'])
rows=''.join('<tr>'+''.join('<td>'+esc(v)+'</td>' for v in row)+'</tr>' for row in a['rows'])
if NAME=='sitemap':
 title='Find duplicate sitemap URLs and pages missing from your sitemap'
 intro='A sitemap coverage audit needs more than a URL list. Duplicate entries can inflate counts, and an unreadable child sitemap can make a missing page look like a publishing error. This example keeps traversal diagnostics beside the URL relation and joins the deduplicated URL inventory to an authored traffic table.'
 setup="CREATE TEMP TABLE observed AS\nSELECT * FROM sitemap.main.crawl('https://your-site.example/sitemap-index.xml');\n\n-- Inspect these before treating coverage as complete.\nSELECT source, error FROM observed WHERE error IS NOT NULL ORDER BY source;\n\n-- Authored traffic values for this example; replace with your export.\nCREATE TEMP TABLE traffic(url, clicks) AS VALUES\n  ('https://example.test/a', 80), ('https://example.test/c', 20);"
 note='Executed against authored loopback sitemaps: a nested index, gzip URL list, duplicate reference, cycle, empty document and missing document. The crawl returned four successful document observations and three diagnostic rows. The results below describe only the observed URLs; the missing branch prevents a complete-coverage claim.'
 explain='Page /a appears twice and has 80 fixture clicks. Page /b appears once and has no matching traffic row. Page /c has 20 fixture clicks but was absent from the successfully read sitemap documents. Because the crawl has a missing branch, investigate that failure before deciding /c needs to be added. Zero clicks here means no matching row in this supplied export, not proof of zero search demand or indexation.'
 details='The worker preserves original lastmod text, valid priority values and aligned hreflang/URL arrays. It reads referenced sitemap documents on the exact root origin, never the pages or alternate URLs themselves. Limits, cycles, duplicate document references and failed HTTP responses stay visible. It does not evaluate robots.txt or submit sitemaps to search engines.'
else:
 title='Find DMARC alignment failures without multiplying message counts'
 intro='A receiver may report a passing SPF check for a vendor domain while reporting failed SPF alignment with the message Author Domain. Repeated DKIM signatures add another complication: expanding them beside message counts can inflate totals. This example keeps one count row per aggregate record and inspects raw authentication checks separately.'
 setup="CREATE TEMP TABLE records AS\nSELECT r.*\nFROM read_blob('report.xml.gz') f, dmarc.main.read_report(f.content) r;\n\n-- Raw results are a separate child relation: do not sum message counts after this expansion.\nSELECT record_index, mechanism, auth_domain, result\nFROM read_blob('report.xml.gz') f, dmarc.main.read_auth_results(f.content) a\nORDER BY record_index, mechanism, auth_index;"
 note='Executed with authored reports: 100 messages in two aggregate records and six raw authentication observations. The first record reports aligned DKIM success. The second reports raw SPF success for bounce.vendor.test and raw DKIM success for vendor.test, but both aligned results fail for example.test. No mailbox was accessed and no authentication was independently performed.'
 explain='The 75-message source passes through reported DKIM alignment even though SPF alignment fails. The 25-message source fails both aligned checks. Summing these two record rows preserves 100 messages; joining each record directly to its three raw authentication rows and summing would produce 300. Aggregate children before joining, or use EXISTS when filtering records by an authentication observation.'
 details='Use report_key and record_index to relate records to authentication rows. report_key is an identity hint; document_sha256 distinguishes differing decoded bodies. Identical hashes can identify exact redeliveries, but colliding report identities with different hashes need investigation. Current and legacy aggregate namespaces are supported. The parser does not authenticate the reporter, validate the complete XSD, query DNS or establish who sent the messages.'
page=f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)} | DuckDB SQL</title><meta name="description" content="{esc(intro)}">
<style>body{{max-width:1120px;margin:48px auto;padding:0 24px;background:#fafbf9;color:#20352e;font:17px/1.65 system-ui,sans-serif}}h1,h2{{line-height:1.2}}h1{{font-size:42px;max-width:950px}}h2{{margin-top:40px}}a{{color:#146175}}pre{{background:#edf2ef;padding:20px;overflow:auto;border-radius:8px;font-size:14px}}.scroll{{overflow:auto}}table{{border-collapse:collapse;width:100%;font-size:14px}}td,th{{text-align:left;padding:10px;border-bottom:1px solid #c7d7cf}}th{{background:#e8efea}}.note{{border-left:4px solid #479479;padding:12px 20px;background:#eff5ef}}.muted{{color:#55665e}}</style>
<p class="muted">Query.Farm · Executed SQL tutorial · TypeScript worker v0.1.0</p>
<h1>{esc(title)}</h1><p>{esc(intro)}</p><p class="note">{esc(note)}</p>
<h2>Capture observations once</h2><p>Attach the worker using the <a href="../../README.md">setup instructions</a>, then materialize the data for reuse. Replace the example path or URL with your input:</p><pre><code>{esc(setup)}</code></pre>
<h2>Join and aggregate at the right level</h2><pre><code>{esc(display_sql)}</code></pre><div class="scroll"><table><thead><tr>{headings}</tr></thead><tbody>{rows}</tbody></table></div><p>{esc(explain)}</p>
<h2>Preserve the limits of the evidence</h2><p>{esc(details)}</p>
<h2>Reproduce the result</h2><pre><code>make example-audit</code></pre><p>This command builds a standalone executable, runs it outside the checkout with stock DuckDB and authored fixtures, checks the displayed result, and regenerates this article. It requires Bun and uv. Initial package and signed extension installation uses the network; the article's source data is local and synthetic.</p>
<p class="muted">Executed {esc(r['executed_at'])} · stock DuckDB {esc(r['engine_version'])} · VGI {esc(r['extension_version'])}. <a href="results.json">Captured SQL, results and executable hash</a>.</p></html>'''
(HERE/'report.html').write_text(page)
print(HERE/'report.html')
