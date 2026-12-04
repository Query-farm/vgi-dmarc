#!/usr/bin/env python3
"""Verify a compiled worker from outside the checkout using stock DuckDB."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import tempfile
import duckdb
ROOT=Path(__file__).resolve().parents[1]
NAME=ROOT.name.removeprefix('vgi-')
def quote(value): return "'"+str(value).replace("'","''")+"'"
@contextmanager
def server(command, **kwargs):
    child=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,**kwargs)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout,selectors.EVENT_READ)
            if not selector.select(timeout=15): raise RuntimeError('Server startup timed out')
            line=child.stdout.readline().strip()
        if not line.startswith('PORT:'): raise RuntimeError('Invalid server startup: '+line)
        yield 'http://127.0.0.1:'+str(int(line[5:]))
    finally:
        child.terminate()
        try: child.wait(timeout=5)
        except subprocess.TimeoutExpired: child.kill();child.wait()
        if child.returncode not in (0,-15): print(child.stderr.read(),file=sys.stderr)

def run(worker,directory,base=None):
    env={k:v for k,v in os.environ.items() if not k.startswith(('SITEMAP_','DMARC_'))}
    if base: env.update(SITEMAP_LOCAL_ORIGINS=base,SITEMAP_ORIGIN_INTERVAL_MS='100')
    with server([str(worker),'--http','--host','127.0.0.1','--port','0'],cwd=directory,env=env) as endpoint:
        with duckdb.connect(config={'extension_repository_directory':str(directory/'repositories')}) as con:
            con.execute("SET TimeZone='UTC'; SET allow_extension_repositories='allowed'")
            con.execute("CREATE EXTENSION REPOSITORY query_farm WITH PREFIX 'https://duckdb-extensions.query.farm'")
            con.execute('INSTALL vgi FROM query_farm; LOAD vgi FROM query_farm; INSTALL httpfs; LOAD httpfs')
            con.execute(f"ATTACH {quote(NAME)} (TYPE vgi, LOCATION {quote(endpoint)})")
            checks=[]
            def check(name,sql,expected):
                rows=con.execute(sql).fetchall()
                if rows!=expected: raise AssertionError(f'{name}: {rows!r} != {expected!r}')
                checks.append({'name':name,'status':'passed','sql':sql,'rows':rows})
            if NAME=='sitemap':
                con.execute('CREATE TEMP TABLE observed AS SELECT * FROM sitemap.main.crawl('+quote(base+'/root.xml')+')')
                check('nested compressed sitemap coverage',"SELECT kind,count(*) FROM observed GROUP BY kind ORDER BY kind",[('document',4),('error',3),('sitemap',6),('url',3)])
                check('partial failures remain queryable',"SELECT error FROM observed WHERE error IS NOT NULL ORDER BY error",[('duplicate_document',),('http_404',),('index_cycle',)])
                check('hreflang and date-only precision',"SELECT loc,lastmod,alternate_languages[1],alternate_urls[1] FROM observed WHERE kind='url' AND entry_index=0",[('https://example.test/a','2026-12-01','de','https://example.test/de/a')])
                check('preserve empty child inputs',"SELECT t.id,p.loc FROM (VALUES (1,'<urlset/>')) t(id,xml) LEFT JOIN LATERAL sitemap.main.parse(t.xml) p ON true",[(1,None)])
                check('large result fanout',"SELECT count(*) FROM sitemap.main.parse('<urlset>'||repeat('<url><loc>https://example.test/a</loc></url>',1000)||'</urlset>')",[(1000,)])
                check('multiple input Arrow batches',"SELECT count(*),min(p.error) FROM range(5000) t(i), sitemap.main.parse('invalid:'||i) p",[(5000,'invalid_xml')])
                check('null and DTD diagnostics',"SELECT p.error FROM (VALUES (NULL),('<!DOCTYPE urlset SYSTEM \"file:///etc/passwd\"><urlset/>')) t(xml),sitemap.main.parse(t.xml) p ORDER BY p.error",[('doctype_forbidden',),('null_input',)])
                # An authored traffic table makes the coverage article reproducible.
                con.execute("CREATE TEMP TABLE traffic(url,clicks) AS VALUES ('https://example.test/a',80),('https://example.test/c',20)")
                article_sql="WITH urls AS (SELECT loc, count(*) occurrences FROM observed WHERE kind='url' GROUP BY loc) SELECT coalesce(u.loc,t.url) url, coalesce(u.occurrences,0) sitemap_entries, coalesce(t.clicks,0) clicks FROM urls u FULL JOIN traffic t ON u.loc=t.url ORDER BY url"
                expected=[('https://example.test/a',2,80),('https://example.test/b',1,0),('https://example.test/c',0,20)]
            else:
                def relation(fn,file): return f'read_blob({quote(ROOT / "test/fixtures" / file)}) f, dmarc.main.{fn}(f.content) r'
                con.execute('CREATE TEMP TABLE records AS SELECT r.* FROM '+relation('read_report','legacy.xml.gz'))
                check('exact large integers',"SELECT message_count::VARCHAR FROM "+relation('read_report','exact.xml')+' WHERE record_index=0',[('9007199254740993',)])
                check('gzip counts and UTC timestamps',"SELECT sum(message_count),min(report_begin)::VARCHAR FROM records",[(100,'2024-01-01 00:00:00+00')])
                check('current policy fields',"SELECT DISTINCT policy_np,policy_testing,discovery_method,policy_pct FROM "+relation('read_report','current.xml'),[('reject','n','treewalk',None)])
                check('ZIP multiple reports',"SELECT count(*),sum(message_count),count(DISTINCT report_key) FROM "+relation('read_report','reports.zip'),[(4,200,2)])
                check('repeated raw auth results',"SELECT record_index,count(*) FROM "+relation('read_auth_results','one.zip')+' GROUP BY record_index ORDER BY record_index',[(0,3),(1,3)])
                for file,error in [('corrupt.zip','zip_crc_mismatch'),('traversal.zip','invalid_zip'),('bomb.zip','expanded_size_limit')]:check(file,'SELECT error FROM '+relation('read_report',file),[(error,)])
                check('multiple input Arrow batches',"SELECT count(*),min(r.error) FROM range(5000) t(i),dmarc.main.parse('invalid:'||i) r",[(5000,'invalid_xml')])
                check('null input',"SELECT error FROM dmarc.main.read_report(NULL)",[('null_input',)])
                article_sql="SELECT source_ip, sum(message_count) messages, dkim_aligned, spf_aligned, dmarc_pass FROM records GROUP BY source_ip,dkim_aligned,spf_aligned,dmarc_pass ORDER BY source_ip"
                expected=[('192.0.2.1',75,'pass','fail',True),('2001:db8::1',25,'fail','fail',False)]
            check('executed article',article_sql,expected)
            cursor=con.execute(article_sql)
            article={'sql':article_sql,'columns':[d[0] for d in cursor.description],'rows':cursor.fetchall()}
            receipt={'status':'passed','executed_at':datetime.now(timezone.utc).isoformat(),'engine':'stock DuckDB','engine_version':duckdb.__version__,'extension_version':con.execute("SELECT extension_version FROM duckdb_extensions() WHERE extension_name='vgi'").fetchone()[0],'transport':'resident HTTP','isolated_compiled_artifact':True,'worker_sha256':hashlib.sha256(worker.read_bytes()).hexdigest(),'checks':checks,'article':article}
            evidence=ROOT/'examples/audit';evidence.mkdir(exist_ok=True)
            (evidence/'results.json').write_text(json.dumps(receipt,indent=2)+'\n')
            print(json.dumps(receipt,indent=2))

def main():
    with tempfile.TemporaryDirectory(prefix='vgi-'+NAME+'-stock-') as tmp:
        directory=Path(tmp);worker=directory/('vgi-'+NAME+'-worker')
        shutil.copy2(ROOT/'dist'/worker.name,worker)
        if NAME=='sitemap':
            with server([sys.executable,str(ROOT/'test/mock_api/server.py')],cwd=directory) as base:run(worker,directory,base)
        else:run(worker,directory)
if __name__=='__main__': main()
