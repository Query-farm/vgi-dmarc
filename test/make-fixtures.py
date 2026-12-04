from pathlib import Path
import gzip,zipfile,io
p=Path(__file__).resolve().parent / 'fixtures';p.mkdir(exist_ok=True)
header='''<report_metadata><org_name>Example Receiver</org_name><email>reports@example.test</email><report_id>report-001</report_id><date_range><begin>1704067200</begin><end>1704153599</end></date_range></report_metadata><policy_published><domain>example.test</domain><p>reject</p><sp>quarantine</sp>{extra}</policy_published>'''
def record(ip,count,dkim,spf):
 return f'''<record><row><source_ip>{ip}</source_ip><count>{count}</count><policy_evaluated><disposition>{'none' if dkim=='pass' else 'quarantine'}</disposition><dkim>{dkim}</dkim><spf>{spf}</spf><reason><type>local_policy</type><comment>Authored fixture</comment></reason></policy_evaluated></row><identifiers><header_from>example.test</header_from></identifiers><auth_results><dkim><domain>{"example.test" if dkim=="pass" else "vendor.test"}</domain><selector>one</selector><result>pass</result></dkim><dkim><domain>vendor.test</domain><selector>two</selector><result>fail</result></dkim><spf><domain>bounce.vendor.test</domain><scope>mfrom</scope><result>pass</result></spf></auth_results></record>'''
legacy='<feedback>'+header.format(extra='<pct>100</pct>')+record('192.0.2.1',75,'pass','fail')+record('2001:db8::1',25,'fail','fail')+'</feedback>'
current='<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">'+header.replace('report-001','report-002').format(extra='<np>reject</np><testing>n</testing><discovery_method>treewalk</discovery_method>')+record('192.0.2.1',75,'pass','fail')+record('2001:db8::1',25,'fail','fail')+'</feedback>'
for name,xml in [('legacy',legacy),('current',current),('exact',legacy.replace('<count>75</count>','<count>9007199254740993</count>'))]:
 (p/(name+'.xml')).write_text(xml)
(p/'legacy.xml.gz').write_bytes(gzip.compress(legacy.encode(),mtime=0))
def zipbytes(entries):
 f=io.BytesIO()
 with zipfile.ZipFile(f,'w',zipfile.ZIP_DEFLATED) as z:
  for name,content in entries: z.writestr(name,content)
 return f.getvalue()
(p/'reports.zip').write_bytes(zipbytes([('legacy.xml',legacy),('current.xml',current)]))
(p/'one.zip').write_bytes(zipbytes([('legacy.xml',legacy)]))
(p/'traversal.zip').write_bytes(zipbytes([('../outside.xml',legacy)]))
(p/'bomb.zip').write_bytes(zipbytes([('huge.xml','x'*(9*1024*1024))]))
corrupt=bytearray((p/'one.zip').read_bytes());i=corrupt.index(b'PK\x01\x02');corrupt[i+16]^=1;(p/'corrupt.zip').write_bytes(corrupt)

import re
(p / "no-auth.xml").write_text(re.sub("<auth_results>.*?</auth_results>", "", legacy))
first = re.search("<record>.*?</record>", legacy).group(0)
(p / "many.xml").write_text(legacy[:legacy.index("<record>")] + first * 1000 + "</feedback>")
