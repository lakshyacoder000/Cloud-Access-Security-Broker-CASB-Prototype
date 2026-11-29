from collections import Counter
from datetime import datetime, timezone
from io import BytesIO, StringIO
import csv
import re
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, LongTable
from reportlab.graphics.shapes import Drawing, Rect, String

NAVY = colors.HexColor('#11253a')
BLUE = colors.HexColor('#087ba9')

def safe(value):
    # Export metadata only; mask common identifier/credential patterns in free text.
    text = str(value if value is not None else '')
    text = re.sub(r'(?i)\b(?:api[_-]?key|password|passwd|secret|token)\s*[:=]\s*[^\s,;]+', '[credential redacted]', text)
    text = re.sub(r'\b(?:\d[ -]?){10,19}\b', '[number redacted]', text)
    text = re.sub(r'\b[A-Z]{5}\d{4}[A-Z]\b', '[identifier redacted]', text)
    text = re.sub(r'[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}', '[email redacted]', text)
    return ''.join(c for c in text if c.isprintable())[:400]

def csv_cell(value):
    text = safe(value)
    if text.lstrip().startswith(('=', '+', '-', '@')):
        return "'" + text
    return text

def incident_csv(rows):
    fields = ['incident_code','created_at','severity','category','username','status','resolved_at','resolved_by']
    output = StringIO(newline='')
    writer = csv.writer(output)
    writer.writerow(fields)
    for row in rows:
        writer.writerow([csv_cell(row.get(k)) for k in fields])
    return output.getvalue().encode('utf-8-sig')

def collect(dashboard, files, logs, alerts, posture, store, evaluation):
    # No document bodies, raw bytes, passwords, or free-form investigation notes.
    findings = Counter()
    for f in files:
        for hit in f.get('findings', []):
            findings[str(hit.get('type','Unknown'))] += int(hit.get('count',0))
    with store.connect() as conn:
        conn.execute('BEGIN')
        incidents = [store.serialize(r) for r in conn.execute('SELECT * FROM incidents ORDER BY id DESC')]
        history = [dict(r) for r in conn.execute('SELECT incident_id, created_at, actor, action, old_status, new_status FROM incident_history ORDER BY id DESC LIMIT 100')]
    statuses = Counter(i['status'] for i in incidents)
    severity = Counter(i['severity'] for i in incidents)
    return dict(generated=datetime.now(timezone.utc).isoformat(timespec='seconds'), dashboard=dashboard,
                findings=dict(findings), incidents=incidents, history=history, statuses=statuses, severity=severity,
                evaluation=evaluation, posture=posture, logs=logs[:60], alerts=len(alerts))

def pdf_report(s):
    out = BytesIO()
    styles = getSampleStyleSheet()
    styles['Normal'].fontSize=9; styles['Normal'].leading=13
    styles['Heading1'].textColor=NAVY; styles['Heading2'].textColor=BLUE
    story=[]
    def p(text, style='Normal'):
        return Paragraph(escape(safe(text)), styles[style])
    def heading(text): story.append(p(text,'Heading2'))
    def table(headers, rows, widths):
        data=[[p(x) for x in headers]] + [[p(x) for x in row] for row in rows]
        if len(data)==1: data.append([p('No records')]+[p('') for _ in headers[1:]])
        t=LongTable(data,colWidths=widths,repeatRows=1,hAlign='LEFT')
        t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#dceaf4')),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#f1f5f9')]),('VALIGN',(0,0),(-1,-1),'TOP'),('BOTTOMPADDING',(0,0),(-1,-1),7),('TOPPADDING',(0,0),(-1,-1),7),('LINEBELOW',(0,0),(-1,0),0.7,BLUE)]))
        story.extend([t,Spacer(1,10)])
    d=s['dashboard']; comp=d['compliance']; ev=s['evaluation']
    story.extend([p('CloudShield AI','Heading1'),p('Security Assessment Report','Title'),p('CONFIDENTIAL | Administrator export | '+s['generated']),Spacer(1,12)])
    heading('01 / Executive security summary')
    table(['Metric','Observed value'],[(k,v) for k,v in [('Allowed operations',d['allowed']),('Blocked / denied operations',d['blocked']),('Current alerts',s['alerts']),('Stored files',d['files']),('Confidential files',d['confidential']),('Public files',d['public']),('Persistent incidents',len(s['incidents'])),('Prototype checklist score',str(comp['score'])+'%')]], [300,190])
    story.append(p('Current audit and file metrics are in-memory snapshots; incidents are persistent. Counts cover retained records, not lifetime traffic.'))
    heading('02 / Compliance and cloud posture')
    table(['Prototype control','Result'],[(x['name'],'PASS' if x['pass'] else 'FAIL') for x in comp['checks']],[395,95])
    table(['Severity','Affected resource','Finding'],[(x.get('severity'),x.get('file'),x.get('issue')) for x in s['posture']],[75,130,285])
    story.append(p('Checklist score is not regulatory certification. Posture is a simulated cloud assessment.'))
    heading('03 / Data loss prevention')
    table(['Finding type','Occurrences in stored files'],sorted(s['findings'].items()),[300,190])
    story.append(p('Pattern and checksum findings can overlap; counts are not unique identities or verified account numbers. Blocked uploads are not stored files.'))
    heading('04 / AI model evaluation')
    story.append(p(f"{ev['dataset']} | Training: {ev['training_samples']} | Test: {ev['test_samples']}"))
    models=[('Rule-based','existing_behavioral_thresholds'),('Isolation Forest','isolation_forest'),('Hybrid','hybrid')]
    drawing=Drawing(490,125)
    for i,(label,key) in enumerate(models):
        y=95-i*34; val=100*ev[key]['accuracy']
        drawing.add(String(0,y+3,label,fontSize=10,fillColor=NAVY))
        drawing.add(Rect(110,y,325,14,fillColor=colors.HexColor('#e2e8f0'),strokeColor=None))
        drawing.add(Rect(110,y,325*val/100,14,fillColor=BLUE if i<2 else colors.HexColor('#15803d'),strokeColor=None))
        drawing.add(String(440,y+3,f'{val:.1f}%',fontSize=9,fillColor=NAVY))
    story.append(drawing)
    keys=['accuracy','precision','recall','f1_score','false_positive_rate']
    table(['Model','Accuracy','Precision','Recall','F1','FPR'],[[label]+[f'{ev[key][k]*100:.2f}%' for k in keys] for label,key in models],[110,76,76,76,76,76])
    story.append(p('Synthetic evaluation only; not a measured production detection rate.'))
    heading('05 / Persistent incident response')
    table(['Status','Count'],sorted(s['statuses'].items()),[300,190])
    table(['Severity','Count'],sorted(s['severity'].items()),[300,190])
    table(['Incident','Category','User','Severity','Status'],[(i['incident_code'],i['category'],i['username'],i['severity'],i['status']) for i in s['incidents'][:100]],[90,150,90,70,90])
    story.append(p('Latest 100 incidents shown; CSV contains all incident metadata.'))
    heading('06 / Incident activity history')
    table(['Incident','UTC time','Actor','Action / transition'],[(f"INC-{h['incident_id']:06d}",h['created_at'],h['actor'],f"{h['action']}: {h['old_status'] or '-'} to {h['new_status'] or '-'}") for h in s['history']],[90,130,80,190])
    heading('07 / Recent audit trail')
    table(['Local time','User','Action','Result'],[(l.get('time'),l.get('user'),l.get('action'),l.get('result')) for l in s['logs']],[90,110,160,130])
    story.append(p('Latest 60 audit entries; document contents, raw targets, free-text details and investigation notes excluded from exports.'))
    heading('08 / Recommended next actions')
    for x in comp['checks']:
        if not x['pass']: story.append(p('Review failed control: '+x['name']))
    if any(i['status']!='RESOLVED' for i in s['incidents']): story.append(p('Review active incidents, verify containment and record resolution in the response center.'))
    story.append(p('Use synthetic data for demonstrations. Restrict report access and storage to authorized administrators.'))
    def footer(c,doc):
        c.setStrokeColor(BLUE); c.line(52,48,543,48); c.setFont('Helvetica',8); c.setFillColor(NAVY)
        c.drawString(52,34,'CloudShield AI | Confidential | Academic prototype'); c.drawRightString(543,34,f'Page {doc.page}')
    SimpleDocTemplate(out,pagesize=A4,leftMargin=46,rightMargin=46,topMargin=48,bottomMargin=62,title='CloudShield AI Security Assessment').build(story,onFirstPage=footer,onLaterPages=footer)
    return out.getvalue()
