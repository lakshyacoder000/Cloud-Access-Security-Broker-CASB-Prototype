from io import BytesIO
from flask import jsonify, send_file, render_template, make_response
from report_engine import collect, pdf_report, incident_csv

def install_reports(app, admin_required, current_user, log, files, logs, alerts, store, evaluate, dashboard, scan):
    def protect(response):
        response = make_response(response)
        response.headers['Cache-Control']='no-store, private'
        response.headers['X-Content-Type-Options']='nosniff'
        return response
    def snapshot():
        # Reuse existing protected views. Posture scan records its normal audit event.
        posture=scan().get_json()
        data=dashboard().get_json()
        return collect(data,list(files.copy().values()),list(logs),list(alerts),posture,store,evaluate())
    @app.get('/report-dashboard')
    @admin_required
    def report_dashboard():
        return protect(render_template('reports.html'))
    @app.get('/api/reports/pdf')
    @admin_required
    def report_pdf():
        payload=pdf_report(snapshot())
        log(current_user(),'REPORT_EXPORT','security-assessment.pdf','ALLOWED','PDF generated')
        return protect(send_file(BytesIO(payload),mimetype='application/pdf',as_attachment=True,download_name='cloudshield-security-assessment.pdf'))
    @app.get('/api/reports/incidents.csv')
    @admin_required
    def report_csv():
        with store.connect() as conn:
            rows=[store.serialize(r) for r in conn.execute('SELECT * FROM incidents ORDER BY id DESC')]
        payload=incident_csv(rows)
        log(current_user(),'REPORT_EXPORT','incidents.csv','ALLOWED','CSV generated')
        return protect(send_file(BytesIO(payload),mimetype='text/csv',as_attachment=True,download_name='cloudshield-incidents.csv'))
