from flask import request,jsonify,render_template
from incident_engine import IncidentStore

def install_incidents(app,current_user,admin_required,log,db_path=None):
    store=IncidentStore(db_path) if db_path is not None else IncidentStore()
    app.extensions["incident_store"]=store
    @app.get("/incident-dashboard")
    @admin_required
    def incident_dashboard(): return render_template("incidents.html")
    @app.get("/api/incidents")
    @admin_required
    def incident_list():
        try: return jsonify(incidents=store.list(**{k:request.args.get(k) for k in ("status","severity","search")},limit=request.args.get("limit",300)),summary=store.summary())
        except ValueError as e: return jsonify(error=str(e)),400
    @app.get("/api/incidents/<int:incident_id>")
    @admin_required
    def incident_detail(incident_id):
        item=store.get(incident_id)
        if item is None: return jsonify(error="Incident not found"),404
        return jsonify(incident=item,history=store.history(incident_id))
    def mutate(i,note_only):
        data=request.get_json(silent=True) if request.is_json else None
        if request.headers.get("X-CloudShield-Request")!="incident-action" or not isinstance(data,dict): return jsonify(error="Invalid incident action request"),400
        notes=data.get("notes", ""); status=data.get("status", "")
        if not isinstance(notes,str) or not isinstance(status,str): return jsonify(error="Invalid input"),400
        actor=current_user()
        try:
            item=store.add_note(i,actor,notes) if note_only else store.update_status(i,status,actor,notes)
        except LookupError as e: return jsonify(error=str(e)),404
        except ValueError as e: return jsonify(error=str(e)),400
        log(actor,"INCIDENT_NOTE" if note_only else "INCIDENT_UPDATE",item["incident_code"],"ALLOWED","Investigation note recorded" if note_only else "Incident status: "+item["status"])
        return jsonify(message="Incident updated",incident=item)
    @app.post("/api/incidents/<int:incident_id>/status")
    @admin_required
    def incident_status(incident_id): return mutate(incident_id,False)
    @app.post("/api/incidents/<int:incident_id>/notes")
    @admin_required
    def incident_note(incident_id): return mutate(incident_id,True)
    return store
