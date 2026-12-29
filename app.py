import os
import secrets
import sqlite3
from datetime import datetime, date
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, g
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, "promoconnect.db")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Set COOKIE_SECURE=1 when deployed behind HTTPS.
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=1024 * 1024,
)

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 user_type TEXT NOT NULL CHECK(user_type IN ('creator','promoter','both')),
 bio TEXT DEFAULT '',
 location TEXT DEFAULT '',
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS campaigns (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 title TEXT NOT NULL,
 description TEXT NOT NULL,
 category TEXT NOT NULL,
 location TEXT NOT NULL,
 platform TEXT NOT NULL,
 budget REAL NOT NULL CHECK(budget >= 0),
 deadline TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','in_progress','completed','cancelled')),
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pitches (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 campaign_id INTEGER NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
 promoter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 proposal TEXT NOT NULL,
 requested_budget REAL NOT NULL CHECK(requested_budget >= 0),
 deliverables TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','rejected','withdrawn')),
 created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL,
 UNIQUE(campaign_id, promoter_id)
);
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 pitch_id INTEGER NOT NULL REFERENCES pitches(id) ON DELETE CASCADE,
 sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 body TEXT NOT NULL,
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reviews (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 campaign_id INTEGER NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
 reviewer_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 reviewee_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
 comment TEXT NOT NULL,
 created_at TEXT NOT NULL,
 UNIQUE(campaign_id, reviewer_id)
);
CREATE INDEX IF NOT EXISTS idx_campaign_status ON campaigns(status, deadline);
CREATE INDEX IF NOT EXISTS idx_pitches_campaign ON pitches(campaign_id);
CREATE INDEX IF NOT EXISTS idx_messages_pitch ON messages(pitch_id, created_at);
"""

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = sqlite3.connect(DATABASE)
    db.executescript(SCHEMA)
    db.commit()
    db.close()

@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("_csrf")
        submitted = request.form.get("_csrf")
        if not token or not submitted or not secrets.compare_digest(token, submitted):
            abort(400, "Invalid form token. Please reload and try again.")

@app.context_processor
def inject_globals():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["_csrf"], "current_user": current_user()}

def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    return get_db().execute("SELECT id,name,email,user_type, bio, location FROM users WHERE id=?", (user_id,)).fetchone()

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_user():
            flash("Please sign in first.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def campaign_owner_required(campaign):
    if not campaign or campaign["owner_id"] != session.get("user_id"):
        abort(404)

def pitch_participant_required(pitch):
    if not pitch:
        abort(404)
    campaign = get_db().execute("SELECT owner_id FROM campaigns WHERE id=?", (pitch["campaign_id"],)).fetchone()
    if session.get("user_id") not in (pitch["promoter_id"], campaign["owner_id"]):
        abort(404)

@app.route("/")
def index():
    db = get_db()
    campaigns = db.execute("""
      SELECT c.*, u.name AS owner_name,
      (SELECT COUNT(*) FROM pitches p WHERE p.campaign_id=c.id) AS pitch_count
      FROM campaigns c JOIN users u ON u.id=c.owner_id
      WHERE c.status='open' AND c.deadline >= ?
      ORDER BY c.created_at DESC LIMIT 12
    """, (date.today().isoformat(),)).fetchall()
    return render_template("index.html", campaigns=campaigns)

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name","").strip()
        email = request.form.get("email","").strip().lower()
        password = request.form.get("password","")
        user_type = request.form.get("user_type","")
        if len(name) < 2 or len(name) > 80:
            flash("Name must be between 2 and 80 characters.", "danger")
        elif "@" not in email or len(email) > 160:
            flash("Enter a valid email address.", "danger")
        elif len(password) < 10:
            flash("Use a password with at least 10 characters.", "danger")
        elif user_type not in ("creator","promoter","both"):
            flash("Choose an account type.", "danger")
        else:
            try:
                db = get_db()
                cur = db.execute(
                    "INSERT INTO users(name,email,password_hash,user_type,created_at) VALUES(?,?,?,?,?)",
                    (name,email,generate_password_hash(password),user_type,datetime.utcnow().isoformat())
                )
                db.commit()
                session.clear()
                session["user_id"] = cur.lastrowid
                session["_csrf"] = secrets.token_urlsafe(32)
                flash("Your account is ready.", "success")
                return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError:
                flash("An account with that email already exists.", "danger")
    return render_template("register.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email","").strip().lower()
        password = request.form.get("password","")
        user = get_db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["_csrf"] = secrets.token_urlsafe(32)
            flash("Welcome back.", "success")
            return redirect(url_for("dashboard"))
        flash("Email or password is incorrect.", "danger")
    return render_template("login.html")

@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    uid = session["user_id"]
    my_campaigns = db.execute("""
      SELECT c.*, (SELECT COUNT(*) FROM pitches p WHERE p.campaign_id=c.id) AS pitch_count
      FROM campaigns c WHERE owner_id=? ORDER BY created_at DESC
    """,(uid,)).fetchall()
    my_pitches = db.execute("""
      SELECT p.*, c.title AS campaign_title, c.status AS campaign_status, c.owner_id,
      u.name AS owner_name FROM pitches p JOIN campaigns c ON c.id=p.campaign_id
      JOIN users u ON u.id=c.owner_id WHERE p.promoter_id=? ORDER BY p.updated_at DESC
    """,(uid,)).fetchall()
    return render_template("dashboard.html", my_campaigns=my_campaigns, my_pitches=my_pitches)

@app.route("/campaigns")
def campaigns():
    q = request.args.get("q","").strip()
    category = request.args.get("category","").strip()
    sql = """SELECT c.*,u.name AS owner_name,
      (SELECT COUNT(*) FROM pitches p WHERE p.campaign_id=c.id) AS pitch_count
      FROM campaigns c JOIN users u ON u.id=c.owner_id WHERE c.status='open'"""
    params = []
    if q:
        sql += " AND (c.title LIKE ? OR c.description LIKE ? OR c.location LIKE ?)"
        params += [f"%{q}%"]*3
    if category:
        sql += " AND c.category=?"
        params.append(category)
    sql += " ORDER BY c.created_at DESC"
    results = get_db().execute(sql,params).fetchall()
    return render_template("campaigns.html", campaigns=results, q=q, category=category)

@app.route("/campaigns/new", methods=["GET","POST"])
@login_required
def new_campaign():
    if request.method == "POST":
        title=request.form.get("title","").strip()
        description=request.form.get("description","").strip()
        category=request.form.get("category","").strip()
        location=request.form.get("location","").strip()
        platform=request.form.get("platform","").strip()
        deadline=request.form.get("deadline","").strip()
        try:
            budget=float(request.form.get("budget",""))
        except ValueError:
            budget=-1
        if not all([title,description,category,location,platform,deadline]) or len(title)>120 or len(description)>3000:
            flash("Complete all fields. Keep the title under 120 characters and description under 3,000.", "danger")
        elif budget < 0 or budget > 10000000:
            flash("Enter a valid budget.", "danger")
        elif deadline < date.today().isoformat():
            flash("The deadline must be today or later.", "danger")
        else:
            cur=get_db().execute("""INSERT INTO campaigns
              (owner_id,title,description,category,location,platform,budget,deadline,created_at)
              VALUES(?,?,?,?,?,?,?,?,?)""",
              (session["user_id"],title,description,category,location,platform,budget,deadline,datetime.utcnow().isoformat()))
            get_db().commit()
            flash("Campaign published. Promoters can now pitch.", "success")
            return redirect(url_for("campaign_detail",campaign_id=cur.lastrowid))
    return render_template("campaign_new.html", today=date.today().isoformat())

@app.route("/campaigns/<int:campaign_id>")
def campaign_detail(campaign_id):
    db=get_db()
    campaign=db.execute("""SELECT c.*,u.name AS owner_name FROM campaigns c
      JOIN users u ON u.id=c.owner_id WHERE c.id=?""",(campaign_id,)).fetchone()
    if not campaign: abort(404)
    pitches=db.execute("""SELECT p.*,u.name AS promoter_name,u.location AS promoter_location
      FROM pitches p JOIN users u ON u.id=p.promoter_id
      WHERE p.campaign_id=? ORDER BY p.created_at DESC""",(campaign_id,)).fetchall()
    own_pitch=None
    if session.get("user_id"):
        own_pitch=db.execute("SELECT * FROM pitches WHERE campaign_id=? AND promoter_id=?",(campaign_id,session["user_id"])).fetchone()
    return render_template("campaign_detail.html",campaign=campaign,pitches=pitches,own_pitch=own_pitch)

@app.route("/campaigns/<int:campaign_id>/pitch", methods=["GET","POST"])
@login_required
def submit_pitch(campaign_id):
    db=get_db()
    campaign=db.execute("SELECT * FROM campaigns WHERE id=?",(campaign_id,)).fetchone()
    if not campaign: abort(404)
    if campaign["owner_id"] == session["user_id"]:
        abort(403)
    if campaign["status"] != "open" or campaign["deadline"] < date.today().isoformat():
        flash("This campaign is no longer accepting pitches.", "warning")
        return redirect(url_for("campaign_detail",campaign_id=campaign_id))
    existing=db.execute("SELECT * FROM pitches WHERE campaign_id=? AND promoter_id=?",(campaign_id,session["user_id"])).fetchone()
    if request.method=="POST":
        proposal=request.form.get("proposal","").strip()
        deliverables=request.form.get("deliverables","").strip()
        try: requested=float(request.form.get("requested_budget",""))
        except ValueError: requested=-1
        if len(proposal)<20 or len(proposal)>3000 or not deliverables or len(deliverables)>1000 or requested<0 or requested>10000000:
            flash("Provide a proposal (20–3,000 characters), deliverables and a valid requested amount.", "danger")
        elif existing and existing["status"] in ("accepted","rejected"):
            flash("This pitch has already been decided and cannot be edited.", "danger")
        else:
            now=datetime.utcnow().isoformat()
            if existing:
                db.execute("UPDATE pitches SET proposal=?,requested_budget=?,deliverables=?,status='pending',updated_at=? WHERE id=?",
                           (proposal,requested,deliverables,now,existing["id"]))
            else:
                db.execute("""INSERT INTO pitches(campaign_id,promoter_id,proposal,requested_budget,deliverables,created_at,updated_at)
                  VALUES(?,?,?,?,?,?,?)""",(campaign_id,session["user_id"],proposal,requested,deliverables,now,now))
            db.commit()
            flash("Your pitch has been submitted.", "success")
            return redirect(url_for("campaign_detail",campaign_id=campaign_id))
    return render_template("pitch_form.html",campaign=campaign,existing=existing)

@app.post("/pitches/<int:pitch_id>/decision")
@login_required
def pitch_decision(pitch_id):
    db=get_db()
    pitch=db.execute("SELECT * FROM pitches WHERE id=?",(pitch_id,)).fetchone()
    if not pitch: abort(404)
    campaign=db.execute("SELECT * FROM campaigns WHERE id=?",(pitch["campaign_id"],)).fetchone()
    campaign_owner_required(campaign)
    decision=request.form.get("decision")
    if decision not in ("accepted","rejected") or pitch["status"]!="pending" or campaign["status"]!="open":
        abort(400)
    if decision=="accepted":
        db.execute("UPDATE pitches SET status='rejected',updated_at=? WHERE campaign_id=? AND id<>? AND status='pending'",
                   (datetime.utcnow().isoformat(),campaign["id"],pitch_id))
        db.execute("UPDATE campaigns SET status='in_progress' WHERE id=?",(campaign["id"],))
    db.execute("UPDATE pitches SET status=?,updated_at=? WHERE id=?",(decision,datetime.utcnow().isoformat(),pitch_id))
    db.commit()
    flash("Pitch decision saved.", "success")
    return redirect(url_for("campaign_detail",campaign_id=campaign["id"]))

@app.route("/pitches/<int:pitch_id>/workspace", methods=["GET","POST"])
@login_required
def workspace(pitch_id):
    db=get_db()
    pitch=db.execute("""SELECT p.*,c.title AS campaign_title,c.owner_id,c.status AS campaign_status,
      c.id AS campaign_id,u.name AS promoter_name FROM pitches p JOIN campaigns c ON c.id=p.campaign_id
      JOIN users u ON u.id=p.promoter_id WHERE p.id=?""",(pitch_id,)).fetchone()
    pitch_participant_required(pitch)
    if pitch["status"]!="accepted": abort(403)
    if request.method=="POST":
        body=request.form.get("body","").strip()
        if not body or len(body)>2000:
            flash("Message must be between 1 and 2,000 characters.", "danger")
        else:
            db.execute("INSERT INTO messages(pitch_id,sender_id,body,created_at) VALUES(?,?,?,?)",
                       (pitch_id,session["user_id"],body,datetime.utcnow().isoformat()))
            db.commit()
            return redirect(url_for("workspace",pitch_id=pitch_id))
    messages=db.execute("""SELECT m.*,u.name AS sender_name FROM messages m
      JOIN users u ON u.id=m.sender_id WHERE pitch_id=? ORDER BY m.created_at""",(pitch_id,)).fetchall()
    return render_template("workspace.html",pitch=pitch,messages=messages)

@app.post("/campaigns/<int:campaign_id>/complete")
@login_required
def complete_campaign(campaign_id):
    db=get_db()
    campaign=db.execute("SELECT * FROM campaigns WHERE id=?",(campaign_id,)).fetchone()
    if not campaign: abort(404)
    campaign_owner_required(campaign)
    accepted=db.execute("SELECT id FROM pitches WHERE campaign_id=? AND status='accepted'",(campaign_id,)).fetchone()
    if not accepted: abort(400)
    db.execute("UPDATE campaigns SET status='completed' WHERE id=?",(campaign_id,))
    db.commit()
    flash("Campaign marked as completed.", "success")
    return redirect(url_for("campaign_detail",campaign_id=campaign_id))

@app.route("/campaigns/<int:campaign_id>/review", methods=["GET","POST"])
@login_required
def review(campaign_id):
    db=get_db()
    campaign=db.execute("SELECT * FROM campaigns WHERE id=?",(campaign_id,)).fetchone()
    if not campaign: abort(404)
    accepted=db.execute("SELECT * FROM pitches WHERE campaign_id=? AND status='accepted'",(campaign_id,)).fetchone()
    if campaign["status"]!="completed" or not accepted: abort(400)
    if session["user_id"]==campaign["owner_id"]:
        reviewee=accepted["promoter_id"]
    elif session["user_id"]==accepted["promoter_id"]:
        reviewee=campaign["owner_id"]
    else: abort(404)
    if request.method=="POST":
        try: rating=int(request.form.get("rating",""))
        except ValueError: rating=0
        comment=request.form.get("comment","").strip()
        if rating not in range(1,6) or not comment or len(comment)>1000:
            flash("Choose a rating and enter a comment (up to 1,000 characters).","danger")
        else:
            try:
                db.execute("""INSERT INTO reviews(campaign_id,reviewer_id,reviewee_id,rating,comment,created_at)
                  VALUES(?,?,?,?,?,?)""",(campaign_id,session["user_id"],reviewee,rating,comment,datetime.utcnow().isoformat()))
                db.commit()
                flash("Review submitted.", "success")
                return redirect(url_for("campaign_detail",campaign_id=campaign_id))
            except sqlite3.IntegrityError:
                flash("You have already reviewed this campaign.", "warning")
    return render_template("review.html",campaign=campaign)

@app.route("/profile/<int:user_id>")
def profile(user_id):
    db=get_db()
    user=db.execute("SELECT id,name,user_type,bio,location,created_at FROM users WHERE id=?",(user_id,)).fetchone()
    if not user: abort(404)
    reviews=db.execute("""SELECT r.*,u.name AS reviewer_name,c.title AS campaign_title
      FROM reviews r JOIN users u ON u.id=r.reviewer_id JOIN campaigns c ON c.id=r.campaign_id
      WHERE r.reviewee_id=? ORDER BY r.created_at DESC""",(user_id,)).fetchall()
    stats=db.execute("SELECT COUNT(*) AS count,AVG(rating) AS average FROM reviews WHERE reviewee_id=?",(user_id,)).fetchone()
    return render_template("profile.html",user=user,reviews=reviews,stats=stats)

@app.route("/profile/edit", methods=["GET","POST"])
@login_required
def edit_profile():
    db=get_db()
    user=current_user()
    if request.method=="POST":
        name=request.form.get("name","").strip()
        bio=request.form.get("bio","").strip()
        location=request.form.get("location","").strip()
        if len(name)<2 or len(name)>80 or len(bio)>1000 or len(location)>100:
            flash("Check your name, bio and location lengths.", "danger")
        else:
            db.execute("UPDATE users SET name=?,bio=?,location=? WHERE id=?",(name,bio,location,session["user_id"]))
            db.commit()
            flash("Profile updated.", "success")
            return redirect(url_for("profile",user_id=session["user_id"]))
    return render_template("profile_edit.html",user=user)

@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html",code=400,message=getattr(error,"description","Bad request")),400
@app.errorhandler(403)
def forbidden(error):
    return render_template("error.html",code=403,message="You do not have permission to access this page."),403
@app.errorhandler(404)
def not_found(error):
    return render_template("error.html",code=404,message="The page or resource could not be found."),404

if __name__ == "__main__":
    init_db()
    app.run(debug=os.environ.get("FLASK_DEBUG","0")=="1", host="127.0.0.1", port=5000)
