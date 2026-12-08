import base64
import hmac
import io
import os

import qrcode
import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from functools import wraps

from flask import Flask, request, render_template_string, redirect, url_for, session, send_from_directory
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY must be configured.")

database_url = os.environ.get("DATABASE_URL", "sqlite:///students.db")
if database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql+psycopg2://", 1)
elif database_url.startswith("postgresql://"):
    database_url = database_url.replace("postgresql://", "postgresql+psycopg2://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = database_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"pool_pre_ping": True}
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production",
)
db = SQLAlchemy(app)


class Student(db.Model):
    """Legacy table retained so older registration records are not destroyed."""
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100), nullable=False, default="")
    phone = db.Column(db.String(30), nullable=False)


class WebsiteVisitor(db.Model):
    """Privacy-minimal visitor analytics; no IP address or personal identity is collected."""
    id = db.Column(db.Integer, primary_key=True)
    visitor_key = db.Column(db.String(64), nullable=False, unique=True, index=True)
    first_visited_at = db.Column(db.DateTime, nullable=False, server_default=db.func.now())
    last_visited_at = db.Column(db.DateTime, nullable=False, server_default=db.func.now())
    visit_count = db.Column(db.Integer, nullable=False, default=1)
    last_path = db.Column(db.String(200), nullable=False, default="/")


class ScholarshipApplicant(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String(80), nullable=False)
    second_name = db.Column(db.String(80), nullable=False)
    phone = db.Column(db.String(30), nullable=False)
    country = db.Column(db.String(100), nullable=False)
    program = db.Column(db.String(150), nullable=False)
    degree = db.Column(db.String(20), nullable=False)
    wave_transaction_reference = db.Column(db.String(100), nullable=True)
    payment_method = db.Column(db.String(20), nullable=False, default="Wave")
    payment_status = db.Column(db.String(20), nullable=False, default="Pending")
    created_at = db.Column(db.DateTime, nullable=False, server_default=db.func.now())


with app.app_context():
    db.create_all()


def receipt_signature(applicant_id):
    """Create a tamper-resistant public link for one registration acknowledgement."""
    payload = f"gsh-registration-receipt:{applicant_id}".encode("utf-8")
    return hmac.new(app.config["SECRET_KEY"].encode("utf-8"), payload, "sha256").hexdigest()


def csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def csrf_valid():
    submitted = request.form.get("_csrf_token", "")
    stored = session.get("_csrf_token", "")
    return bool(submitted and stored and hmac.compare_digest(stored, submitted))


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("is_admin"):
            return redirect(url_for("admin_login"))
        return view(*args, **kwargs)
    return wrapped


@app.route("/global-scholarship-hub-logo.svg")
def scholarship_hub_logo():
    return send_from_directory(os.path.dirname(os.path.abspath(__file__)), "global-scholarship-hub-logo.svg")


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.route("/", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        # Record every registration-page opening as a separate visit event.
        # This avoids relying on the Flask login session or browser cookies.
        db.session.add(WebsiteVisitor(
            visitor_key=secrets.token_urlsafe(32),
            visit_count=1,
            last_path="/",
        ))
        db.session.commit()

    message = error = receipt_url = None
    wave_base_url = os.environ.get("WAVE_PAYMENT_URL", "").strip()
    selected_degree = ""

    def payment_url_for_degree(degree_value):
        amounts = {"Bachelor's": "505", "Master's": "808", "PhD": "1212"}
        amount = amounts.get(degree_value)
        if not wave_base_url or not amount:
            return ""
        parts = urlsplit(wave_base_url)
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        query["amount"] = amount
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))
    if request.method == "POST":
        if not csrf_valid():
            error = "Your session expired. Refresh the page and try again."
        else:
            first_name = request.form.get("first_name", "").strip()
            second_name = request.form.get("second_name", "").strip()
            phone = request.form.get("phone", "").strip()
            country = request.form.get("country", "").strip()
            program = request.form.get("program", "").strip()
            degree = request.form.get("degree", "").strip()
            selected_degree = degree
            wave_reference = request.form.get("wave_transaction_reference", "").strip()

            if not first_name or len(first_name) > 80:
                error = "Enter a valid first name (maximum 80 characters)."
            elif not second_name or len(second_name) > 80:
                error = "Enter a valid second name (maximum 80 characters)."
            elif not phone or len(phone) > 30:
                error = "Enter a valid phone number (maximum 30 characters)."
            elif not country or len(country) > 100:
                error = "Enter the country you applied to."
            elif not program or len(program) > 150:
                error = "Enter the scholarship program you applied for."
            elif degree not in {"Bachelor's", "Master's", "PhD"}:
                error = "Choose Bachelor's, Master's, or PhD."
            elif not wave_reference or len(wave_reference) > 100:
                error = "Complete your Wave payment and enter the transaction reference before submitting."
            else:
                applicant = ScholarshipApplicant(
                    first_name=first_name,
                    second_name=second_name,
                    phone=phone,
                    country=country,
                    program=program,
                    degree=degree,
                    wave_transaction_reference=wave_reference or None,
                    payment_method="Wave",
                    payment_status="Pending Verification",
                )
                db.session.add(applicant)
                db.session.commit()
                message = f"Your registration has been received successfully. Your Global Scholarship Hub number is GSH{applicant.id}."
                receipt_url = url_for("registration_receipt", applicant_id=applicant.id, token=receipt_signature(applicant.id))
    wave_url = payment_url_for_degree(selected_degree)
    return render_template_string("""
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Applicant Registration</title>
<meta name="description" content="Global Scholarship Hub applicant registration form.">
<meta property="og:title" content="Applicant Registration">
<meta property="og:description" content="Global Scholarship Hub applicant registration form.">
<style>
*{box-sizing:border-box}body{margin:0;padding:24px;min-height:100vh;background:#eef3f9;font-family:Arial,sans-serif;color:#17243a}
.card{max-width:620px;margin:24px auto;background:#fff;padding:0;border-radius:18px;overflow:hidden;box-shadow:0 14px 45px #1946821f}
.registration-banner{padding:38px 28px 30px;text-align:center;color:#fff;background:linear-gradient(rgba(8,35,75,.48),rgba(8,35,75,.72)),url("/global-scholarship-hub-logo.svg") center center/cover no-repeat}
.brand{text-align:center;color:#fff;font-size:13px;font-weight:800;letter-spacing:1.3px;text-shadow:0 1px 4px #000}
h1{text-align:center;color:#fff;margin:8px 0;text-shadow:0 2px 5px #000}.intro{text-align:center;color:#fff;line-height:1.5;margin:0;text-shadow:0 1px 4px #000}.form-content{padding:30px}
h2{font-size:17px;color:#1456a0;margin:25px 0 12px;border-bottom:1px solid #e6edf5;padding-bottom:9px}
label{display:block;margin:14px 0 7px;font-weight:700;font-size:14px}
input,select{width:100%;padding:13px;border:1px solid #d5deea;border-radius:9px;font-size:16px;background:#fff;color:#17243a}
input:focus,select:focus{outline:2px solid #2376d2}
.hint{font-size:12px;color:#718096;margin-top:5px}
.wave{border:1px solid #d7e8f2;background:#f7fcff;padding:20px;border-radius:12px;margin-top:10px;text-align:center}
.wave-brand{display:flex;align-items:center;justify-content:center;gap:9px;margin-bottom:15px}
.wave-icon{width:38px;height:38px;border-radius:11px;background:#1dc8ff;display:grid;place-items:center;color:#fff;font-size:25px;font-weight:900;line-height:1}
.wave-word{font-size:27px;font-weight:800;letter-spacing:-1.5px;color:#101820}
.wave-title{font-weight:800;color:#167447;margin-bottom:14px}
.pay{display:block;text-align:center;text-decoration:none;background:#16a66a;color:#fff;padding:13px;border-radius:9px;font-weight:800}
.pay.disabled{background:#9bb8a8;pointer-events:none}
button{width:100%;margin-top:24px;padding:15px;border:0;border-radius:9px;background:#1768bd;color:white;font-size:16px;font-weight:800;cursor:pointer}
.notice{padding:13px;border-radius:9px;margin:16px 0;line-height:1.4}.success{background:#e8f7ed;color:#176334}.error{background:#fff0ef;color:#a12a22}
.admin{display:block;margin-top:22px;text-align:center;color:#1768bd;font-size:13px}
@media(max-width:520px){body{padding:10px}.card{margin:10px auto}.registration-banner{padding:30px 18px 24px}.form-content{padding:21px 17px}}
</style></head>
<body><main class="card">
<header class="registration-banner"><div class="brand">APPLICANT REGISTRATION</div>
<h1>Applicant Registration</h1>
<p class="intro">This form is for students who have already applied for a scholarship. Please enter your details carefully.</p></header>
<div class="form-content">
{% if message %}<div class="notice success" role="status">{{message}}<p><a class="receipt-link" href="{{receipt_url}}">View and download your registration receipt (PDF)</a></p></div>{% endif %}
{% if error %}<div class="notice error" role="alert">{{error}}</div>{% endif %}
<form method="POST" action="/">
<input type="hidden" name="_csrf_token" value="{{token}}">
<h2>Personal Information</h2>
<label for="first_name">First Name</label><input id="first_name" name="first_name" maxlength="80" autocomplete="given-name" required>
<label for="second_name">Second Name</label><input id="second_name" name="second_name" maxlength="80" autocomplete="family-name" required>
<label for="phone">Phone Number</label><input id="phone" name="phone" type="tel" maxlength="30" placeholder="Include country code" autocomplete="tel" required>
<h2>Scholarship Application</h2>
<label for="country">Country Applied To</label><input id="country" name="country" maxlength="100" placeholder="Enter the country" required>
<label for="program">Program Applied For</label><input id="program" name="program" maxlength="150" placeholder="Enter your course or program" required>
<label for="degree">Degree Level</label>
<select id="degree" name="degree" required><option value="">Select degree level</option><option value="Bachelor's" {% if selected_degree == "Bachelor's" %}selected{% endif %}>Bachelor's Degree</option><option value="Master's" {% if selected_degree == "Master's" %}selected{% endif %}>Master's Degree</option><option value="PhD" {% if selected_degree == "PhD" %}selected{% endif %}>PhD</option></select>
<h2>Payment</h2>
<div class="wave">
<div class="wave-brand" aria-label="Wave"><span class="wave-icon" aria-hidden="true">w</span><span class="wave-word">wave</span></div>
<div class="wave-title">Wave Payment Only</div>
<div id="payment-amount" class="hint" aria-live="polite">{% if wave_url %}Selected payment: {{ "$505" if selected_degree == "Bachelor's" else "$808" if selected_degree == "Master's" else "$1,212" }}{% else %}Select your degree level to see the payment amount{% endif %}</div>
<a id="wave-pay" class="pay{% if not wave_url %} disabled{% endif %}" href="{{url_for('wave_payment')}}" {% if not wave_url %}aria-disabled="true"{% endif %} target="_self">Pay with Wave</a>
<label for="wave_transaction_reference">Wave Transaction Reference</label>
<input id="wave_transaction_reference" name="wave_transaction_reference" maxlength="100" placeholder="Enter the reference shown after payment" required>
<p class="hint">Payment is required. After completing payment in Wave, enter your transaction reference to submit. Your payment will remain pending verification until checked by the admin.</p>
</div>
<button type="submit">Submit Registration</button>
</form>
<a class="admin" href="{{url_for('admin_login')}}">Admin Login</a>
</div></main>
<script>
(function(){
  const degree = document.getElementById('degree');
  const pay = document.getElementById('wave-pay');
  const amount = document.getElementById('payment-amount');
  const prices = {"Bachelor's":505,"Master's":808,"PhD":1212};
  function updatePayment(){
    const price = prices[degree.value];
    if(!price){
      pay.href = '{{url_for("wave_payment")}}';
      pay.classList.add('disabled'); pay.setAttribute('aria-disabled','true');
      amount.textContent = 'Select your degree level to see the payment amount'; return;
    }
    pay.href = '{{url_for("wave_payment")}}?degree=' + encodeURIComponent(degree.value);
    pay.classList.remove('disabled'); pay.removeAttribute('aria-disabled');
    amount.textContent = 'Selected payment: $' + price.toLocaleString('en-US');
  }
  degree.addEventListener('change', updatePayment);
  updatePayment();
})();
</script>
</body></html>
""", message=message, error=error, receipt_url=receipt_url, token=csrf_token(), wave_url=wave_url)


@app.route("/receipt/<int:applicant_id>")
def registration_receipt(applicant_id):
    supplied_token = request.args.get("token", "")
    expected_token = receipt_signature(applicant_id)
    if not supplied_token or not hmac.compare_digest(supplied_token, expected_token):
        return "Receipt link is invalid or incomplete.", 404

    applicant = db.session.get(ScholarshipApplicant, applicant_id)
    if applicant is None:
        return "Registration acknowledgement not found.", 404

    registered_at = applicant.created_at.strftime("%d %B %Y, %H:%M UTC") if applicant.created_at else "Date unavailable"
    qr = qrcode.QRCode(version=1, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=7, border=2)
    qr.add_data(request.url)
    qr.make(fit=True)
    qr_buffer = io.BytesIO()
    qr.make_image(fill_color="#12345b", back_color="white").save(qr_buffer, format="PNG")
    qr_image = "data:image/png;base64," + base64.b64encode(qr_buffer.getvalue()).decode("ascii")
    return render_template_string("""
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GSH Registration Acknowledgement</title>
<style>
:root{--navy:#12345b;--blue:#1768bd;--pale:#edf4fc;--ink:#17243a;--muted:#64748b;--line:#e3eaf3}
*{box-sizing:border-box}
body{margin:0;padding:28px 16px;background:radial-gradient(circle at 12% 4%,#dceaff 0,transparent 30%),#edf2f8;color:var(--ink);font-family:Arial,Helvetica,sans-serif}
.page{max-width:760px;margin:0 auto}
.toolbar{display:flex;justify-content:flex-end;gap:10px;margin:0 0 14px}
.toolbar button,.toolbar a{border:0;border-radius:9px;padding:12px 16px;background:var(--blue);color:#fff;text-decoration:none;font-size:14px;font-weight:700;cursor:pointer}
.toolbar a{background:#fff;color:var(--navy);border:1px solid var(--line)}
.sheet{position:relative;overflow:hidden;background:#fff;border:1px solid #dce5ef;border-radius:18px;box-shadow:0 20px 55px #173b6422}.sheet:after{content:"GSH";position:absolute;right:-12px;bottom:135px;font-size:116px;font-weight:900;letter-spacing:5px;color:#12345b;opacity:.025;transform:rotate(-18deg);pointer-events:none}
.top-band{height:12px;background:linear-gradient(90deg,#0c2444,#1768bd 55%,#82b8f0)}.eyebrow{display:inline-block;margin-top:15px;padding:6px 11px;border:1px solid #c9dafa;border-radius:999px;background:#f2f7ff;color:#245b99;font-size:10px;font-weight:800;letter-spacing:1.1px}.seal{display:inline-grid;place-items:center;width:25px;height:25px;margin-right:6px;border-radius:50%;background:#e6f5ec;color:#177344;font-size:15px;vertical-align:middle}
.inner{padding:34px 42px 38px}
.header{text-align:center;padding-bottom:25px;border-bottom:1px solid var(--line)}
.logo{display:block;width:104px;height:104px;object-fit:contain;margin:0 auto 10px}
.org{margin:0;color:var(--navy);font-size:21px;font-weight:800;letter-spacing:1px}
.tagline{margin:6px 0 0;color:var(--muted);font-size:12px;letter-spacing:.7px}
.heading{margin:26px 0 7px;text-align:center;color:var(--navy);font-size:22px;letter-spacing:.5px}
.intro{margin:0;text-align:center;color:var(--muted);font-size:13px;line-height:1.5}
.ref-panel{display:flex;align-items:center;justify-content:space-between;gap:16px;margin:25px 0;padding:18px 20px;background:var(--pale);border:1px solid #d8e7f8;border-radius:12px}
.ref-label{display:block;color:#526780;font-size:11px;font-weight:700;letter-spacing:1px;text-transform:uppercase}
.ref-number{display:block;margin-top:5px;color:var(--navy);font-size:25px;font-weight:800;letter-spacing:.5px}
.status{flex-shrink:0;padding:9px 12px;border-radius:999px;background:#e4f5eb;color:#176334;font-size:11px;font-weight:800;letter-spacing:.5px}
.section-title{margin:26px 0 10px;color:var(--blue);font-size:12px;font-weight:800;letter-spacing:1px;text-transform:uppercase}
.details{width:100%;border-collapse:collapse}
.details td{padding:13px 10px;border-bottom:1px solid var(--line);font-size:14px;vertical-align:top}
.details td:first-child{width:40%;color:var(--muted);font-weight:700}
.details td:last-child{color:var(--ink);font-weight:600;overflow-wrap:anywhere}
.notice{margin-top:24px;padding:16px 18px;border:1px solid #dce7f3;border-left:4px solid var(--blue);border-radius:9px;background:#f8fbff;color:#43566d;font-size:12px;line-height:1.65}
.notice strong{display:block;margin-bottom:4px;color:var(--navy);font-size:13px}
.next-panel{margin-top:20px;padding:18px 19px;border:1px solid #dce7f3;border-radius:12px;background:#fff}
.next-heading{margin:0 0 13px;color:var(--navy);font-size:13px;font-weight:800;letter-spacing:.8px;text-transform:uppercase}
.next-steps{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.next-step{display:flex;gap:10px;align-items:flex-start;padding:11px;border-radius:9px;background:#f5f8fc;color:#526780;font-size:11px;line-height:1.55}
.step-no{display:grid;place-items:center;flex:0 0 24px;height:24px;border-radius:50%;background:#e1efff;color:#1456a0;font-size:11px;font-weight:800}
.next-step strong{display:block;margin-bottom:3px;color:#183b63;font-size:12px}
.contact-panel{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-top:15px;padding:15px 17px;border-radius:11px;background:linear-gradient(110deg,#102f54,#1a5d9f);color:#fff}
.contact-panel strong{display:block;margin-bottom:4px;font-size:13px}
.contact-panel span{font-size:11px;color:#dbeafe}
.contact-links{display:flex;flex-direction:column;gap:5px;text-align:right}
.contact-links a{color:#fff;text-decoration:none;font-size:12px;font-weight:700;white-space:nowrap}
.doc-meta{margin-top:15px;display:flex;justify-content:center;gap:8px;flex-wrap:wrap;color:#7b8da4;font-size:9px;font-weight:700;letter-spacing:1px;text-transform:uppercase}
.doc-meta span{padding:5px 8px;border:1px solid #e2eaf3;border-radius:5px;background:#fbfdff}
.qr-panel{display:flex;align-items:center;justify-content:space-between;gap:18px;margin-top:22px;padding:17px;border:1px solid #dce7f3;border-radius:12px;background:linear-gradient(135deg,#f8fbff,#eef5ff)}.qr-copy{color:#526780;font-size:12px;line-height:1.6}.qr-copy strong{display:block;margin-bottom:5px;color:var(--navy);font-size:13px}.qr-image{width:112px;height:112px;padding:7px;border:1px solid #dce5ef;border-radius:9px;background:#fff}.footer{margin-top:25px;padding-top:17px;border-top:1px solid var(--line);text-align:center;color:var(--muted);font-size:11px;line-height:1.6}.footer-mark{display:inline-block;margin-top:9px;padding:5px 12px;border:1px solid #d8e7f8;border-radius:5px;color:#245b99;font-size:9px;font-weight:800;letter-spacing:1.5px}
@media(max-width:560px){body{padding:12px 8px}.inner{padding:25px 18px}.org{font-size:18px}.heading{font-size:19px}.ref-number{font-size:22px}.ref-panel{padding:15px;align-items:flex-start;flex-direction:column}.details td{padding:12px 6px;font-size:13px}.details td:first-child{width:42%}.toolbar{padding:0 2px}.qr-panel{gap:10px;padding:13px}.qr-image{width:94px;height:94px}.next-steps{grid-template-columns:1fr}.contact-panel{align-items:flex-start;flex-direction:column}.contact-links{text-align:left}}
@media print{body{padding:0;background:#fff}.page{max-width:none}.toolbar{display:none}.sheet{border:0;border-radius:0;box-shadow:none}.top-band{-webkit-print-color-adjust:exact;print-color-adjust:exact}.ref-panel,.status,.notice{-webkit-print-color-adjust:exact;print-color-adjust:exact}.inner{padding:28px 36px}}
</style>
</head>
<body>
<main class="page">
<div class="toolbar">
<a href="/">Back to registration</a>
<button type="button" onclick="window.print()">Download / Print PDF</button>
</div>
<article class="sheet">
<div class="top-band"></div>
<div class="inner">
<header class="header">
<img class="logo" src="/global-scholarship-hub-logo.svg" alt="Global Scholarship Hub official logo">
<p class="org">GLOBAL SCHOLARSHIP HUB</p>
<p class="tagline">SCHOLARSHIP INFORMATION &amp; STUDENT GUIDANCE</p><span class="eyebrow"><span class="seal">✓</span>OFFICIAL REGISTRATION RECORD</span>
</header>
<h1 class="heading">REGISTRATION ACKNOWLEDGEMENT</h1>
<p class="intro">This document acknowledges that your student registration details have been received by GSH.</p>
<section class="ref-panel" aria-label="Registration reference">
<div><span class="ref-label">Your GSH reference number</span><span class="ref-number">{{ "GSH" ~ applicant.id }}</span></div>
<span class="status">SUBMISSION RECEIVED</span>
</section>
<section class="qr-panel" aria-label="Receipt QR verification"><div class="qr-copy"><strong>Scan to open this receipt</strong>Use your phone camera to scan this code and reopen this exact GSH acknowledgement. Keep your reference number safe.</div><img class="qr-image" src="{{ qr_image }}" alt="QR code linking to this registration acknowledgement"></section>
<p class="section-title">Student information</p>
<table class="details">
<tr><td>Full name</td><td>{{ applicant.first_name }} {{ applicant.second_name }}</td></tr>
<tr><td>Phone number</td><td>{{ applicant.phone }}</td></tr>
<tr><td>Registration date</td><td>{{ registered_at }}</td></tr>
</table>
<p class="section-title">Scholarship application</p>
<table class="details">
<tr><td>Country applied to</td><td>{{ applicant.country }}</td></tr>
<tr><td>Scholarship programme</td><td>{{ applicant.program }}</td></tr>
<tr><td>Study level</td><td>{{ applicant.degree }}</td></tr>
<tr><td>Payment verification</td><td>{{ applicant.payment_status }}</td></tr>
</table>
<div class="notice">
<strong>Important information</strong>
This acknowledgement confirms receipt of your registration details only. It is not proof of payment verification, scholarship selection, admission, or an award. Any payment status shown above remains subject to confirmation by Global Scholarship Hub.
</div>
<section class="next-panel" aria-label="What happens next">
<h2 class="next-heading">What happens next?</h2>
<div class="next-steps">
<div class="next-step"><span class="step-no">1</span><div><strong>Keep your reference</strong>Save this receipt so you can identify your registration when contacting GSH.</div></div>
<div class="next-step"><span class="step-no">2</span><div><strong>Watch for updates</strong>Check the phone number you registered with for any follow-up message.</div></div>
<div class="next-step"><span class="step-no">3</span><div><strong>Prepare your documents</strong>Keep your academic certificates and other supporting documents ready.</div></div>
<div class="next-step"><span class="step-no">4</span><div><strong>Follow official guidance</strong>Use only the scholarship links and instructions shared through trusted official sources.</div></div>
</div>
</section>
<section class="contact-panel" aria-label="GSH contact information">
<div><strong>Need help with your registration?</strong><span>Contact the Global Scholarship Hub team.</span></div>
<div class="contact-links"><a href="https://wa.me/2206621710">WhatsApp: 662 1710</a><a href="https://wa.me/2206639492">WhatsApp: 663 9492</a></div>
</section>
<div class="doc-meta"><span>Digital acknowledgement</span><span>•</span><span>Keep for your records</span></div>
<footer class="footer">
<strong>GLOBAL SCHOLARSHIP HUB (GSH)</strong><br>
Keep this acknowledgement and quote your GSH reference number when contacting the team.<br><span class="footer-mark">GLOBAL SCHOLARSHIP HUB · GSH</span>
</footer>
</div>
</article>
</main>
</body>
</html>
""", applicant=applicant, registered_at=registered_at, qr_image=qr_image)


@app.route("/pay")
def wave_payment():
    degree_value = request.args.get("degree", "")
    amounts = {"Bachelor's": "505", "Master's": "808", "PhD": "1212"}
    amount = amounts.get(degree_value)
    base_url = os.environ.get("WAVE_PAYMENT_URL", "").strip()
    if not amount:
        return "Please return to the registration form and select your degree level first.", 400
    if not base_url:
        return "Wave payment is not configured. Please contact the site administrator.", 503
    parts = urlsplit(base_url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query["amount"] = amount
    payment_url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))
    return redirect(payment_url, code=302)


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    error = None
    configured_user = os.environ.get("ADMIN_USERNAME", "").strip()
    configured_password = os.environ.get("ADMIN_PASSWORD", "").strip()
    if not configured_user or not configured_password:
        return "Admin login is not configured.", 503
    if request.method == "POST":
        if not csrf_valid():
            error = "Your session expired. Refresh and try again."
        else:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "").strip()
            username_matches = hmac.compare_digest(username.casefold(), configured_user.casefold())
            password_matches = hmac.compare_digest(password, configured_password)
            if username_matches and password_matches:
                session.clear()
                session["is_admin"] = True
                session["_csrf_token"] = secrets.token_urlsafe(32)
                return redirect(url_for("admin"))
            error = "Incorrect username or password."
    return render_template_string("""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Admin Login | Global Scholarship Hub</title>
<style>body{font-family:Arial;background:#edf4fc;min-height:100vh;display:grid;place-items:center;margin:0;padding:20px}.card{background:white;padding:30px;border-radius:16px;width:100%;max-width:390px;box-shadow:0 12px 36px #173b641a}.brand-logo{width:100%;margin:0 auto 18px;text-align:center}.brand-logo img{display:block;width:100%;max-height:210px;object-fit:contain;border-radius:12px}h1{color:#1456a0;margin-top:0;text-align:center}label{display:block;margin:16px 0 7px;font-weight:bold}input{width:100%;padding:13px;border:1px solid #ccd7e5;border-radius:8px;box-sizing:border-box;font-size:16px}button{width:100%;padding:13px;margin-top:22px;border:0;border-radius:8px;background:#1768bd;color:white;font-weight:bold;font-size:16px}.error{background:#fff0ef;color:#a12a22;padding:10px;border-radius:8px}a{display:block;text-align:center;margin-top:18px;color:#1768bd}.password-row{position:relative}.password-row input{padding-right:56px}.toggle-password{position:absolute;right:7px;top:50%;transform:translateY(-50%);width:42px;height:42px;margin:0;padding:0;border:0;border-radius:7px;background:transparent;color:#1456a0;font-size:22px;cursor:pointer}.toggle-password:focus{outline:2px solid #2376d2}</style></head>
<body><main class="card"><div class="brand-logo"><img src="/global-scholarship-hub-logo.svg" alt="Global Scholarship Hub logo"></div><h1>Admin Login</h1>{% if error %}<p class="error">{{error}}</p>{% endif %}
<form method="POST"><input type="hidden" name="_csrf_token" value="{{token}}"><label for="username">Username</label><input id="username" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required>
<label for="password">Password</label><div class="password-row"><input id="password" name="password" type="password" autocomplete="current-password" required><button class="toggle-password" id="toggle-password" type="button" aria-label="Show password" aria-pressed="false" title="Show password">👁</button></div><button type="submit">Log In</button></form><a href="/">Back to registration</a></main><script>
const passwordField=document.getElementById("password");
const togglePassword=document.getElementById("toggle-password");
togglePassword.addEventListener("click",function(){
  const show=passwordField.type==="password";
  passwordField.type=show?"text":"password";
  togglePassword.textContent=show?"🙈":"👁";
  togglePassword.setAttribute("aria-label",show?"Hide password":"Show password");
  togglePassword.setAttribute("title",show?"Hide password":"Show password");
  togglePassword.setAttribute("aria-pressed",String(show));
});
</script></body></html>
""", error=error, token=csrf_token())


@app.route("/admin")
@admin_required
def admin():
    applicants = ScholarshipApplicant.query.order_by(ScholarshipApplicant.created_at.desc()).all()
    visitors = WebsiteVisitor.query.order_by(WebsiteVisitor.last_visited_at.desc()).all()
    legacy_count = Student.query.count()
    return render_template_string("""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Applicant Dashboard | Global Scholarship Hub</title>
<style>
body{font-family:Arial,sans-serif;margin:0;padding:22px;background:#f5f8fc;color:#17243a}.wrap{max-width:1200px;margin:auto}
.top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}h1{color:#1456a0}
.table-wrap{overflow-x:auto;background:white;border-radius:12px;margin-top:20px}table{width:100%;border-collapse:collapse;min-width:1050px}
th,td{padding:12px;text-align:left;border-bottom:1px solid #e4eaf1;font-size:13px}th{background:#1768bd;color:white}
button{padding:8px 12px;border:0;border-radius:6px;background:#b83232;color:white;cursor:pointer}
.logout{background:#1768bd}a{color:#1768bd}.empty{padding:22px;background:white;border-radius:10px;margin-top:20px}
.pending{color:#996515;font-weight:bold}.meta{color:#64748b;font-size:13px}
</style></head><body><main class="wrap">
<div class="top"><div><h1>Global Scholarship Hub</h1><p><a href="{{url_for('admin_visitors')}}" style="display:inline-block;background:#1768bd;color:white;padding:12px 16px;border-radius:8px;text-decoration:none;font-weight:bold">OPEN WEBSITE VISITORS ({{visitors|length}})</a></p><p class="meta"><strong>{{visitors|length}} page visit(s)</strong> · {{applicants|length}} applicant registration(s)</p></div>
<form method="POST" action="{{url_for('admin_logout')}}"><input type="hidden" name="_csrf_token" value="{{token}}"><button class="logout" type="submit">Log Out</button></form></div>
<h2 style="color:#1456a0;margin-top:34px">Website Visitors</h2>
<p class="meta">Every opening of the Applicant Registration page is listed below. Visitor numbers are anonymous; no IP addresses are collected.</p>
{% if visitors %}<div class="table-wrap"><table style="min-width:720px"><thead><tr>
<th>Visitor</th><th>First Visited</th><th>Last Visited</th><th>Visit Count</th><th>Last Page</th>
</tr></thead><tbody>
{% for v in visitors %}<tr><td>Visitor #{{v.id}}</td><td>{{v.first_visited_at.strftime("%Y-%m-%d %H:%M") if v.first_visited_at else "—"}}</td><td>{{v.last_visited_at.strftime("%Y-%m-%d %H:%M") if v.last_visited_at else "—"}}</td><td>{{v.visit_count}}</td><td>{{v.last_path}}</td></tr>{% endfor %}
</tbody></table></div>{% else %}<p class="empty">No website visits recorded yet. New visits will appear here.</p>{% endif %}
<p class="meta">Older student-registration records retained in the database: {{legacy_count}}.</p>
{% if applicants %}<div class="table-wrap"><table><thead><tr>
<th>GSH Number</th><th>First Name</th><th>Second Name</th><th>Phone</th><th>Country</th><th>Program</th><th>Degree</th><th>Payment</th><th>Registered</th><th>Action</th>
</tr></thead><tbody>
{% for a in applicants %}<tr><td><strong>GSH{{a.id}}</strong></td><td>{{a.first_name}}</td><td>{{a.second_name}}</td><td>{{a.phone}}</td><td>{{a.country}}</td><td>{{a.program}}</td><td>{{a.degree}}</td><td class="pending">{{a.payment_status}}</td><td>{{a.created_at.strftime("%Y-%m-%d %H:%M") if a.created_at else "—"}}</td><td>
<form method="POST" action="{{url_for('delete_applicant',applicant_id=a.id)}}" onsubmit="return confirm('Delete this applicant record?')"><input type="hidden" name="_csrf_token" value="{{token}}"><button type="submit">Delete</button></form>
</td></tr>{% endfor %}</tbody></table></div>{% else %}<p class="empty">No applicant registrations yet.</p>{% endif %}


<p><a href="/">Open applicant registration form</a></p></main></body></html>
""", applicants=applicants, legacy_count=legacy_count, token=csrf_token())


@app.route("/admin/visitors")
@admin_required
def admin_visitors():
    visitors = WebsiteVisitor.query.order_by(WebsiteVisitor.last_visited_at.desc()).all()
    return render_template_string("""
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Website Visitors | Global Scholarship Hub</title>
<style>
*{box-sizing:border-box}body{font-family:Arial,sans-serif;margin:0;padding:18px;background:#f2f6fc;color:#17243a}
main{max-width:900px;margin:auto}.heading{background:#1456a0;color:white;padding:22px;border-radius:14px}
.heading h1{margin:0 0 8px;font-size:25px}.count{font-size:18px;font-weight:bold}
.back{display:inline-block;margin:18px 0;padding:13px 17px;background:#1768bd;color:white;text-decoration:none;border-radius:9px;font-weight:bold}
.note{background:#e6f0ff;padding:13px;border-radius:9px;line-height:1.5}
table{width:100%;border-collapse:collapse;background:white;margin-top:16px}
th,td{padding:13px 10px;text-align:left;border-bottom:1px solid #e3eaf3;font-size:14px}
th{background:#1768bd;color:white}.tablebox{overflow-x:auto;border-radius:10px}
@media(max-width:600px){body{padding:10px}.heading h1{font-size:21px}th,td{font-size:12px;padding:11px 8px}}
</style></head><body><main>
<section class="heading"><h1>GLOBAL SCHOLARSHIP HUB</h1><div class="count">{{visitors|length}} WEBSITE VISIT(S) RECORDED</div></section>
<a class="back" href="{{url_for('admin')}}">← Back to Admin Dashboard</a>
<p class="note">This page lists visits to the Applicant Registration page. Visitors are anonymous. We do not collect their names or IP addresses.</p>
{% if visitors %}<div class="tablebox"><table><thead><tr><th>Visitor</th><th>First Visited</th><th>Last Visited</th><th>Visits</th><th>Page</th></tr></thead><tbody>
{% for v in visitors %}<tr><td>Visitor #{{v.id}}</td><td>{{v.first_visited_at.strftime("%d %b %Y, %H:%M") if v.first_visited_at else "—"}}</td><td>{{v.last_visited_at.strftime("%d %b %Y, %H:%M") if v.last_visited_at else "—"}}</td><td>{{v.visit_count}}</td><td>{{v.last_path}}</td></tr>{% endfor %}
</tbody></table></div>{% else %}<p class="note">No visits have been recorded yet.</p>{% endif %}
</main></body></html>
""", visitors=visitors)


@app.route("/admin/logout", methods=["POST"])
@admin_required
def admin_logout():
    if not csrf_valid():
        return "Invalid request token.", 400
    session.clear()
    return redirect(url_for("admin_login"))


@app.route("/admin/applicant/<int:applicant_id>/delete", methods=["POST"])
@admin_required
def delete_applicant(applicant_id):
    if not csrf_valid():
        return "Invalid request token.", 400
    applicant = db.session.get(ScholarshipApplicant, applicant_id)
    if applicant:
        db.session.delete(applicant)
        db.session.commit()
    return redirect(url_for("admin"))


if __name__ == "__main__":
    app.run(debug=False)
