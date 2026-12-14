import os
import smtplib
from datetime import timedelta
from functools import wraps

import click
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from flask_login import (
    LoginManager,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import func

from ai_engine import generate_ai_explanations
from config import Config
from models import ScanFinding, ScanRecord, SystemActivity, User, db, utc_now
from otp_service import issue_otp_for_user, verify_user_otp
from reports import build_scan_pdf
from scanner import SSRFBlockedError, run_security_scan

OTP_EMAIL_DELIVERY_ERRORS = (smtplib.SMTPException, OSError, RuntimeError)


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)

    db.init_app(app)
    CSRFProtect(app)

    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = "login"
    login_manager.login_message_category = "warning"

    @login_manager.user_loader
    def load_user(user_id: str):
        return db.session.get(User, int(user_id))

    def log_activity(action: str, details: str, user: User | None = None) -> None:
        entry = SystemActivity(
            user_id=user.id if user else None,
            actor_email=user.email if user else None,
            action=action,
            details=details[:500],
            ip_address=request.remote_addr,
        )
        db.session.add(entry)
        db.session.commit()

    def log_otp_email_failure(exc: Exception) -> None:
        if isinstance(exc, smtplib.SMTPResponseException) and isinstance(
            exc.smtp_code, int
        ):
            safe_message = (
                f"SMTP server returned response code {exc.smtp_code}; "
                "server response text redacted."
            )
        elif isinstance(exc, TimeoutError):
            safe_message = "SMTP connection timed out."
        elif isinstance(exc, OSError):
            safe_message = "SMTP network or TLS connection failed; details redacted."
        elif isinstance(exc, RuntimeError):
            safe_message = "SMTP is not configured for delivery; details redacted."
        else:
            safe_message = "SMTP delivery failed; provider details redacted."

        app.logger.error(
            "OTP email delivery failed: type=%s message=%s",
            type(exc).__name__,
            safe_message,
        )

    def user_required(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            if current_user.is_admin:
                flash("Please use the Admin Portal for administrator sessions.", "info")
                return redirect(url_for("admin_dashboard"))
            if not current_user.is_verified:
                session["pending_verify_user_id"] = current_user.id
                flash(
                    "Please verify your email address with your 6-digit OTP.", "warning"
                )
                return redirect(url_for("verify_otp"))
            return fn(*args, **kwargs)

        return wrapper

    def admin_required(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            if not current_user.is_admin:
                abort(403)
            return fn(*args, **kwargs)

        return wrapper

    @app.cli.command("create-admin")
    @click.option("--username", prompt=True)
    @click.option("--email", prompt=True)
    @click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
    def create_admin_cmd(username: str, email: str, password: str):
        """Create or promote an administrator account securely via CLI."""
        email_clean = email.strip().lower()
        existing = User.query.filter(
            (User.email == email_clean) | (User.username == username.strip())
        ).first()
        if existing:
            existing.role = "admin"
            existing.is_verified = True
            existing.is_active_account = True
            existing.set_password(password)
            db.session.commit()
            click.echo(f"Updated administrator account: {existing.email}")
            return

        admin_user = User(
            username=username.strip(),
            email=email_clean,
            role="admin",
            is_verified=True,
            is_active_account=True,
        )
        admin_user.set_password(password)
        db.session.add(admin_user)
        db.session.commit()
        click.echo(f"Created administrator account: {admin_user.email}")

    with app.app_context():
        db.create_all()
        # Optional non-public admin bootstrap from environment variables
        env_admin_email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
        env_admin_pass = os.environ.get("ADMIN_PASSWORD", "").strip()
        env_admin_user = os.environ.get("ADMIN_USERNAME", "admin").strip()
        if env_admin_email and env_admin_pass:
            if not User.query.filter_by(email=env_admin_email).first():
                admin = User(
                    username=env_admin_user,
                    email=env_admin_email,
                    role="admin",
                    is_verified=True,
                    is_active_account=True,
                )
                admin.set_password(env_admin_pass)
                db.session.add(admin)
                db.session.commit()

    # ---------------------- PUBLIC & USER AUTH ROUTES ----------------------

    @app.route("/")
    def index():
        if current_user.is_authenticated:
            if current_user.is_admin:
                return redirect(url_for("admin_dashboard"))
            return redirect(url_for("user_dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if current_user.is_authenticated and not current_user.is_admin:
            return redirect(url_for("user_dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            if len(username) < 3:
                flash("Username must be at least 3 characters long.", "danger")
                return render_template("auth/register.html")
            if "@" not in email or "." not in email:
                flash("Please provide a valid email address.", "danger")
                return render_template("auth/register.html")
            if len(password) < 8:
                flash("Password must be at least 8 characters long.", "danger")
                return render_template("auth/register.html")
            if password != confirm_password:
                flash("Passwords do not match.", "danger")
                return render_template("auth/register.html")

            if User.query.filter(
                (User.email == email) | (User.username == username)
            ).first():
                flash(
                    "An account with that email or username already exists.", "danger"
                )
                return render_template("auth/register.html")

            user = User(username=username, email=email, role="user", is_verified=False)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()

            try:
                sent_smtp, dev_code = issue_otp_for_user(user, purpose="verify_email")
                session["pending_verify_user_id"] = user.id
                session["otp_last_sent_ts"] = int(utc_now().timestamp())
                if sent_smtp:
                    session.pop("dev_otp_preview", None)
                    flash(
                        "A 6-digit verification code has been sent to your email.",
                        "success",
                    )
                else:
                    session["dev_otp_preview"] = dev_code
                    flash(
                        "Development Testing Mode active: SMTP is not configured. Use the labelled test OTP shown below.",
                        "info",
                    )
                log_activity(
                    "USER_REGISTERED", f"New user registered: {user.email}", user
                )
                return redirect(url_for("verify_otp"))
            except OTP_EMAIL_DELIVERY_ERRORS as exc:
                log_otp_email_failure(exc)
                flash(
                    "Your account was created, but we couldn't send the verification "
                    "email. Please sign in to request a new code.",
                    "warning",
                )
                return render_template("auth/register.html"), 503

        return render_template("auth/register.html")

    @app.route("/verify-otp", methods=["GET", "POST"])
    def verify_otp():
        user_id = session.get("pending_verify_user_id")
        if not user_id:
            flash(
                "No pending email verification found. Please log in or register.",
                "warning",
            )
            return redirect(url_for("login"))

        user = db.session.get(User, user_id)
        if not user:
            session.pop("pending_verify_user_id", None)
            return redirect(url_for("register"))

        last_sent = session.get("otp_last_sent_ts", 0)
        elapsed = int(utc_now().timestamp()) - int(last_sent)
        cooldown_remaining = max(0, Config.OTP_RESEND_COOLDOWN_SECONDS - elapsed)

        if request.method == "POST":
            digits = [request.form.get(f"otp_{i}", "").strip() for i in range(1, 7)]
            code = "".join(digits) or request.form.get("otp_code", "").strip()
            ok, msg = verify_user_otp(user, code, purpose="verify_email")
            if ok:
                user.is_verified = True
                user.last_login_at = utc_now()
                db.session.commit()
                session.pop("pending_verify_user_id", None)
                session.pop("dev_otp_preview", None)
                login_user(user)
                log_activity(
                    "EMAIL_VERIFIED",
                    f"Verified email via 6-digit OTP: {user.email}",
                    user,
                )
                flash(
                    "Email verified successfully. Welcome to Secure Scope AI.",
                    "success",
                )
                return redirect(url_for("user_dashboard"))
            flash(msg, "danger")

        return render_template(
            "auth/verify_otp.html",
            email=user.email,
            cooldown_remaining=cooldown_remaining,
            smtp_configured=Config.smtp_configured(),
            dev_otp_mode=Config.DEV_OTP_MODE,
            dev_otp_preview=session.get("dev_otp_preview"),
        )

    @app.route("/resend-otp", methods=["POST"])
    def resend_otp():
        user_id = session.get("pending_verify_user_id")
        if not user_id:
            return redirect(url_for("login"))
        user = db.session.get(User, user_id)
        if not user:
            return redirect(url_for("register"))

        last_sent = int(session.get("otp_last_sent_ts", 0))
        elapsed = int(utc_now().timestamp()) - last_sent
        if elapsed < Config.OTP_RESEND_COOLDOWN_SECONDS:
            wait = Config.OTP_RESEND_COOLDOWN_SECONDS - elapsed
            flash(
                f"Please wait {wait} seconds before requesting another OTP.", "warning"
            )
            return redirect(url_for("verify_otp"))

        sent_smtp, dev_code = issue_otp_for_user(user, purpose="verify_email")
        session["otp_last_sent_ts"] = int(utc_now().timestamp())
        if sent_smtp:
            session.pop("dev_otp_preview", None)
            flash("A fresh 6-digit OTP has been sent to your email.", "success")
        else:
            session["dev_otp_preview"] = dev_code
            flash("Development Testing Mode: Generated a new test OTP.", "info")
        return redirect(url_for("verify_otp"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if current_user.is_authenticated:
            return redirect(
                url_for(
                    "admin_dashboard" if current_user.is_admin else "user_dashboard"
                )
            )

        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            user = User.query.filter_by(email=email, role="user").first()

            if not user or not user.check_password(password):
                flash("Invalid email or password.", "danger")
                return render_template("auth/login.html")

            if not user.is_active_account:
                flash("Your account has been suspended by an administrator.", "danger")
                return render_template("auth/login.html")

            if not user.is_verified:
                sent_smtp, dev_code = issue_otp_for_user(user, purpose="verify_email")
                session["pending_verify_user_id"] = user.id
                session["otp_last_sent_ts"] = int(utc_now().timestamp())
                if not sent_smtp:
                    session["dev_otp_preview"] = dev_code
                flash(
                    "Your email is not verified yet. Enter the 6-digit OTP to continue.",
                    "warning",
                )
                return redirect(url_for("verify_otp"))

            user.last_login_at = utc_now()
            db.session.commit()
            login_user(user)
            log_activity("USER_LOGIN", f"User signed in: {user.email}", user)
            return redirect(url_for("user_dashboard"))

        return render_template("auth/login.html")

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        step = session.get("reset_step", "request")
        if request.method == "POST":
            action = request.form.get("action", "request")
            if action == "request":
                email = request.form.get("email", "").strip().lower()
                user = User.query.filter_by(email=email, role="user").first()
                app.logger.info(
                    "Password-reset account match: matched=%s",
                    user is not None,
                )
                if user:
                    try:
                        sent_smtp, dev_code = issue_otp_for_user(
                            user, purpose="reset_password"
                        )
                    except OTP_EMAIL_DELIVERY_ERRORS as exc:
                        log_otp_email_failure(exc)
                        session.pop("reset_user_id", None)
                        session.pop("reset_step", None)
                        session.pop("dev_reset_otp_preview", None)
                        flash(
                            "If the account exists, a reset code can be sent when "
                            "email delivery is available. Please try again later.",
                            "info",
                        )
                        return render_template(
                            "auth/forgot_password.html",
                            step="request",
                            smtp_configured=Config.smtp_configured(),
                            dev_otp_mode=Config.DEV_OTP_MODE,
                            dev_otp_preview=None,
                        )
                    session["reset_user_id"] = user.id
                    session["reset_step"] = "verify"
                    if not sent_smtp:
                        session["dev_reset_otp_preview"] = dev_code
                    else:
                        session.pop("dev_reset_otp_preview", None)
                    flash(
                        "If the account exists, a 6-digit reset OTP has been sent.",
                        "info",
                    )
                    return redirect(url_for("forgot_password"))
                flash(
                    "If the account exists, a reset code can be sent when email "
                    "delivery is available. Please try again later.",
                    "info",
                )
            elif action == "verify":
                user_id = session.get("reset_user_id")
                user = db.session.get(User, user_id) if user_id else None
                otp_code = request.form.get("otp_code", "").strip()
                new_password = request.form.get("new_password", "")
                if not user:
                    session.pop("reset_step", None)
                    return redirect(url_for("forgot_password"))
                if len(new_password) < 8:
                    flash("New password must be at least 8 characters.", "danger")
                    return render_template(
                        "auth/forgot_password.html",
                        step="verify",
                        email=user.email,
                        smtp_configured=Config.smtp_configured(),
                        dev_otp_mode=Config.DEV_OTP_MODE,
                        dev_otp_preview=session.get("dev_reset_otp_preview"),
                    )
                ok, msg = verify_user_otp(user, otp_code, purpose="reset_password")
                if not ok:
                    flash(msg, "danger")
                    return render_template(
                        "auth/forgot_password.html",
                        step="verify",
                        email=user.email,
                        smtp_configured=Config.smtp_configured(),
                        dev_otp_mode=Config.DEV_OTP_MODE,
                        dev_otp_preview=session.get("dev_reset_otp_preview"),
                    )
                user.set_password(new_password)
                db.session.commit()
                session.pop("reset_user_id", None)
                session.pop("reset_step", None)
                session.pop("dev_reset_otp_preview", None)
                log_activity(
                    "PASSWORD_RESET", f"Password reset via OTP: {user.email}", user
                )
                flash("Password updated. You may now sign in.", "success")
                return redirect(url_for("login"))

        reset_user = (
            db.session.get(User, session.get("reset_user_id"))
            if step == "verify"
            else None
        )
        return render_template(
            "auth/forgot_password.html",
            step=step,
            email=reset_user.email if reset_user else None,
            smtp_configured=Config.smtp_configured(),
            dev_otp_mode=Config.DEV_OTP_MODE,
            dev_otp_preview=session.get("dev_reset_otp_preview"),
        )

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        was_admin = current_user.is_admin
        log_activity("LOGOUT", f"Session ended: {current_user.email}", current_user)
        logout_user()
        flash("You have been signed out.", "info")
        return redirect(url_for("admin_login" if was_admin else "login"))

    # ---------------------- USER PORTAL ROUTES ----------------------

    @app.route("/dashboard")
    @user_required
    def user_dashboard():
        user_scans = (
            ScanRecord.query.filter_by(user_id=current_user.id)
            .order_by(ScanRecord.created_at.desc())
            .all()
        )
        total_scans = len(user_scans)
        secure_sites = sum(1 for s in user_scans if s.overall_status == "Secure")
        total_issues = sum(s.warning_count + s.failed_count for s in user_scans)
        avg_score = (
            round(sum(s.security_score for s in user_scans) / total_scans)
            if total_scans
            else 0
        )
        latest_scan = user_scans[0] if user_scans else None

        chart_labels = [s.domain for s in reversed(user_scans[:7])]
        chart_scores = [s.security_score for s in reversed(user_scans[:7])]

        return render_template(
            "user/dashboard.html",
            scans=user_scans[:8],
            total_scans=total_scans,
            secure_sites=secure_sites,
            total_issues=total_issues,
            avg_score=avg_score,
            latest_scan=latest_scan,
            chart_labels=chart_labels,
            chart_scores=chart_scores,
        )

    @app.route("/scan", methods=["POST"])
    @user_required
    def run_scan():
        target_url = request.form.get("target_url", "").strip()
        try:
            result = run_security_scan(
                target_url,
                timeout=Config.SCAN_TIMEOUT_SECONDS,
                max_redirects=Config.SCAN_MAX_REDIRECTS,
                user_agent=Config.SCAN_USER_AGENT,
            )
        except SSRFBlockedError as exc:
            flash(f"Security policy blocked target: {exc}", "danger")
            return redirect(url_for("user_dashboard"))
        except Exception as exc:
            flash(f"Scan could not complete: {exc}", "danger")
            return redirect(url_for("user_dashboard"))

        ai_summary, ai_map = generate_ai_explanations(result, result["findings"])

        record = ScanRecord(
            user_id=current_user.id,
            target_url=result["target_url"],
            final_url=result["final_url"],
            domain=result["domain"],
            http_status=result["http_status"],
            response_time_ms=result["response_time_ms"],
            security_score=result["security_score"],
            overall_status=result["overall_status"],
            passed_count=result["passed_count"],
            warning_count=result["warning_count"],
            failed_count=result["failed_count"],
            ai_summary=ai_summary,
        )
        db.session.add(record)
        db.session.flush()

        for item in result["findings"]:
            db.session.add(
                ScanFinding(
                    scan_id=record.id,
                    category=item["category"],
                    title=item["title"],
                    status=item["status"],
                    severity=item["severity"],
                    description=item["description"],
                    recommendation=item["recommendation"],
                    evidence=item.get("evidence"),
                    ai_explanation=ai_map.get(item["title"]),
                )
            )
        db.session.commit()
        log_activity(
            "WEBSITE_SCANNED",
            f"Scanned {record.domain} (Score: {record.security_score}/100)",
            current_user,
        )
        flash(f"Security scan completed for {record.domain}.", "success")
        return redirect(url_for("scan_results", scan_id=record.id))

    @app.route("/scans/<int:scan_id>")
    @user_required
    def scan_results(scan_id: int):
        scan = ScanRecord.query.filter_by(
            id=scan_id, user_id=current_user.id
        ).first_or_404()
        findings = ScanFinding.query.filter_by(scan_id=scan.id).all()
        return render_template("user/scan_result.html", scan=scan, findings=findings)

    @app.route("/scans/<int:scan_id>/pdf")
    @user_required
    def download_scan_pdf(scan_id: int):
        scan = ScanRecord.query.filter_by(
            id=scan_id, user_id=current_user.id
        ).first_or_404()
        findings = ScanFinding.query.filter_by(scan_id=scan.id).all()
        pdf_buffer = build_scan_pdf(scan, findings)
        log_activity(
            "PDF_DOWNLOADED", f"Exported PDF report for {scan.domain}", current_user
        )
        return send_file(
            pdf_buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"SecureScopeAI_{scan.domain}_Report_{scan.id}.pdf",
        )

    @app.route("/history")
    @user_required
    def scan_history():
        scans = (
            ScanRecord.query.filter_by(user_id=current_user.id)
            .order_by(ScanRecord.created_at.desc())
            .all()
        )
        return render_template("user/history.html", scans=scans)

    @app.route("/account", methods=["GET", "POST"])
    @user_required
    def account_settings():
        if request.method == "POST":
            current_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")

            if not current_user.check_password(current_pw):
                flash("Current password is incorrect.", "danger")
            elif len(new_pw) < 8:
                flash("New password must be at least 8 characters.", "danger")
            else:
                current_user.set_password(new_pw)
                db.session.commit()
                log_activity("PASSWORD_CHANGED", "User updated password", current_user)
                flash("Your password has been updated.", "success")

        return render_template("user/account.html")

    @app.route("/account/delete/request", methods=["POST"])
    @user_required
    def request_account_deletion():
        password = request.form.get("current_password", "")
        confirmation = request.form.get("confirm_delete", "")

        if not current_user.check_password(password):
            flash("Incorrect password. Account deletion cancelled.", "danger")
            return redirect(url_for("account_settings"))

        if confirmation != "yes":
            flash("Please confirm that you want to delete your account.", "warning")
            return redirect(url_for("account_settings"))

        try:
            sent_smtp, dev_code = issue_otp_for_user(
                current_user, purpose="delete_account"
            )

            session["delete_account_user_id"] = current_user.id

            if not sent_smtp:
                session["dev_delete_otp_preview"] = dev_code
            else:
                session.pop("dev_delete_otp_preview", None)

            flash("A deletion verification OTP has been sent to your email.", "success")
            return redirect(url_for("confirm_account_deletion"))

        except OTP_EMAIL_DELIVERY_ERRORS as exc:
            log_otp_email_failure(exc)
            flash("Unable to send the verification OTP. Please try again.", "danger")
            return redirect(url_for("account_settings"))

    @app.route("/account/delete/confirm", methods=["GET", "POST"])
    @user_required
    def confirm_account_deletion():
        user = current_user._get_current_object()

        if session.get("delete_account_user_id") != user.id:
            flash("Please request account deletion again.", "warning")
            return redirect(url_for("account_settings"))

        if request.method == "POST":
            otp_code = request.form.get("otp_code", "").strip()

            ok, msg = verify_user_otp(user, otp_code, purpose="delete_account")

            if not ok:
                flash(msg, "danger")
                return redirect(url_for("confirm_account_deletion"))

            email = user.email

            SystemActivity.query.filter_by(user_id=user.id).update(
                {SystemActivity.user_id: None}, synchronize_session=False
            )

            db.session.add(
                SystemActivity(
                    user_id=None,
                    actor_email=email,
                    action="USER_ACCOUNT_DELETED",
                    details=f"User permanently deleted account: {email}",
                    ip_address=request.remote_addr,
                )
            )

            db.session.delete(user)
            db.session.commit()

            logout_user()
            session.clear()

            flash("Your account has been permanently deleted.", "success")
            return redirect(url_for("login"))

        return render_template(
            "user/confirm_account_deletion.html",
            dev_otp_preview=session.get("dev_delete_otp_preview"),
            dev_otp_mode=Config.DEV_OTP_MODE,
        )

    # ---------------------- SEPARATE ADMIN ROUTES ----------------------

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        if current_user.is_authenticated and current_user.is_admin:
            return redirect(url_for("admin_dashboard"))

        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            admin = User.query.filter_by(email=email, role="admin").first()

            if not admin or not admin.check_password(password):
                flash("Invalid administrator credentials.", "danger")
                return render_template("admin/login.html")

            admin.last_login_at = utc_now()
            db.session.commit()
            login_user(admin)
            log_activity("ADMIN_LOGIN", f"Admin signed in: {admin.email}", admin)
            return redirect(url_for("admin_dashboard"))

        return render_template("admin/login.html")

    @app.route("/admin/dashboard")
    @admin_required
    def admin_dashboard():
        total_users = User.query.filter_by(role="user").count()
        verified_users = User.query.filter_by(role="user", is_verified=True).count()
        total_scans = ScanRecord.query.count()
        total_issues = db.session.query(
            func.coalesce(
                func.sum(ScanRecord.warning_count + ScanRecord.failed_count), 0
            )
        ).scalar()

        recent_scans = (
            ScanRecord.query.order_by(ScanRecord.created_at.desc()).limit(10).all()
        )
        recent_activity = (
            SystemActivity.query.order_by(SystemActivity.created_at.desc())
            .limit(10)
            .all()
        )

        # Real Risk Distribution from DB
        high_risk = ScanFinding.query.filter(
            ScanFinding.status != "PASS", ScanFinding.severity == "High"
        ).count()
        med_risk = ScanFinding.query.filter(
            ScanFinding.status != "PASS", ScanFinding.severity == "Medium"
        ).count()
        low_risk = ScanFinding.query.filter(
            ScanFinding.status != "PASS", ScanFinding.severity == "Low"
        ).count()
        passed_checks = ScanFinding.query.filter(ScanFinding.status == "PASS").count()

        # Real last-7-days Scan Activity & Registration Analytics
        today = utc_now().date()
        day_labels = []
        scan_counts = []
        reg_counts = []
        all_scans = ScanRecord.query.all()
        all_users = User.query.filter_by(role="user").all()
        for offset in range(6, -1, -1):
            day = today - timedelta(days=offset)
            day_labels.append(day.strftime("%b %d"))
            scan_counts.append(sum(1 for s in all_scans if s.created_at.date() == day))
            reg_counts.append(sum(1 for u in all_users if u.created_at.date() == day))

        return render_template(
            "admin/dashboard.html",
            total_users=total_users,
            verified_users=verified_users,
            total_scans=total_scans,
            total_issues=total_issues,
            recent_scans=recent_scans,
            recent_activity=recent_activity,
            risk_distribution=[high_risk, med_risk, low_risk, passed_checks],
            day_labels=day_labels,
            scan_counts=scan_counts,
            reg_counts=reg_counts,
        )

    @app.route("/admin/users")
    @admin_required
    def admin_users():
        users = User.query.filter_by(role="user").order_by(User.created_at.desc()).all()
        return render_template("admin/users.html", users=users)

    @app.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
    @admin_required
    def admin_toggle_user(user_id: int):
        user = User.query.filter_by(id=user_id, role="user").first_or_404()
        user.is_active_account = not user.is_active_account
        db.session.commit()
        state = "activated" if user.is_active_account else "suspended"
        log_activity(
            "ADMIN_USER_TOGGLE", f"Admin {state} user {user.email}", current_user
        )
        flash(f"User {user.username} has been {state}.", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
    @admin_required
    def admin_delete_user(user_id: int):
        user = User.query.filter_by(id=user_id, role="user").first_or_404()
        email = user.email
        db.session.delete(user)
        db.session.commit()
        log_activity("ADMIN_USER_DELETE", f"Admin removed user {email}", current_user)
        flash(f"Removed user {email} and their scan history.", "info")
        return redirect(url_for("admin_users"))

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
