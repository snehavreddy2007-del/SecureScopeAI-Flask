from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(160), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")  # "user" or "admin"
    is_verified = db.Column(db.Boolean, nullable=False, default=False)
    is_active_account = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)

    scans = db.relationship(
        "ScanRecord", backref="owner", lazy=True, cascade="all, delete-orphan"
    )
    otps = db.relationship(
        "OTPToken", backref="user", lazy=True, cascade="all, delete-orphan"
    )

    @property
    def is_active(self) -> bool:
        return self.is_active_account

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def set_password(self, raw_password: str) -> None:
        self.password_hash = generate_password_hash(raw_password, method="pbkdf2:sha256")

    def check_password(self, raw_password: str) -> bool:
        return check_password_hash(self.password_hash, raw_password)


class OTPToken(db.Model):
    __tablename__ = "otp_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    purpose = db.Column(db.String(32), nullable=False, default="verify_email")
    otp_hash = db.Column(db.String(256), nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    max_attempts = db.Column(db.Integer, nullable=False, default=5)
    is_used = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    def set_otp(self, code: str) -> None:
        self.otp_hash = generate_password_hash(code, method="pbkdf2:sha256")

    def verify_code(self, code: str) -> bool:
        return check_password_hash(self.otp_hash, code)

    def is_expired(self) -> bool:
        exp = self.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return utc_now() > exp


class ScanRecord(db.Model):
    __tablename__ = "scan_records"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    target_url = db.Column(db.String(512), nullable=False)
    final_url = db.Column(db.String(512), nullable=False)
    domain = db.Column(db.String(255), nullable=False, index=True)
    http_status = db.Column(db.Integer, nullable=True)
    response_time_ms = db.Column(db.Integer, nullable=False, default=0)
    security_score = db.Column(db.Integer, nullable=False, default=0)
    overall_status = db.Column(db.String(40), nullable=False, default="Needs Review")
    passed_count = db.Column(db.Integer, nullable=False, default=0)
    warning_count = db.Column(db.Integer, nullable=False, default=0)
    failed_count = db.Column(db.Integer, nullable=False, default=0)
    ai_summary = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    findings = db.relationship(
        "ScanFinding", backref="scan", lazy=True, cascade="all, delete-orphan"
    )


class ScanFinding(db.Model):
    __tablename__ = "scan_findings"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer, db.ForeignKey("scan_records.id"), nullable=False, index=True
    )
    category = db.Column(db.String(80), nullable=False)
    title = db.Column(db.String(160), nullable=False)
    status = db.Column(db.String(16), nullable=False)  # PASS, WARNING, FAIL
    severity = db.Column(db.String(16), nullable=False)  # Low, Medium, High, Info
    description = db.Column(db.Text, nullable=False)
    recommendation = db.Column(db.Text, nullable=False)
    evidence = db.Column(db.Text, nullable=True)
    ai_explanation = db.Column(db.Text, nullable=True)


class SystemActivity(db.Model):
    __tablename__ = "system_activity"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    actor_email = db.Column(db.String(160), nullable=True)
    action = db.Column(db.String(80), nullable=False)
    details = db.Column(db.String(512), nullable=False)
    ip_address = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
