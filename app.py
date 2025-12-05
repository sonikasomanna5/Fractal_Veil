from __future__ import annotations

import os
import string
from datetime import datetime, timedelta

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    logout_user,
    login_required,
    current_user,
)
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy import or_

from crypto_utils import encrypt_message, decrypt_message
from fractal_generator import generate_fractal
from stego_lsb import embed_data_in_image, extract_data_from_image


BASE_DIR = os.path.abspath(os.path.dirname(__file__))

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-me-in-production"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(BASE_DIR, "instance", "app.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
os.makedirs(os.path.join(BASE_DIR, "static", "messages"), exist_ok=True)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    name = db.Column(db.String(255))
    password_hash = db.Column(db.String(255), nullable=False)

    def __repr__(self) -> str:
        return f"<User {self.email}>"


class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    recipient_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    stego_path = db.Column(db.String(512), nullable=False)
    salt_hex = db.Column(db.String(128), nullable=False)
    nonce_hex = db.Column(db.String(128), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    # Level 3: expiry + attempts + soft delete
    expires_at = db.Column(db.DateTime, nullable=True)
    attempts = db.Column(db.Integer, default=0)
    max_attempts = db.Column(db.Integer, default=5)
    deleted = db.Column(db.Boolean, default=False)

    sender = db.relationship("User", foreign_keys=[sender_id])
    recipient = db.relationship("User", foreign_keys=[recipient_id])

    def __repr__(self) -> str:
        return f"<Message {self.id} {self.sender_id}->{self.recipient_id}>"


@login_manager.user_loader
def load_user(user_id: str):
    return User.query.get(int(user_id))


def is_strong_passphrase(passphrase: str) -> bool:
    """
    Enforce a reasonably strong passphrase:
    - at least 12 characters
    - at least three of: lowercase, uppercase, digits, symbols
    """
    if len(passphrase) < 12:
        return False
    has_lower = any(c.islower() for c in passphrase)
    has_upper = any(c.isupper() for c in passphrase)
    has_digit = any(c.isdigit() for c in passphrase)
    has_symbol = any(c in string.punctuation for c in passphrase)
    score = sum([has_lower, has_upper, has_digit, has_symbol])
    return score >= 3


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        name = (request.form.get("name") or "").strip()
        password = (request.form.get("password") or "").strip()

        if not email or not password:
            flash("Email and password are required.", "danger")
            return redirect(url_for("register"))

        existing = User.query.filter_by(email=email).first()
        if existing:
            flash("Email already registered. Please log in.", "warning")
            return redirect(url_for("login"))

        user = User(
            email=email,
            name=name or email,
            password_hash=generate_password_hash(password),
        )
        db.session.add(user)
        db.session.commit()
        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = (request.form.get("password") or "").strip()

        user = User.query.filter_by(email=email).first()
        if not user or not check_password_hash(user.password_hash, password):
            flash("Invalid credentials", "danger")
            return redirect(url_for("login"))

        login_user(user)
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("Logged out.", "info")
    return redirect(url_for("index"))


def _contacts_for_current_user():
    """
    Returns all users who have at least one *active* message with current_user.
    """
    contacts = (
        User.query
        .join(
            Message,
            or_(
                Message.sender_id == User.id,
                Message.recipient_id == User.id,
            ),
        )
        .filter(
            or_(
                Message.sender_id == current_user.id,
                Message.recipient_id == current_user.id,
            ),
            User.id != current_user.id,
            Message.deleted.is_(False),
        )
        .distinct()
        .all()
    )
    return contacts


@app.route("/dashboard")
@login_required
def dashboard():
    contacts = _contacts_for_current_user()
    return render_template(
        "dashboard.html",
        contacts=contacts,
        selected_contact=None,
        messages=[],
        opened_text=None,
        opened_id=None,
    )


@app.route("/start_chat", methods=["POST"])
@login_required
def start_chat():
    """
    Start a new conversation by entering a recipient's email address.
    """
    email = (request.form.get("email") or "").strip().lower()
    if not email:
        flash("Please enter an email address.", "danger")
        return redirect(url_for("dashboard"))

    if email == current_user.email:
        flash("You cannot start a chat with yourself.", "warning")
        return redirect(url_for("dashboard"))

    peer = User.query.filter_by(email=email).first()
    if not peer:
        flash("No user found with that email. Ask them to register first.", "danger")
        return redirect(url_for("dashboard"))

    return redirect(url_for("conversation", user_id=peer.id))


@app.route("/conversation/<int:user_id>")
@login_required
def conversation(user_id: int):
    peer = User.query.get_or_404(user_id)

    messages = (
        Message.query
        .filter(
            or_(
                (Message.sender_id == current_user.id) & (Message.recipient_id == peer.id),
                (Message.sender_id == peer.id) & (Message.recipient_id == current_user.id),
            ),
            Message.deleted.is_(False),
        )
        .order_by(Message.created_at.asc())
        .all()
    )

    contacts = _contacts_for_current_user()

    return render_template(
        "dashboard.html",
        contacts=contacts,
        selected_contact=peer,
        messages=messages,
        opened_text=None,
        opened_id=None,
    )


@app.route("/send/<int:user_id>", methods=["POST"])
@login_required
def send_message(user_id: int):
    peer = User.query.get_or_404(user_id)
    plaintext = (request.form.get("message") or "").strip()
    passphrase = (request.form.get("passphrase") or "").strip()

    if not plaintext:
        flash("Message cannot be empty.", "danger")
        return redirect(url_for("conversation", user_id=peer.id))

    if not passphrase:
        flash("Passphrase is required to encrypt this message.", "danger")
        return redirect(url_for("conversation", user_id=peer.id))

    if not is_strong_passphrase(passphrase):
        flash("Passphrase too weak. Use 12+ characters with a mix of upper, lower, digits, symbols.", "danger")
        return redirect(url_for("conversation", user_id=peer.id))

    # 1. Create a fractal cover image
    msg_dir = os.path.join("static", "messages", f"user_{current_user.id}")
    os.makedirs(os.path.join(BASE_DIR, msg_dir), exist_ok=True)
    ts = f"{datetime.utcnow().timestamp():.0f}"
    cover_path = os.path.join(msg_dir, f"cover_{ts}.png")
    full_cover_path = os.path.join(BASE_DIR, cover_path)
    generate_fractal(full_cover_path)

    # 2. Encrypt plaintext with Argon2id-derived AES key
    salt, nonce, cipher_blob = encrypt_message(plaintext, passphrase)

    # 3. Embed ciphertext into the fractal image
    stego_path = os.path.join(msg_dir, f"stego_{ts}.png")
    full_stego_path = os.path.join(BASE_DIR, stego_path)
    embed_data_in_image(full_cover_path, full_stego_path, cipher_blob)

    # 4. Persist message with Level 3 properties
    expiry = datetime.utcnow() + timedelta(hours=24)

    msg = Message(
        sender_id=current_user.id,
        recipient_id=peer.id,
        stego_path=stego_path.replace(os.sep, "/"),
        salt_hex=salt.hex(),
        nonce_hex=nonce.hex(),
        expires_at=expiry,
        attempts=0,
        max_attempts=5,
        deleted=False,
    )
    db.session.add(msg)
    db.session.commit()

    flash("Message sent.", "success")
    return redirect(url_for("conversation", user_id=peer.id))


@app.route("/message/open/<int:msg_id>", methods=["POST"])
@login_required
def open_message(msg_id: int):
    msg = Message.query.get_or_404(msg_id)

    # Sender or recipient only
    if msg.sender_id != current_user.id and msg.recipient_id != current_user.id:
        flash("You are not allowed to open this message.", "danger")
        return redirect(url_for("dashboard"))

    # Level 3: soft delete check
    if msg.deleted:
        flash("This message is no longer available.", "warning")
        peer_id = msg.sender_id if msg.sender_id != current_user.id else msg.recipient_id
        return redirect(url_for("conversation", user_id=peer_id))

    # Level 3: expiry check
    now = datetime.utcnow()
    if msg.expires_at is not None and now > msg.expires_at:
        msg.deleted = True
        db.session.commit()
        flash("This message has expired and has been removed.", "warning")
        peer_id = msg.sender_id if msg.sender_id != current_user.id else msg.recipient_id
        return redirect(url_for("conversation", user_id=peer_id))

    # Level 3: attempts check
    if msg.attempts is not None and msg.max_attempts is not None and msg.attempts >= msg.max_attempts:
        msg.deleted = True
        db.session.commit()
        flash("Maximum decryption attempts reached. This message has been locked and removed.", "danger")
        peer_id = msg.sender_id if msg.sender_id != current_user.id else msg.recipient_id
        return redirect(url_for("conversation", user_id=peer_id))

    passphrase = (request.form.get("passphrase") or "").strip()
    if not passphrase:
        flash("Passphrase is required to decrypt this message.", "danger")
        peer_id = msg.sender_id if msg.sender_id != current_user.id else msg.recipient_id
        return redirect(url_for("conversation", user_id=peer_id))

    full_stego_path = os.path.join(BASE_DIR, msg.stego_path)
    cipher_blob = extract_data_from_image(full_stego_path)

    salt = bytes.fromhex(msg.salt_hex)
    nonce = bytes.fromhex(msg.nonce_hex)

    try:
        plaintext = decrypt_message(passphrase, salt, nonce, cipher_blob)
    except Exception:
        # Increment attempts on failure
        msg.attempts = (msg.attempts or 0) + 1
        if msg.max_attempts is not None and msg.attempts >= msg.max_attempts:
            msg.deleted = True
            db.session.commit()
            flash("Decryption failed and maximum attempts reached. Message removed.", "danger")
        else:
            db.session.commit()
            remaining = msg.max_attempts - msg.attempts if msg.max_attempts is not None else 0
            flash(f"Decryption failed. Check your passphrase. Remaining attempts: {remaining}", "danger")
        peer_id = msg.sender_id if msg.sender_id != current_user.id else msg.recipient_id
        return redirect(url_for("conversation", user_id=peer_id))

    # Successful decryption -> self-destruct
    msg.deleted = True
    db.session.commit()

    peer_id = msg.sender_id if msg.sender_id != current_user.id else msg.recipient_id

    peer = User.query.get_or_404(peer_id)
    messages = (
        Message.query
        .filter(
            or_(
                (Message.sender_id == current_user.id) & (Message.recipient_id == peer.id),
                (Message.sender_id == peer.id) & (Message.recipient_id == current_user.id),
            ),
            Message.deleted.is_(False),
        )
        .order_by(Message.created_at.asc())
        .all()
    )
    contacts = _contacts_for_current_user()

    return render_template(
        "dashboard.html",
        contacts=contacts,
        selected_contact=peer,
        messages=messages,
        opened_text=plaintext,
        opened_id=msg.id,
    )


@app.route("/how")
def how_page():
    return render_template("how.html")


@app.route("/features")
def features_page():
    return render_template("features.html")


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)
