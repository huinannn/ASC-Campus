"""Registration, authenticator MFA, email verification and course-scoped messaging."""
import hashlib
import hmac
import io
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone

import pyotp
import qrcode
import qrcode.image.svg
from flask import Blueprint, Response, abort, flash, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from integrations import message_parts, resend_email, safe_message, smtp_email, valid_email

SCHEMA = """
CREATE TABLE IF NOT EXISTS user_security(user_id INTEGER PRIMARY KEY REFERENCES users(id),
 totp_secret TEXT, last_counter INTEGER NOT NULL DEFAULT -1, email_verified INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS email_claims(email TEXT PRIMARY KEY,user_id INTEGER UNIQUE NOT NULL REFERENCES users(id));
CREATE TABLE IF NOT EXISTS rate_limits(bucket TEXT PRIMARY KEY,hits INTEGER NOT NULL,reset REAL NOT NULL);
CREATE TABLE IF NOT EXISTS captchas(token TEXT PRIMARY KEY,binding TEXT NOT NULL,answer TEXT NOT NULL,
 image TEXT NOT NULL,expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS lecturer_invites(token TEXT PRIMARY KEY,email TEXT NOT NULL,expires REAL NOT NULL,used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS registrations(token TEXT PRIMARY KEY,username TEXT NOT NULL,password TEXT NOT NULL,
 name TEXT NOT NULL,email TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('student','lecturer')),
 invite TEXT,otp TEXT NOT NULL,expires REAL NOT NULL,otp_expires REAL NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,
 verified INTEGER NOT NULL DEFAULT 0,secret TEXT NOT NULL,last_sent REAL NOT NULL);
CREATE TABLE IF NOT EXISTS mfa_challenges(token TEXT PRIMARY KEY,user_id INTEGER REFERENCES users(id),
 expires REAL NOT NULL,attempts INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS mfa_enrollments(user_id INTEGER PRIMARY KEY REFERENCES users(id),secret TEXT NOT NULL,expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_codes(user_id INTEGER REFERENCES users(id),digest TEXT NOT NULL,PRIMARY KEY(user_id,digest));
CREATE TABLE IF NOT EXISTS email_outbox(id INTEGER PRIMARY KEY,user_id INTEGER,registration TEXT,
 recipient TEXT NOT NULL,subject TEXT NOT NULL,html TEXT NOT NULL,kind TEXT NOT NULL,
 state TEXT NOT NULL,created REAL NOT NULL,delivery_key TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY,sender_id INTEGER NOT NULL REFERENCES users(id),
 recipient_id INTEGER NOT NULL REFERENCES users(id),body TEXT NOT NULL,created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 CHECK(sender_id<>recipient_id));
"""


CAPTCHA_TTL = 300   # seconds a security code stays valid


def captcha_art():
    # Vector glyphs contain no answer text nodes; this remains a classroom CAPTCHA.
    glyphs = {
      '2':['11110','00001','00001','01110','10000','10000','11111'],
      '3':['11110','00001','00001','01110','00001','00001','11110'],
      '4':['10010','10010','10010','11111','00010','00010','00010'],
      '5':['11111','10000','10000','11110','00001','00001','11110'],
      '6':['01110','10000','10000','11110','10001','10001','01110'],
      '7':['11111','00001','00010','00100','01000','01000','01000'],
      '8':['01110','10001','10001','01110','10001','10001','01110'],
      '9':['01110','10001','10001','01111','00001','00001','01110'],
      'A':['01110','10001','10001','11111','10001','10001','10001'],
      'B':['11110','10001','10001','11110','10001','10001','11110'],
      'C':['01111','10000','10000','10000','10000','10000','01111'],
      'D':['11110','10001','10001','10001','10001','10001','11110'],
      'E':['11111','10000','10000','11110','10000','10000','11111'],
      'F':['11111','10000','10000','11110','10000','10000','10000'],
      'H':['10001','10001','10001','11111','10001','10001','10001'],
      'K':['10001','10010','10100','11000','10100','10010','10001'],
      'M':['10001','11011','10101','10101','10001','10001','10001'],
      'N':['10001','11001','10101','10011','10001','10001','10001'],
      'P':['11110','10001','10001','11110','10000','10000','10000'],
      'R':['11110','10001','10001','11110','10100','10010','10001'],
      'T':['11111','00100','00100','00100','00100','00100','00100'],
      'Y':['10001','10001','01010','00100','00100','00100','00100'],
      # Lowercase letters whose shape differs clearly from the capital; answers are case-sensitive.
      'a':['00000','00000','01110','00001','01111','10001','01111'],
      'b':['10000','10000','10110','11001','10001','10001','11110'],
      'd':['00001','00001','01101','10011','10001','10001','01111'],
      'e':['00000','00000','01110','10001','11111','10000','01110'],
      'f':['00110','01001','01000','11100','01000','01000','01000'],
      'h':['10000','10000','10110','11001','10001','10001','10001'],
      'k':['10000','10000','10010','10100','11000','10100','10010'],
      'm':['00000','00000','11010','10101','10101','10101','10101'],
      'n':['00000','00000','10110','11001','10001','10001','10001'],
      'r':['00000','00000','10110','11001','10000','10000','10000'],
      't':['01000','01000','11100','01000','01000','01001','00110']}
    answer = ''.join(secrets.choice(tuple(glyphs)) for _ in range(6))
    pieces = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 300 80"><rect width="300" height="80" rx="8" fill="#eef3eb"/>']
    for _ in range(12):
        pieces.append(f'<path d="M{secrets.randbelow(300)} {secrets.randbelow(80)}L{secrets.randbelow(300)} {secrets.randbelow(80)}" stroke="#a5bda5" stroke-width="1"/>')
    for i, letter in enumerate(answer):
        blocks = []
        for y, row in enumerate(glyphs[letter]):
            for x, bit in enumerate(row):
                if bit == '1':
                    blocks.append(f'M{x*5} {y*6}h5v6h-5Z')
        pieces.append(f'<path transform="translate({15+i*47} {16+secrets.randbelow(8)}) rotate({secrets.randbelow(15)-7} 12 20)" d="{"".join(blocks)}" fill="#142d35"/>')
    pieces.append('</svg>')
    return answer, ''.join(pieces)



def notification_text(*, name, code, kind, changed, time, login_url):
    """Plain-text email body. It is never rendered as HTML, so it is built without a template."""
    if kind == 'registration':
        lines = ['VERIFY YOUR EMAIL ADDRESS', '', f'Hello {name},', '',
                 'Use this verification code to continue your Campus registration:', '', str(code), '',
                 "It expires in 10 minutes and works once. Didn't sign up? You can ignore this email."]
    else:
        lines = ['SECURITY NOTICE: YOUR ACCOUNT WAS UPDATED', '', f'Hello {name},', '',
                 'These changes were just made to your Campus account:']
        lines += [f'  - {item}' for item in changed]
        lines += ['', f'When: {time}', '',
                  "Wasn't you? Sign in and change your password right away, then contact your course coordinator."]
        if login_url:
            lines.append(f'Sign in: {login_url}')
    lines += ['--', 'Campus will never ask you to share your password, authenticator codes or recovery codes.',
              'Campus - Academic account services. This is an automated message, please do not reply.']
    return '\n'.join(lines) + '\n'


class SecurityFeatures:
    def __init__(self, app, db, audit, allowed, finish_login):
        self.app, self.db, self.audit = app, db, audit
        self.allowed, self.finish_login = allowed, finish_login
        self.bp = Blueprint('security', __name__)
        app.jinja_env.filters['message_parts'] = message_parts
        self.routes()
        app.register_blueprint(self.bp)

    def initialize(self):
        self.db().executescript(SCHEMA)
        self.query("INSERT OR IGNORE INTO email_claims SELECT lower(email),id FROM users WHERE role IN ('student','lecturer')")

    def query(self, sql, args=()):
        return self.db().execute(sql, args)

    def digest(self, value):
        key = self.app.secret_key
        key = key.encode() if isinstance(key, str) else key
        return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()

    def limit(self, name, maximum, seconds, identity=None):
        identity = identity if identity is not None else str(g.user['id'])
        bucket = self.digest(name + ':' + identity)
        now = time.time()
        self.query('INSERT INTO rate_limits VALUES(?,1,?) ON CONFLICT(bucket) DO UPDATE SET '
                   'hits=CASE WHEN reset<=? THEN 1 ELSE hits+1 END,'
                   'reset=CASE WHEN reset<=? THEN excluded.reset ELSE reset END',
                   (bucket, now + seconds, now, now))
        row = self.query('SELECT * FROM rate_limits WHERE bucket=?', (bucket,)).fetchone()
        self.db().commit()
        if row['hits'] > maximum:
            response = render_template('error.html', code=429, message='Too many attempts. Please wait before trying again.')
            abort(Response(response, status=429, headers={'Retry-After': str(max(1, int(row['reset'] - now)))}))

    def source_limit(self, name, maximum, seconds):
        self.limit(name, maximum, seconds, request.remote_addr or 'unknown')

    def claim_email(self, user_id, email):
        self.query('INSERT INTO email_claims VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET email=excluded.email',
                   (email.lower(), user_id))

    def settings(self, user_id):
        return self.query('SELECT * FROM user_security WHERE user_id=?', (user_id,)).fetchone()

    def needs_mfa(self, user_id):
        row = self.settings(user_id)
        return bool(row and row['totp_secret'])

    def begin_mfa(self, user):
        session.clear()
        token = secrets.token_urlsafe(32)
        session['pending_mfa'] = token
        self.query('DELETE FROM mfa_challenges WHERE expires<=?', (time.time(),))
        self.query('INSERT INTO mfa_challenges VALUES(?,?,?,0)', (self.digest(token), user['id'], time.time() + 300))
        self.audit('password_verified', f'user={user["id"]}; second factor required')
        self.db().commit()
        return redirect(url_for('security.mfa_login'))

    def consume_code(self, user_id, value):
        row = self.settings(user_id)
        if not row or not row['totp_secret']:
            return False
        value = value.strip().replace('-', '').replace(' ', '').upper()
        if re.fullmatch(r'\d{6}', value):
            totp = pyotp.TOTP(row['totp_secret'])
            now = int(time.time() // 30)
            for counter in (now - 1, now, now + 1):
                if counter > row['last_counter'] and hmac.compare_digest(totp.at(counter * 30), value):
                    return self.query('UPDATE user_security SET last_counter=? WHERE user_id=? AND last_counter<?',
                                      (counter, user_id, counter)).rowcount == 1
            return False
        if re.fullmatch(r'[A-F0-9]{16}', value):
            return self.query('DELETE FROM recovery_codes WHERE user_id=? AND digest=?',
                              (user_id, self.digest(f'recovery:{user_id}:{value}'))).rowcount == 1
        return False

    @staticmethod
    def code_error(value):
        value = value.strip().replace('-', '').replace(' ', '').upper()
        if not value:
            return 'Enter your authenticator or recovery code.'
        if re.fullmatch(r'\d{6}', value):
            return 'That authenticator code is wrong or was already used. Wait for the next code and try again.'
        if re.fullmatch(r'[A-F0-9]{16}', value):
            return 'That recovery code is wrong or was already used. Each recovery code works only once.'
        return 'Enter a 6-digit authenticator code or a recovery code (like 1A2B3C4D-5E6F7A8B).'

    def sensitive_check(self, value):
        if not self.needs_mfa(g.user['id']):
            return True
        return self.consume_code(g.user['id'], value)

    def recovery(self, user_id):
        self.query('DELETE FROM recovery_codes WHERE user_id=?', (user_id,))
        values = [secrets.token_hex(8).upper() for _ in range(8)]
        for value in values:
            self.query('INSERT INTO recovery_codes VALUES(?,?)', (user_id, self.digest(f'recovery:{user_id}:{value}')))
        return [value[:8] + '-' + value[8:] for value in values]

    def mail(self, recipient, kind, name, *, code=None, user_id=None, registration=None, changed=None):
        subject = 'Campus: Verify Your Email' if kind == 'registration' else 'Campus: Account Security Notification'
        sent_at = datetime.now(timezone.utc).strftime('%d %b %Y, %H:%M UTC')
        # Links in email come from the configured public URL, never from the request's Host header.
        login_url = self.app.config['PUBLIC_URL'] + url_for('login')
        html = render_template('notification.html', name=name, code=code, kind=kind,
                               changed=changed or [], time=sent_at, login_url=login_url)
        text = notification_text(name=name, code=code, kind=kind, changed=changed or [],
                                 time=sent_at, login_url=login_url)
        mode = self.app.config['MAIL_MODE']
        delivery_key = secrets.token_hex(16)
        state = 'preview'
        if mode in ('resend', 'smtp'):
            sender = resend_email if mode == 'resend' else smtp_email
            try:
                sender(self.app.config, recipient, subject, html, delivery_key, text=text)
                state = 'sent'
            except RuntimeError:
                state = 'failed'
        if mode not in ('preview', 'resend', 'smtp'):
            state = 'disabled'
        stored_html = html if mode == 'preview' else ('Delivery recorded; verification code content omitted.' if code else html)
        cursor = self.query('INSERT INTO email_outbox(user_id,registration,recipient,subject,html,kind,state,created,delivery_key) '
                            'VALUES(?,?,?,?,?,?,?,?,?)', (user_id, registration, recipient, subject, stored_html, kind, state, time.time(), delivery_key))
        return cursor.lastrowid, state

    def notify_profile(self, user, changed, new_email=None):
        recipients = [user['email']]
        if new_email and new_email.lower() != user['email'].lower():
            recipients.append(new_email)
        successful = True
        for recipient in dict.fromkeys(recipients):
            _message_id, state = self.mail(recipient, 'profile', user['name'], user_id=user['id'], changed=changed)
            successful = successful and state in ('sent', 'preview')
        self.audit('profile_notification_recorded', f'user={user["id"]}; mode={self.app.config["MAIL_MODE"]}; accepted={successful}')
        return successful

    def invitation(self, email):
        if not valid_email(email):
            raise ValueError('Use a valid lecturer email address')
        token = secrets.token_urlsafe(32)
        self.query('INSERT INTO lecturer_invites VALUES(?,?,?,0)', (self.digest(token), email.lower(), time.time() + 172800))
        self.db().commit()
        return token

    def new_captcha(self):
        """Create a session-bound, one-use challenge and return its raw token."""
        self.source_limit('captcha-create', 30, 60)
        self.query('DELETE FROM captchas WHERE expires<=?', (time.time(),))
        session.setdefault('captcha_binding', secrets.token_urlsafe(24))
        answer, image = captcha_art()
        raw = secrets.token_urlsafe(24)
        self.query('INSERT INTO captchas VALUES(?,?,?,?,?)',
                   (self.digest(raw), self.digest(session['captcha_binding']), self.digest(answer), image, time.time() + CAPTCHA_TTL))
        self.db().commit()
        return raw

    def pending_registration(self):
        token = session.get('registration', '')
        row = self.query('SELECT * FROM registrations WHERE token=? AND expires>?', (self.digest(token), time.time())).fetchone() if token else None
        if not row:
            abort(400, 'Registration expired. Start again.')
        return row

    def otp_mail(self, row):
        code = f'{secrets.randbelow(1000000):06d}'
        self.query('UPDATE registrations SET otp=?,otp_expires=?,attempts=0,last_sent=? WHERE token=?',
                   (self.digest(row['token'] + ':' + code), time.time() + 600, time.time(), row['token']))
        return self.mail(row['email'], 'registration', row['name'], code=code, registration=row['token'])

    def routes(self):
        bp = self.bp

        @bp.route('/register', methods=['GET', 'POST'])
        def register():
            if g.user:
                return redirect(url_for('dashboard'))
            if request.method == 'POST':
                self.source_limit('register', 10, 600)
                token = request.form.get('captcha_token', '')
                challenge = self.query('DELETE FROM captchas WHERE token=? RETURNING *', (self.digest(token),)).fetchone()
                self.db().commit()
                answer = request.form.get('captcha', '').strip()   # case-sensitive
                binding = self.digest(session.get('captcha_binding', ''))
                valid_captcha = (challenge and challenge['expires'] > time.time() and challenge['binding'] == binding
                                 and hmac.compare_digest(challenge['answer'], self.digest(answer)))
                if not valid_captcha:
                    flash('The security code was incorrect or expired. Please try a new code.', 'error')
                    return redirect(request.path)
                username = request.form.get('username', '').strip().lower()
                name = request.form.get('name', '').strip()
                email = request.form.get('email', '').strip().lower()
                password = request.form.get('password', '')
                role = request.form.get('role', 'student')
                invite = self.digest(request.form.get('invite', '').strip())
                valid = (re.fullmatch(r'[a-z0-9._-]{3,50}', username) and 2 <= len(name) <= 80 and valid_email(email)
                         and 12 <= len(password) <= 128 and role in ('student', 'lecturer')
                         and password == request.form.get('confirm_password'))
                if role == 'lecturer':
                    valid = valid and self.query('SELECT 1 FROM lecturer_invites WHERE token=? AND email=? AND expires>? AND used=0',
                                                  (invite, email, time.time())).fetchone()
                if not valid or self.query('SELECT 1 FROM users WHERE username=? OR lower(email)=?', (username, email)).fetchone():
                    # Deliberately does not say which detail failed, so the form cannot be used
                    # to discover which usernames or emails already have accounts.
                    flash("We couldn't create this account. Check your details"
                          + (' and invitation code' if role == 'lecturer' else '')
                          + ', or sign in if you already have an account.', 'error')
                    return redirect(request.path)
                self.limit('registration-email', 3, 3600, email)
                raw = secrets.token_urlsafe(32)
                digest = self.digest(raw)
                now = time.time()
                self.query('DELETE FROM registrations WHERE expires<=?', (now,))
                self.query('INSERT INTO registrations VALUES(?,?,?,?,?,?,?,?,?,?,0,0,?,?)',
                           (digest, username, generate_password_hash(password), name, email, role,
                            invite if role == 'lecturer' else None, '', now + 1800, now + 600, pyotp.random_base32(), now))
                session.clear()
                session['registration'] = raw
                row = self.pending_registration()
                mail_id, state = self.otp_mail(row)
                self.db().commit()
                if state == 'failed':
                    flash('Email delivery is unavailable. You can retry after one minute.', 'error')
                return redirect(url_for('security.verify_registration'))
            return render_template('register.html', captcha_token=self.new_captcha(), captcha_ttl=CAPTCHA_TTL)

        @bp.get('/register/captcha-refresh')
        def captcha_refresh():
            # Lets the page swap in a new code (button or automatic renewal) without losing typed details.
            if g.user:
                abort(403)
            raw = self.new_captcha()
            response = jsonify(token=raw, image=url_for('security.captcha_image', token=raw), expires_in=CAPTCHA_TTL)
            response.headers['Cache-Control'] = 'no-store'
            return response

        @bp.get('/register/captcha/<token>')
        def captcha_image(token):
            row = self.query('SELECT * FROM captchas WHERE token=? AND binding=? AND expires>?',
                             (self.digest(token), self.digest(session.get('captcha_binding', '')), time.time())).fetchone()
            if not row:
                abort(404)
            return Response(row['image'], mimetype='image/svg+xml')

        @bp.route('/register/verify', methods=['GET', 'POST'])
        def verify_registration():
            row = self.pending_registration()
            if row['verified']:
                return redirect(url_for('security.registration_mfa'))
            if request.method == 'POST':
                self.source_limit('registration-otp', 15, 600)
                claim = self.query('UPDATE registrations SET attempts=attempts+1 WHERE token=? AND verified=0 '
                                   'AND attempts<5 AND otp_expires>? RETURNING otp', (row['token'], time.time())).fetchone()
                if not claim:
                    self.db().commit()
                    flash('The code expired or reached its attempt limit. Request a new code.', 'error')
                elif hmac.compare_digest(claim['otp'], self.digest(row['token'] + ':' + re.sub(r'[\s-]', '', request.form.get('code', '')))):
                    self.query('UPDATE registrations SET verified=1,otp=? WHERE token=?', ('', row['token']))
                    self.query("UPDATE email_outbox SET html='Verification completed.' WHERE registration=?", (row['token'],))
                    self.db().commit()
                    return redirect(url_for('security.registration_mfa'))
                else:
                    self.audit('registration_otp_failed')
                    self.db().commit()
                    flash('The verification code is incorrect.', 'error')
            return render_template('verify_email.html', email=row['email'])

        @bp.post('/register/resend')
        def resend_code():
            row = self.pending_registration()
            if row['verified']:
                return redirect(url_for('security.registration_mfa'))
            self.source_limit('resend', 10, 3600)
            self.limit('resend-registration', 5, 3600, row['token'])
            if not self.query('UPDATE registrations SET last_sent=? WHERE token=? AND last_sent<=? AND verified=0 RETURNING token',
                              (time.time(), row['token'], time.time() - 60)).fetchone():
                self.db().rollback()
                abort(429)
            self.query("UPDATE email_outbox SET html='Code replaced.' WHERE registration=?", (row['token'],))
            _message_id, state = self.otp_mail(row)
            self.db().commit()
            if state == 'failed':
                flash('The verification email could not be sent. Check sender configuration or try again later.', 'error')
            else:
                flash('A new verification code has been sent. Check your inbox.', 'success')
            return redirect(url_for('security.verify_registration'))

        @bp.route('/register/mfa', methods=['GET', 'POST'])
        def registration_mfa():
            row = self.pending_registration()
            if not row['verified']:
                return redirect(url_for('security.verify_registration'))
            if request.method == 'POST':
                self.source_limit('mfa-register', 10, 300)
                code = re.sub(r'[\s-]', '', request.form.get('code', ''))
                if not re.fullmatch(r'\d{6}', code) or not pyotp.TOTP(row['secret']).verify(code, valid_window=0):
                    flash('Enter the current six-digit code from your authenticator app.', 'error')
                else:
                    try:
                        if self.query('SELECT 1 FROM users WHERE username=? OR lower(email)=?', (row['username'], row['email'])).fetchone():
                            abort(400)
                        if row['role'] == 'lecturer':
                            if self.query('UPDATE lecturer_invites SET used=1 WHERE token=? AND email=? AND expires>? AND used=0',
                                          (row['invite'], row['email'], time.time())).rowcount != 1:
                                abort(400)
                        cursor = self.query('INSERT INTO users(username,password,name,email,role) VALUES(?,?,?,?,?)',
                                            (row['username'], row['password'], row['name'], row['email'], row['role']))
                        user_id = cursor.lastrowid
                        self.claim_email(user_id, row['email'])
                        verified = int(self.app.config['MAIL_MODE'] in ('resend', 'smtp'))
                        self.query('INSERT INTO user_security VALUES(?,?,?,?)', (user_id, row['secret'], int(time.time() // 30), verified))
                        codes = self.recovery(user_id)
                        self.query('DELETE FROM registrations WHERE token=?', (row['token'],))
                        self.query("UPDATE email_outbox SET html='Registration completed.' WHERE registration=?", (row['token'],))
                        self.audit('registration_completed', f'user={user_id}; role={row["role"]}')
                        self.db().commit()
                    except sqlite3.IntegrityError:
                        self.db().rollback()
                        abort(400)
                    # The account now exists, but the person signs in themselves (password + authenticator).
                    session.clear()
                    return render_template('recovery_codes.html', codes=codes)
            return render_template('mfa_setup_register.html', secret=row['secret'], qr_url=url_for('security.registration_qr'), registration=True)

        @bp.get('/register/mfa/qr')
        def registration_qr():
            row = self.pending_registration()
            if not row['verified']:
                abort(403)
            return self.qr(row['secret'], row['email'])

        @bp.route('/mfa', methods=['GET', 'POST'])
        def mfa_login():
            raw = session.get('pending_mfa', '')
            challenge = self.query('SELECT * FROM mfa_challenges WHERE token=? AND expires>?',
                                   (self.digest(raw), time.time())).fetchone() if raw else None
            if not challenge:
                return redirect(url_for('login'))
            user = self.query("SELECT * FROM users WHERE id=? AND active=1 AND role IN ('student','lecturer')", (challenge['user_id'],)).fetchone()
            if not user or challenge['attempts'] >= 5:
                session.clear()
                return redirect(url_for('login'))
            if request.method == 'POST':
                self.source_limit('mfa-source', 20, 300)
                self.limit('mfa-account', 10, 300, str(user['id']))
                claim = self.query('UPDATE mfa_challenges SET attempts=attempts+1 WHERE token=? AND expires>? '
                                   'AND attempts<5 RETURNING token', (challenge['token'], time.time())).fetchone()
                if not claim:
                    self.db().rollback()
                    abort(429)
                if self.consume_code(user['id'], request.form.get('code', '')):
                    self.query('DELETE FROM mfa_challenges WHERE user_id=?', (user['id'],))
                    return self.finish_login(user)
                self.audit('mfa_failed', f'user={user["id"]}')
                self.db().commit()
                flash('The code is invalid, expired or already used. Try the next code or a recovery code.', 'error')
            return render_template('mfa_login.html')

        @bp.route('/security', methods=['GET', 'POST'])
        @self.allowed()
        def settings_page():
            user_id = g.user['id']
            if request.method == 'POST':
                self.limit('security-settings', 10, 600)
                password = request.form.get('password', '')
                if not password:
                    flash('Enter your current password.', 'error')
                elif not check_password_hash(g.user['password'], password[:1024]):
                    flash('Incorrect password. Please try again.', 'error')
                elif not self.sensitive_check(request.form.get('mfa_code', '')):
                    flash(self.code_error(request.form.get('mfa_code', '')), 'error')
                else:
                    self.query('INSERT INTO mfa_enrollments VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET '
                               'secret=excluded.secret,expires=excluded.expires', (user_id, pyotp.random_base32(), time.time() + 600))
                    self.db().commit()
                    return redirect(url_for('security.enroll_mfa'))
                self.db().commit()
            return render_template('security_settings.html', enabled=self.needs_mfa(user_id))

        @bp.route('/security/mfa', methods=['GET', 'POST'])
        @self.allowed()
        def enroll_mfa():
            row = self.query('SELECT * FROM mfa_enrollments WHERE user_id=? AND expires>?', (g.user['id'], time.time())).fetchone()
            if not row:
                return redirect(url_for('security.settings_page'))
            if request.method == 'POST':
                self.limit('mfa-enroll', 10, 300)
                value = re.sub(r'[\s-]', '', request.form.get('code', ''))
                if re.fullmatch(r'\d{6}', value) and pyotp.TOTP(row['secret']).verify(value, valid_window=0):
                    self.query('INSERT INTO user_security(user_id,totp_secret,last_counter) VALUES(?,?,?) '
                               'ON CONFLICT(user_id) DO UPDATE SET totp_secret=excluded.totp_secret,last_counter=excluded.last_counter',
                               (g.user['id'], row['secret'], int(time.time() // 30)))
                    codes = self.recovery(g.user['id'])
                    self.query('DELETE FROM mfa_enrollments WHERE user_id=?', (g.user['id'],))
                    self.query('DELETE FROM auth_sessions WHERE user_id=?', (g.user['id'],))
                    self.audit('mfa_enabled')
                    self.notify_profile(g.user, ['Authenticator app set up. You were signed out on all devices.'])
                    self.db().commit()
                    session.clear()
                    g.user = None
                    return render_template('recovery_codes_auth.html', codes=codes)
                flash('Enter the current six-digit code from your authenticator app.', 'error')
            return render_template('mfa_setup.html', secret=row['secret'], qr_url=url_for('security.enrollment_qr'), registration=False)

        @bp.get('/security/mfa/qr')
        @self.allowed()
        def enrollment_qr():
            row = self.query('SELECT * FROM mfa_enrollments WHERE user_id=? AND expires>?', (g.user['id'], time.time())).fetchone()
            if not row:
                abort(404)
            return self.qr(row['secret'], g.user['email'])

        @bp.route('/messages', methods=['GET', 'POST'])
        @self.allowed()
        def messages():
            contacts = self.contacts()
            if request.method == 'POST':
                self.limit('messages', 10, 300)
                self.source_limit('messages-source', 30, 300)
                recipient = request.form.get('recipient', '')
                body = request.form.get('body', '').strip()
                if recipient not in {str(row['id']) for row in contacts}:
                    abort(403)
                if not 1 <= len(body) <= 2000 or not safe_message(body):
                    flash('Use 1-2,000 characters. Links must be valid HTTP or HTTPS URLs; other URL schemes are not allowed.', 'error')
                else:
                    self.query('INSERT INTO messages(sender_id,recipient_id,body) VALUES(?,?,?)', (g.user['id'], int(recipient), body))
                    self.audit('message_sent', f'recipient={recipient}')
                    self.db().commit()
                    flash('Message sent.', 'success')
                return redirect(request.path)
            rows = self.query('SELECT m.*,s.name sender,r.name recipient FROM messages m JOIN users s ON s.id=m.sender_id '
                              'JOIN users r ON r.id=m.recipient_id WHERE m.sender_id=? OR m.recipient_id=? '
                              'ORDER BY m.id DESC', (g.user['id'], g.user['id'])).fetchall()
            me = g.user['id']

            def other_id(m):
                return m['recipient_id'] if m['sender_id'] == me else m['sender_id']

            def other_name(m):
                return m['recipient'] if m['sender_id'] == me else m['sender']

            # People you have messaged with, for the filter menu (only ever your own conversations).
            people = sorted({other_id(m): other_name(m) for m in rows}.items(), key=lambda item: item[1].lower())
            box = request.args.get('box', 'all')
            box = box if box in ('all', 'received', 'sent') else 'all'
            q = request.args.get('q', '').strip()[:100]
            known = {pid for pid, _ in people}
            person = [int(v) for v in dict.fromkeys(request.args.getlist('person')) if v.isdigit() and int(v) in known]
            base = [m for m in rows
                    if (not q or q.lower() in (m['body'] + ' ' + other_name(m)).lower())
                    and (not person or other_id(m) in person)]
            counts = {'all': len(base),
                      'received': sum(m['recipient_id'] == me for m in base),
                      'sent': sum(m['sender_id'] == me for m in base)}
            shown = [m for m in base if box == 'all' or (box == 'sent') == (m['sender_id'] == me)]
            tabs = [('all', 'All', counts['all']), ('received', 'Received', counts['received']), ('sent', 'Sent', counts['sent'])]
            return render_template('messages.html', contacts=contacts, messages=shown, total=len(rows),
                                   tabs=tabs, box=box, q=q, person=person, people=people)

    def qr(self, secret, email):
        value = pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name='Campus')
        image = qrcode.make(value, image_factory=qrcode.image.svg.SvgPathImage, box_size=5, border=4)
        output = io.BytesIO()
        image.save(output)
        return Response(output.getvalue(), mimetype='image/svg+xml')

    def contacts(self):
        if g.user['role'] == 'student':
            return self.query("SELECT DISTINCT u.id,u.name,u.role FROM users u JOIN courses c ON c.lecturer_id=u.id "
                              "JOIN enrollments e ON e.course_id=c.id WHERE e.student_id=? AND u.active=1 AND u.role='lecturer' ORDER BY u.name",
                              (g.user['id'],)).fetchall()
        return self.query("SELECT DISTINCT u.id,u.name,u.role FROM users u JOIN enrollments e ON e.student_id=u.id "
                          "JOIN courses c ON c.id=e.course_id WHERE c.lecturer_id=? AND u.active=1 AND u.role='student' ORDER BY u.name",
                          (g.user['id'],)).fetchall()
