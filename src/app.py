"""Local teaching portal. Run `python src/app.py init-demo`, then `python src/app.py`."""
import functools
import hashlib
import hmac
import logging
import os
from urllib.parse import urlsplit
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import time
from datetime import date, datetime, timedelta, timezone

from dotenv import dotenv_values
from markupsafe import Markup, escape
from flask import Flask, abort, flash, g, redirect, render_template, request, send_file, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from integrations import ScanRejected, make_docx, make_pdf, scan_upload, safe_message, valid_submission
from security import SecurityFeatures


PROJECT_ROOT = Path(__file__).resolve().parent.parent


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
 password TEXT NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL, role TEXT NOT NULL
 CHECK(role IN ('student','lecturer')), active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS courses(id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL,
 title TEXT NOT NULL, lecturer_id INTEGER NOT NULL REFERENCES users(id));
CREATE TABLE IF NOT EXISTS enrollments(student_id INTEGER REFERENCES users(id),
 course_id INTEGER REFERENCES courses(id), PRIMARY KEY(student_id,course_id));
CREATE TABLE IF NOT EXISTS assignments(id INTEGER PRIMARY KEY, course_id INTEGER REFERENCES courses(id),
 title TEXT NOT NULL, description TEXT NOT NULL, due TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS submissions(id INTEGER PRIMARY KEY, assignment_id INTEGER REFERENCES assignments(id),
 student_id INTEGER REFERENCES users(id), filename TEXT NOT NULL, storage TEXT NOT NULL,
 submitted TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, grade INTEGER CHECK(grade BETWEEN 0 AND 100),
 feedback TEXT NOT NULL DEFAULT '', UNIQUE(assignment_id,student_id));
CREATE TABLE IF NOT EXISTS auth_sessions(token TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id), expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS attempts(bucket TEXT PRIMARY KEY, failures INTEGER NOT NULL, until REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor_id INTEGER, action TEXT NOT NULL,
 detail TEXT NOT NULL, created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
"""


def use_colour():
    """ANSI colours for an interactive terminal; NO_COLOR or redirected output turns them off."""
    if os.environ.get('NO_COLOR') or not sys.stdout.isatty():
        return False
    if os.name == 'nt':
        os.system('')  # switches on ANSI escape handling in the Windows console
    return True


COLOUR = {'dim': '[2m', 'bold': '[1m', 'green': '[32m', 'yellow': '[33m',
          'red': '[31m', 'cyan': '[36m', 'title': '[1;96m', 'reset': '[0m'}


def paint(text, *styles, enabled=True):
    if not enabled or not styles:
        return text
    return ''.join(COLOUR[s] for s in styles) + text + COLOUR['reset']


def status_colour(code):
    return 'green' if code < 300 else 'cyan' if code < 400 else 'yellow' if code < 500 else 'red'


def log_requests(application, colour=False):
    """Log response status and path without credentials, cookies or query strings."""
    logger = logging.getLogger('portal.access')

    def middleware(environ, start_response):
        def logged_response(status, headers, exc_info=None):
            write = start_response(status, headers, exc_info)
            path = environ.get('PATH_INFO', '/')
            code = int(status.split(' ', 1)[0])
            if not (path.startswith('/static/') and code < 400):
                # The path never includes the query string, so tokens or search terms are not logged.
                logger.info('%s  %s  %-6s %s',
                            paint(time.strftime('%H:%M:%S'), 'dim', enabled=colour),
                            paint(str(code), 'bold', status_colour(code), enabled=colour),
                            environ.get('REQUEST_METHOD', '-'),
                            ascii(path)[1:-1])
            return write

        return application(environ, logged_response)

    return middleware


def public_base_url(configured=''):
    """Absolute base for links in email. Fixed by configuration so a forged Host header cannot change it."""
    if not configured:
        scheme = 'https' if os.environ.get('PORTAL_HTTPS') == '1' else 'http'
        configured = f"{scheme}://{os.environ.get('PORTAL_HOST', '127.0.0.1').replace('0.0.0.0', '127.0.0.1')}:{os.environ.get('PORTAL_PORT', '5050')}"
    parts = urlsplit(configured.strip())
    if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password             or parts.query or parts.fragment or parts.path not in ('', '/'):
        raise RuntimeError('PORTAL_PUBLIC_URL must look like https://portal.example.edu')
    return f'{parts.scheme}://{parts.netloc}'


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True,
                instance_path=str(PROJECT_ROOT / 'data'))
    local_settings = dotenv_values(PROJECT_ROOT / '.env')

    def setting(name, default=''):
        return os.environ.get(name, local_settings.get(name) or default)

    app.config.update(MAX_CONTENT_LENGTH=5 * 1024 * 1024 + 64 * 1024,
                      TEMPLATES_AUTO_RELOAD=os.environ.get('PORTAL_RELOAD') == '1',
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
                      SESSION_COOKIE_SECURE=os.environ.get('PORTAL_HTTPS') == '1',
                      PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
                      MAIL_MODE=setting('PORTAL_MAIL_MODE', 'resend'),
                      MAIL_FROM=setting('PORTAL_MAIL_FROM', 'Campus <onboarding@resend.dev>'),
                      RESEND_API_KEY=setting('RESEND_API_KEY'),
                      SMTP_HOST=setting('SMTP_HOST', 'smtp.gmail.com'),
                      SMTP_PORT=setting('SMTP_PORT', '587'),
                      SMTP_USER=setting('SMTP_USER'),
                      SMTP_PASSWORD=setting('SMTP_PASSWORD').replace(' ', ''),
                      CLAMAV_HOST=setting('CLAMAV_HOST', '127.0.0.1'),
                      CLAMAV_PORT=int(setting('CLAMAV_PORT', '3310')),
                      DATABASE=str(Path(app.instance_path) / 'portal.db'),
                      UPLOADS=str(Path(app.instance_path) / 'uploads'),
                      PUBLIC_URL=public_base_url(setting('PORTAL_PUBLIC_URL')))
    if test_config:
        app.config.update(test_config)
    Path(app.instance_path).mkdir(exist_ok=True)
    secret_path = Path(app.instance_path) / 'secret.key'
    if not app.config.get('SECRET_KEY'):
        try:
            with secret_path.open('xb') as f:
                f.write(secrets.token_bytes(32))
        except FileExistsError:
            pass
        app.config['SECRET_KEY'] = os.environ.get('PORTAL_SECRET') or secret_path.read_bytes()
    Path(app.config['UPLOADS']).mkdir(parents=True, exist_ok=True)

    def db():
        if 'db' not in g:
            g.db = sqlite3.connect(app.config['DATABASE'])
            g.db.row_factory = sqlite3.Row
            g.db.execute('PRAGMA foreign_keys=ON')
        return g.db

    @app.teardown_appcontext
    def close_db(_error):
        if 'db' in g:
            g.db.close()

    def query(sql, args=()):
        return db().execute(sql, args)

    def audit(action, detail=''):
        query('INSERT INTO audit(actor_id,action,detail) VALUES(?,?,?)',
              (g.user['id'] if g.get('user') else None, action, detail))

    def csrf():
        if 'csrf' not in session:
            session['csrf'] = secrets.token_hex(32)
        return session['csrf']

    class FormHelpers:
        """Template helpers: {{ portal.csrf_token }} renders the hidden CSRF field checked in authenticate()."""
        @property
        def csrf_token(self):
            return Markup('<input type="hidden" name="csrf" value="%s">') % escape(csrf())

    app.jinja_env.globals['csrf'] = csrf
    app.jinja_env.globals['portal'] = FormHelpers()

    def allowed(*roles):
        def wrap(view):
            @functools.wraps(view)
            def secured(*args, **kwargs):
                if not g.user:
                    return redirect(url_for('login'))
                if roles and g.user['role'] not in roles:
                    abort(403)
                return view(*args, **kwargs)
            return secured
        return wrap

    @app.before_request
    def authenticate():
        g.user = None
        token = session.get('token', '')
        if token:
            g.user = query('SELECT u.* FROM auth_sessions s JOIN users u ON u.id=s.user_id '
                           "WHERE s.token=? AND s.expires>? AND u.active=1 AND u.role IN ('student','lecturer')",
                           (hashlib.sha256(token.encode()).hexdigest(), time.time())).fetchone()
            if not g.user:
                session.clear()
        if request.method == 'POST':
            expected = session.get('csrf', '')
            if not expected or not hmac.compare_digest(expected.encode(), request.form.get('csrf', '').encode()):
                abort(400, 'Your form expired. Refresh the page and try again.')

    @app.after_request
    def headers(response):
        response.headers.update({
            'Content-Security-Policy': "default-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
            'Referrer-Policy': 'same-origin', 'Cache-Control': 'no-store',
            'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'})
        if app.config['SESSION_COOKIE_SECURE']:
            response.headers['Strict-Transport-Security'] = 'max-age=31536000'
        return response

    def finish_login(user):
        session.clear()
        session.permanent = True
        now = time.time()
        token = secrets.token_urlsafe(32)
        session['token'] = token
        query('DELETE FROM auth_sessions WHERE expires<=?', (now,))
        query('INSERT INTO auth_sessions VALUES(?,?,?)',
              (hashlib.sha256(token.encode()).hexdigest(), user['id'], now + 1800))
        query('DELETE FROM attempts WHERE bucket=?', (f'account:{user["id"]}',))
        g.user = user
        audit('login_success')
        db().commit()
        return redirect(url_for('dashboard'))

    features = SecurityFeatures(app, db, audit, allowed, finish_login)
    app.extensions['portal_security'] = features

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if g.user:
            return redirect(url_for('dashboard'))
        if request.method == 'POST':
            # Accepts a username or an email. Usernames cannot contain '@', so the two never collide.
            identifier = request.form.get('username', '').strip().lower()[:160]
            password = request.form.get('password', '')
            if '@' in identifier:
                user = query('SELECT * FROM users WHERE lower(email)=?', (identifier,)).fetchone()
            else:
                user = query('SELECT * FROM users WHERE username=?', (identifier,)).fetchone()
            # Failures count per account (so username and email share one limit) and per source IP.
            account_bucket = f'account:{user["id"]}' if user else 'user:' + identifier
            buckets = [account_bucket, 'ip:' + (request.remote_addr or 'unknown')]
            now = time.time()
            locked = any(query('SELECT 1 FROM attempts WHERE bucket=? AND failures>=5 AND until>?',
                               (b, now)).fetchone() for b in buckets)
            valid = check_password_hash(user['password'] if user else app.config['DUMMY_HASH'], password[:1024])
            if (locked or not user or not user['active'] or user['role'] not in ('student', 'lecturer')
                    or not valid or len(password) > 1024):
                for b in buckets:
                    query('INSERT INTO attempts VALUES(?,1,?) ON CONFLICT(bucket) DO UPDATE SET '
                          'failures=CASE WHEN until<=? THEN 1 ELSE failures+1 END, '
                          'until=CASE WHEN until<=? THEN excluded.until ELSE until END',
                          (b, now + 300, now, now))
                audit('login_failed', 'Login rejected')
                db().commit()
                flash('Sign-in unsuccessful. Check your credentials. After 5 failed attempts, wait 5 minutes.', 'error')
                return render_template('login.html'), 401
            if features.needs_mfa(user['id']):
                return features.begin_mfa(user)
            return finish_login(user)
        return render_template('login.html')

    @app.post('/logout')
    @allowed()
    def logout():
        query('DELETE FROM auth_sessions WHERE token=?',
              (hashlib.sha256(session['token'].encode()).hexdigest(),))
        audit('logout')
        db().commit()
        session.clear()
        return redirect(url_for('login'))

    def courses_for_user():
        if g.user['role'] == 'student':
            return query('SELECT c.*, u.name lecturer FROM courses c JOIN enrollments e ON c.id=e.course_id '
                         'JOIN users u ON u.id=c.lecturer_id WHERE e.student_id=?', (g.user['id'],)).fetchall()
        return query('SELECT c.*,u.name lecturer FROM courses c JOIN users u ON u.id=c.lecturer_id '
                     'WHERE c.lecturer_id=?', (g.user['id'],)).fetchall()

    def assignment_access(assignment_id):
        row = query('SELECT a.*,c.title course,c.code,c.lecturer_id FROM assignments a '
                    'JOIN courses c ON c.id=a.course_id WHERE a.id=?', (assignment_id,)).fetchone()
        if not row:
            abort(404)
        role = g.user['role']
        if role == 'student':
            if not query('SELECT 1 FROM enrollments WHERE course_id=? AND student_id=?',
                         (row['course_id'], g.user['id'])).fetchone():
                abort(404)
        elif role != 'lecturer' or row['lecturer_id'] != g.user['id']:
            abort(403)
        return row

    @app.get('/')
    @allowed()
    def dashboard():
        courses = courses_for_user()
        ids = [c['id'] for c in courses]
        marks = ','.join('?' for _ in ids)
        today = time.strftime('%Y-%m-%d')
        student = g.user['role'] == 'student'
        submissions = query('SELECT s.*,a.title,u.name student,c.code FROM submissions s '
                            'JOIN assignments a ON a.id=s.assignment_id JOIN courses c ON c.id=a.course_id '
                            'JOIN users u ON u.id=s.student_id WHERE ' +
                            ('s.student_id=?' if student else 'c.lecturer_id=?') +
                            ' ORDER BY s.submitted DESC', (g.user['id'],)).fetchall()
        upcoming, stats = [], []
        if ids and student:
            # Upcoming = due today or later and not yet submitted by this student.
            upcoming = query('SELECT a.*,c.code FROM assignments a JOIN courses c ON c.id=a.course_id '
                             f'WHERE c.id IN ({marks}) AND a.due>=? AND NOT EXISTS (SELECT 1 FROM submissions s '
                             'WHERE s.assignment_id=a.id AND s.student_id=?) ORDER BY a.due',
                             (*ids, today, g.user['id'])).fetchall()
        elif ids:
            upcoming = query('SELECT a.*,c.code,(SELECT count(*) FROM submissions s WHERE s.assignment_id=a.id) submitted,'
                             '(SELECT count(*) FROM enrollments e WHERE e.course_id=a.course_id) enrolled '
                             f'FROM assignments a JOIN courses c ON c.id=a.course_id WHERE c.id IN ({marks}) AND a.due>=? '
                             'ORDER BY a.due', (*ids, today)).fetchall()
        if student:
            stats = [('Courses', len(courses), 'book', url_for('courses')),
                     ('Due soon', len(upcoming), 'clock', '#upcoming'),
                     ('Awaiting review', sum(s['grade'] is None for s in submissions), 'file', '#recent')]
        else:
            enrolled = query(f'SELECT count(DISTINCT student_id) FROM enrollments WHERE course_id IN ({marks})',
                             ids).fetchone()[0] if ids else 0
            stats = [('Students', enrolled, 'users', url_for('courses')),
                     ('To review', sum(s['grade'] is None for s in submissions), 'file', url_for('courses')),
                     ('Due soon', len(upcoming), 'clock', '#upcoming')]
        days = {a['id']: (time.mktime(time.strptime(a['due'], '%Y-%m-%d')) - time.mktime(time.strptime(today, '%Y-%m-%d'))) // 86400
                for a in upcoming}
        return render_template('dashboard.html', submissions=submissions[:3], upcoming=upcoming,
                               to_review=sum(s['grade'] is None for s in submissions),
                               days=days, stats=stats)

    @app.route('/assignments/<int:assignment_id>', methods=['GET', 'POST'])
    @allowed('student', 'lecturer')
    def assignment(assignment_id):
        item = assignment_access(assignment_id)
        if request.method == 'POST':
            if g.user['role'] != 'student':
                abort(403)
            previous = query('SELECT * FROM submissions WHERE assignment_id=? AND student_id=?',
                             (assignment_id, g.user['id'])).fetchone()
            if previous and previous['grade'] is not None:
                flash('This submission has been graded and can no longer be replaced.', 'error')
                return redirect(request.path)
            file = request.files.get('file')
            name = secure_filename(file.filename or '') if file else ''
            data = file.read(5 * 1024 * 1024 + 1) if file else b''
            # PDF or Word (.docx) only; contents must match the extension (see integrations.valid_submission).
            if not valid_submission(name, data):
                flash('Choose a PDF or Word (.docx) file up to 5 MB. The contents must match the file type.', 'error')
                return redirect(request.path)
            if previous:
                # A small cooldown limits repeated upload writes.
                recent = query("SELECT 1 FROM submissions WHERE id=? AND submitted>datetime('now','-10 seconds')",
                               (previous['id'],)).fetchone()
                if recent:
                    flash('Please wait 10 seconds before replacing your submission.', 'error')
                    return redirect(request.path)
            try:
                scan_upload(data, app.config)
            except ScanRejected as error:
                audit('upload_scan_rejected', f'assignment={assignment_id}')
                db().commit()
                flash(str(error), 'error')
                return redirect(request.path)
            audit('upload_scan_passed', f'assignment={assignment_id}')
            storage = save_upload(name, data)
            path = Path(app.config['UPLOADS']) / storage
            try:
                query('INSERT INTO submissions(assignment_id,student_id,filename,storage) VALUES(?,?,?,?) '
                      'ON CONFLICT(assignment_id,student_id) DO UPDATE SET filename=excluded.filename, '
                      'storage=excluded.storage,submitted=CURRENT_TIMESTAMP',
                      (assignment_id, g.user['id'], name[:180], storage))
                audit('assignment_submitted', f'assignment={assignment_id}')
                db().commit()
            except Exception:
                path.unlink(missing_ok=True)
                raise
            if previous:
                delete_stored(previous['storage'])
            flash('Assignment submitted successfully.', 'success')
            return redirect(request.path)
        rows = query('SELECT s.*,u.name student FROM submissions s JOIN users u ON u.id=s.student_id '
                     'WHERE s.assignment_id=?' + (' AND s.student_id=?' if g.user['role'] == 'student' else ''),
                     (assignment_id, g.user['id']) if g.user['role'] == 'student' else (assignment_id,)).fetchall()
        return render_template('assignment.html', item=item, submissions=rows, info=submission_info(item, rows))

    def save_upload(filename, data):
        """Save directly as the cleaned uploaded name; if taken, use 'name (2).pdf' etc. Never overwrites."""
        safe = secure_filename(filename) or 'submission.pdf'
        stem, dot, ext = safe.rpartition('.')
        folder = Path(app.config['UPLOADS'])
        for n in range(1, 1000):
            candidate = safe if n == 1 else f'{stem} ({n}).{ext}'
            try:
                with open(folder / candidate, 'xb') as handle:   # 'x' fails instead of replacing an existing file
                    handle.write(data)
                return candidate
            except FileExistsError:
                continue
        raise RuntimeError('Could not find a free file name')

    def delete_stored(storage):
        (Path(app.config['UPLOADS']) / storage).unlink(missing_ok=True)

    def friendly_span(seconds):
        seconds = abs(int(seconds))
        days, hours, minutes = seconds // 86400, seconds % 86400 // 3600, seconds % 3600 // 60
        parts = [f'{days} day{"s" * (days != 1)}'] if days else []
        if hours:
            parts.append(f'{hours} hour{"s" * (hours != 1)}')
        if not days and minutes:
            parts.append(f'{minutes} minute{"s" * (minutes != 1)}')
        return ' '.join(parts) or 'less than a minute'

    def long_date(value, with_time=False):
        text = f'{value:%A}, {value.day} {value:%B %Y}'
        if with_time:
            text += ', ' + f'{value:%I:%M %p}'.lstrip('0')
        return text

    def submission_info(item, rows):
        """Rows for the student's 'Submission status' table. Due dates end at 23:59 UTC."""
        due = datetime.strptime(item['due'], '%Y-%m-%d').replace(hour=23, minute=59)
        info = {'due': long_date(due, True)}
        if g.user['role'] != 'student':
            return info
        sub = rows[0] if rows else None
        if sub:
            submitted = datetime.strptime(sub['submitted'][:19], '%Y-%m-%d %H:%M:%S')
            gap = (due - submitted).total_seconds()
            info['timing'] = ((f'Submitted {friendly_span(gap)} early', 'good') if gap >= 0
                              else (f'Submitted {friendly_span(gap)} late', 'bad'))
            info['modified'] = long_date(submitted, True)
            path = Path(app.config['UPLOADS']) / sub['storage']
            size = path.stat().st_size if path.is_file() else 0
            kind = 'Word document' if sub['filename'].lower().endswith('.docx') else 'PDF'
            info['file'] = f'{kind} \u00b7 {max(1, round(size / 1024))} KB' if size else kind
        else:
            gap = (due - datetime.now(timezone.utc).replace(tzinfo=None)).total_seconds()
            info['timing'] = ((f'{friendly_span(gap)} remaining', 'neutral') if gap >= 0
                              else (f'Overdue by {friendly_span(gap)}', 'bad'))
        return info

    @app.post('/submissions/<int:submission_id>/remove')
    @allowed('student')
    def remove_submission(submission_id):
        # Students may remove only their own submission, and only before it is graded.
        row = query('SELECT * FROM submissions WHERE id=? AND student_id=?', (submission_id, g.user['id'])).fetchone()
        if not row:
            abort(404)
        assignment_access(row['assignment_id'])
        if row['grade'] is not None:
            flash('Graded submissions cannot be removed.', 'error')
            return redirect(url_for('assignment', assignment_id=row['assignment_id']))
        query('DELETE FROM submissions WHERE id=?', (submission_id,))
        audit('submission_removed', f'assignment={row["assignment_id"]}')
        db().commit()
        delete_stored(row['storage'])
        flash('Your submission was removed.', 'success')
        return redirect(url_for('assignment', assignment_id=row['assignment_id']))

    def assignment_fields(current_due=None):
        """Validated (title, description, due) from a lecturer's form, or None with an error flashed.
        The due date must be today or later; when editing, keeping the existing date is also allowed."""
        title = request.form.get('title', '').strip()
        description = request.form.get('description', '').strip()
        due = request.form.get('due', '').strip()
        try:
            date.fromisoformat(due)
            valid_due = bool(re.fullmatch(r'\d{4}-\d{2}-\d{2}', due))
        except ValueError:
            valid_due = False
        if not 3 <= len(title) <= 150 or not 1 <= len(description) <= 2000 or not valid_due:
            flash('Enter a title of 3-150 characters, a brief of up to 2,000 characters and a valid due date.', 'error')
            return None
        if due < date.today().isoformat() and due != current_due:
            flash('Choose a due date of today or later.', 'error')
            return None
        return title, description, due

    @app.context_processor
    def today_value():
        return {'today_iso': date.today().isoformat()}

    @app.post('/assignments/<int:assignment_id>/edit')
    @allowed('lecturer')
    def edit_assignment(assignment_id):
        item = assignment_access(assignment_id)   # 403 unless this lecturer teaches the course
        fields = assignment_fields(current_due=item['due'])
        if fields:
            if fields == (item['title'], item['description'], item['due']):
                flash('No changes to save.', 'info')
            else:
                query('UPDATE assignments SET title=?,description=?,due=? WHERE id=?', (*fields, assignment_id))
                audit('assignment_updated', f'assignment={assignment_id}')
                db().commit()
                flash('Assignment updated.', 'success')
        return redirect(url_for('assignment', assignment_id=assignment_id))

    @app.post('/courses/<int:course_id>/assignments')
    @allowed('lecturer')
    def add_assignment(course_id):
        course_access(course_id)   # 403 unless this lecturer teaches the course
        fields = assignment_fields()
        if not fields:
            return redirect(url_for('course', course_id=course_id))
        cursor = query('INSERT INTO assignments(course_id,title,description,due) VALUES(?,?,?,?)', (course_id, *fields))
        audit('assignment_created', f'assignment={cursor.lastrowid}; course={course_id}')
        db().commit()
        flash('Assignment added.', 'success')
        return redirect(url_for('assignment', assignment_id=cursor.lastrowid))

    @app.get('/submissions/<int:submission_id>/download')
    @allowed('student', 'lecturer')
    def download(submission_id):
        row = query('SELECT * FROM submissions WHERE id=?', (submission_id,)).fetchone()
        if not row:
            abort(404)
        assignment_access(row['assignment_id'])
        if g.user['role'] == 'student' and row['student_id'] != g.user['id']:
            abort(404)
        audit('submission_downloaded', f'submission={submission_id}')
        db().commit()
        return send_file(Path(app.config['UPLOADS']) / row['storage'], as_attachment=True,
                         download_name=row['filename'], mimetype='application/octet-stream')

    @app.post('/submissions/<int:submission_id>/grade')
    @allowed('lecturer')
    def grade(submission_id):
        row = query('SELECT * FROM submissions WHERE id=?', (submission_id,)).fetchone()
        if not row:
            abort(404)
        assignment_access(row['assignment_id'])
        features.limit('grading', 20, 300)
        features.source_limit('grading-source', 60, 300)
        value = request.form.get('grade', '')
        feedback = request.form.get('feedback', '').strip()
        if value == ('' if row['grade'] is None else str(row['grade'])) and feedback == (row['feedback'] or '').strip():
            flash('No changes to save.', 'info')
        elif not value.isdigit() or not 0 <= int(value) <= 100 or len(feedback) > 2000 or not safe_message(feedback):
            flash('Enter a whole-number grade from 0 to 100, feedback within 2,000 characters and only valid HTTP/HTTPS links.', 'error')
        else:
            query('UPDATE submissions SET grade=?,feedback=? WHERE id=?', (int(value), feedback, submission_id))
            audit('grade_updated', f'submission={submission_id}')
            db().commit()
            flash('Grade and feedback saved.', 'success')
        return redirect(url_for('assignment', assignment_id=row['assignment_id']))

    def course_access(course_id):
        """Same rules as assignments: students need an enrollment, lecturers must teach the course."""
        course = query('SELECT c.*,u.name lecturer FROM courses c JOIN users u ON u.id=c.lecturer_id WHERE c.id=?',
                       (course_id,)).fetchone()
        if not course:
            abort(404)
        if g.user['role'] == 'student':
            if not query('SELECT 1 FROM enrollments WHERE course_id=? AND student_id=?', (course_id, g.user['id'])).fetchone():
                abort(404)
        elif g.user['role'] != 'lecturer' or course['lecturer_id'] != g.user['id']:
            abort(403)
        return course

    def course_summary(course):
        """Counts shown on course cards and the course page header."""
        cid = course['id']
        assignments = query('SELECT count(*) FROM assignments WHERE course_id=?', (cid,)).fetchone()[0]
        if g.user['role'] == 'student':
            row = query('SELECT count(*) submitted, count(s.grade) graded, avg(s.grade) average FROM submissions s '
                        'JOIN assignments a ON a.id=s.assignment_id WHERE a.course_id=? AND s.student_id=?',
                        (cid, g.user['id'])).fetchone()
            return {'assignments': assignments, 'submitted': row['submitted'], 'graded': row['graded'],
                    'average': round(row['average']) if row['average'] is not None else None}
        students = query('SELECT count(*) FROM enrollments WHERE course_id=?', (cid,)).fetchone()[0]
        to_review = query('SELECT count(*) FROM submissions s JOIN assignments a ON a.id=s.assignment_id '
                          'WHERE a.course_id=? AND s.grade IS NULL', (cid,)).fetchone()[0]
        return {'assignments': assignments, 'students': students, 'to_review': to_review}

    @app.get('/courses')
    @allowed('student', 'lecturer')
    def courses():
        items = [(course, course_summary(course)) for course in courses_for_user()]
        return render_template('courses.html', items=items)

    # Tabs, search and due-date filters for a course's assignment list.
    STUDENT_TABS = [('all', 'All'), ('graded', 'Graded'), ('awaiting', 'Awaiting review'), ('missing', 'Not submitted')]
    LECTURER_TABS = [('all', 'All'), ('review', 'To review'), ('graded', 'All graded'), ('none', 'No submissions')]
    DUE_FILTERS = [('past', 'Past due'), ('soon', 'Due within 30 days'), ('later', 'Due later')]

    @app.get('/courses/<int:course_id>')
    @allowed('student', 'lecturer')
    def course(course_id):
        item = course_access(course_id)
        student = g.user['role'] == 'student'
        if student:
            rows = query('SELECT a.*, s.id submission_id, s.submitted, s.grade, s.feedback FROM assignments a '
                         'LEFT JOIN submissions s ON s.assignment_id=a.id AND s.student_id=? '
                         'WHERE a.course_id=? ORDER BY a.due, a.id', (g.user['id'], course_id)).fetchall()
        else:
            rows = query('SELECT a.*, count(s.id) submitted, count(s.grade) graded FROM assignments a '
                         'LEFT JOIN submissions s ON s.assignment_id=a.id WHERE a.course_id=? '
                         'GROUP BY a.id ORDER BY a.due, a.id', (course_id,)).fetchall()

        today = date.today()
        soon = (today + timedelta(days=30)).isoformat()

        def status_of(a):
            if student:
                return 'graded' if a['grade'] is not None else ('awaiting' if a['submission_id'] else 'missing')
            return 'review' if a['submitted'] > a['graded'] else ('graded' if a['submitted'] else 'none')

        def due_of(a):
            return 'past' if a['due'] < today.isoformat() else ('soon' if a['due'] <= soon else 'later')

        tabs_def = STUDENT_TABS if student else LECTURER_TABS
        status = request.args.get('status', 'all')
        status = status if status in dict(tabs_def) else 'all'
        q = request.args.get('q', '').strip()[:100]
        due = [d for d in dict.fromkeys(request.args.getlist('due')) if d in dict(DUE_FILTERS)]

        # Search and due filters apply first; tab counts reflect them.
        base = [a for a in rows
                if (not q or q.lower() in (a['title'] + ' ' + a['description']).lower())
                and (not due or due_of(a) in due)]
        counts = {key: (len(base) if key == 'all' else sum(status_of(a) == key for a in base)) for key, _ in tabs_def}
        shown = [a for a in base if status == 'all' or status_of(a) == status]

        per_page = 10
        total = len(shown)
        pages = max(1, -(-total // per_page))
        page = min(max(request.args.get('page', 1, type=int), 1), pages)
        page_rows = shown[(page - 1) * per_page: page * per_page]
        return render_template('course.html', course=item, rows=page_rows, summary=course_summary(item),
                               today=today.isoformat(), all_count=len(rows),
                               tabs=[(key, label, counts[key]) for key, label in tabs_def],
                               status=status, q=q, due=due, due_filters=DUE_FILTERS,
                               paging={'page': page, 'pages': pages, 'total': total, 'per_page': per_page})

    @app.get('/grades')
    @allowed('student')
    def grades():
        rows = query('SELECT s.*,a.title,c.code FROM submissions s JOIN assignments a ON a.id=s.assignment_id '
                     'JOIN courses c ON c.id=a.course_id WHERE s.student_id=? ORDER BY c.code', (g.user['id'],)).fetchall()
        return render_template('grades.html', rows=rows)

    @app.route('/profile', methods=['GET', 'POST'])
    @allowed()
    def profile():
        if request.method == 'POST':
            features.limit('profile-update', 5, 600)
            features.source_limit('profile-source', 20, 600)
            name = request.form.get('name', '').strip()
            email = request.form.get('email', '').strip().lower()
            password = request.form.get('password', '')
            new_password = request.form.get('new_password', '')
            if name == g.user['name'] and email == g.user['email'].lower() and not new_password:
                flash('No changes to save.', 'info')
                return redirect(request.path)
            if not password:
                flash('Enter your current password to save these changes.', 'error')
            elif not check_password_hash(g.user['password'], password[:1024]):
                flash('Incorrect password. Please try again.', 'error')
            elif not 2 <= len(name) <= 80 or len(email) > 160 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email):
                flash('Enter a name of 2-80 characters and a valid email address.', 'error')
            elif query('SELECT 1 FROM users WHERE lower(email)=? AND id<>?', (email, g.user['id'])).fetchone():
                flash('That email address is unavailable.', 'error')
            elif new_password and not 12 <= len(new_password) <= 128:
                flash('Your new password must contain 12-128 characters.', 'error')
            elif new_password and new_password != request.form.get('confirm_new_password', ''):
                flash('The new passwords do not match.', 'error')
            elif not features.sensitive_check(request.form.get('mfa_code', '')):
                flash('Enter a fresh authenticator code or an unused recovery code.', 'error')
            else:
                changed = []
                if name != g.user['name']:
                    changed.append('Name updated')
                if email != g.user['email'].lower():
                    changed.append('Email address updated')
                    query('INSERT INTO user_security(user_id,email_verified) VALUES(?,0) '
                          'ON CONFLICT(user_id) DO UPDATE SET email_verified=0', (g.user['id'],))
                try:
                    features.claim_email(g.user['id'], email)
                except sqlite3.IntegrityError:
                    db().rollback()
                    flash('That email address is unavailable.', 'error')
                    return redirect(request.path)
                query('UPDATE users SET name=?,email=? WHERE id=?', (name, email, g.user['id']))
                if new_password:
                    query('UPDATE users SET password=? WHERE id=?', (generate_password_hash(new_password), g.user['id']))
                    query('DELETE FROM auth_sessions WHERE user_id=?', (g.user['id'],))
                    changed.append('Password changed. You were signed out on all devices.')
                audit('profile_updated', 'Password changed' if new_password else 'Contact details changed')
                notified = features.notify_profile(g.user, changed, new_email=email) if changed else True
                db().commit()
                if new_password:
                    session.clear()
                flash('Profile saved.' + (' Sign in with your new password.' if new_password else ''), 'success')
                if not notified:
                    flash('The notification email could not be delivered. Your profile changes were saved.', 'error')
                if new_password:
                    return redirect(url_for('login'))
                return redirect(request.path)
            db().commit()
        return render_template('profile.html', mfa_enabled=features.needs_mfa(g.user['id']))

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    @app.errorhandler(429)
    @app.errorhandler(500)
    def error(err):
        messages = {400: 'Your form expired or the request was invalid. Refresh and try again.',
                    403: 'Your role does not have permission to open this page.',
                    404: 'This item is unavailable or you do not have access to it.',
                    413: 'Your upload is too large. Choose a file up to 5 MB.',
                    429: 'Too many attempts. Please wait before trying again.',
                    500: 'We could not complete your request. Please try again.'}
        if err.code == 500:
            db().rollback()
        return render_template('error.html', code=err.code, message=messages[err.code]), err.code

    app.config['DUMMY_HASH'] = generate_password_hash(secrets.token_urlsafe(24))
    with app.app_context():
        db().executescript(SCHEMA)
        features.initialize()
        # Retain historical records while disabling roles no longer supported.
        db().execute("INSERT INTO audit(action,detail) SELECT 'unsupported_role_disabled','user=' || id "
                     "FROM users WHERE role NOT IN ('student','lecturer') AND active=1")
        db().execute("DELETE FROM auth_sessions WHERE user_id IN "
                     "(SELECT id FROM users WHERE role NOT IN ('student','lecturer'))")
        db().execute("UPDATE users SET active=0 WHERE role NOT IN ('student','lecturer')")
        db().commit()
    app.portal_db = db
    return app


def seed_demo(app):
    with app.app_context():
        db = app.portal_db()
        if db.execute('SELECT 1 FROM users LIMIT 1').fetchone():
            print('Database already contains users; demo initialization skipped.')
            return
        # Gmail delivers +1, +2 ... addresses to the same inbox, so every demo email reaches one mailbox.
        accounts = [('student', 'Aisha Rahman', 'student', 'huinan26@gmail.com'),
                    ('student2', 'Daniel Lee', 'student', 'huinan26+1@gmail.com'),
                    ('lecturer', 'Dr. Sarah Lim', 'lecturer', 'huinan26+2@gmail.com')]
        for username, name, role, email in accounts:
            password = secrets.token_urlsafe(14)
            db.execute('INSERT INTO users(username,password,name,email,role) VALUES(?,?,?,?,?)',
                       (username, generate_password_hash(password), name, email, role))
            print(f'{role:9} username={username:10} password={password}')
        db.executemany('INSERT INTO courses VALUES(?,?,?,3)',
                       [(1, 'ASC', 'Advanced Software Security'), (2, 'VCS', 'Advanced Cyber Security')])
        # Both demo students take both courses; their submissions and grades differ.
        db.executemany('INSERT INTO enrollments VALUES(?,?)', [(1, 1), (1, 2), (2, 1), (2, 2)])
        db.executemany('INSERT INTO assignments VALUES(?,?,?,?,?)', [
            (1, 1, 'Secure student portal', 'Build a student portal and explain how your implementation demonstrates secure design principles. Submit your report as PDF or Word (.docx).', '2026-12-01'),
            (2, 1, 'STRIDE threat model', 'Identify assets, trust boundaries and STRIDE threats. Describe mitigations and remaining risks.', '2026-12-08'),
            (3, 2, 'Threat actor attribution report', 'Compare two threat actor groups by their attack DNA and argue which one most likely carried out a given incident.', '2026-12-15')])
        db.commit()
        print('Save these randomly generated demo passwords. They are only displayed once.')
    seed_demo_content(app)


# Past-due, graded work and upcoming work, so every demo page has something to show.
DEMO_ASSIGNMENTS = [
    (4, 'ASC', 'Security requirements (Lab 1)', 'Derive security requirements from the portal specification. Map each requirement to an ASVS control.', '2026-10-12'),
    (5, 'ASC', 'Threat modelling worksheet (Lab 2)', 'Complete the STRIDE worksheet for the login and upload flows, including trust boundaries.', '2026-10-26'),
    (6, 'VCS', 'Social engineering profile', 'Build an attacker profile for a phishing campaign against the campus: motives, pretexts and likely targets, using only public sources.', '2026-10-19'),
    (7, 'VCS', 'Attack DNA analysis', 'Break a published attack down into its tactics, techniques and procedures (MITRE ATT&CK) and identify the signature behaviours of the attacker.', '2026-11-02'),
]
# (assignment id, username, file name, submitted at UTC, grade or None, feedback)
# Both students take ASC and VCS, with different work and grades.
DEMO_SUBMISSIONS = [
    (4, 'student', 'lab1-security-requirements.pdf', '2026-10-11 21:40:00', 86,
     'Clear requirements with good ASVS mapping. Add measurable acceptance criteria for the session timeout.'),
    (5, 'student', 'lab2-stride-worksheet.docx', '2026-10-25 18:05:00', 78,
     'Solid STRIDE coverage. The upload trust boundary needs more detail on malware scanning failures.'),
    (1, 'student', 'secure-portal-report-draft.pdf', '2026-11-07 16:30:00', None, ''),
    (6, 'student', 'aisha-social-engineering-profile.pdf', '2026-10-18 22:15:00', 88,
     'Well-researched profile with realistic pretexts. Cite your public sources more consistently.'),
    (7, 'student', 'aisha-attack-dna-analysis.docx', '2026-11-01 17:10:00', 81,
     'Accurate ATT&CK mapping. Compare the signature behaviours against a second campaign to strengthen it.'),
    (4, 'student2', 'daniel-lab1-requirements.docx', '2026-10-12 19:30:00', 74,
     'Reasonable requirements, but several are not testable as written. Add acceptance criteria.'),
    (5, 'student2', 'daniel-lab2-threat-model.pdf', '2026-10-26 23:10:00', None, ''),
    (6, 'student2', 'daniel-social-engineering-profile.docx', '2026-10-20 09:20:00', 72,
     'Submitted one day late. Good use of public sources, but the pretexts need more realistic detail.'),
    (7, 'student2', 'daniel-attack-dna-analysis.pdf', '2026-11-01 20:45:00', None, ''),
]
# (sender, recipient, sent at UTC, body)
DEMO_MESSAGES = [
    ('student', 'lecturer', '2026-10-20 10:12:00', 'Hi Dr. Lim, for Lab 2 should the STRIDE worksheet cover the email verification flow as well, or only login and upload?'),
    ('lecturer', 'student', '2026-10-20 14:03:00', 'Hi Aisha, login and upload are required. Email verification is optional, but it would strengthen your analysis.'),
    ('student', 'lecturer', '2026-10-20 14:20:00', 'Thank you, I will include it as an extra section.'),
    ('lecturer', 'student', '2026-11-08 09:30:00', 'Your Lab 1 and Lab 2 grades are now available under My grades. Let me know if you have questions about the feedback.'),
    ('student2', 'lecturer', '2026-10-19 21:55:00', 'Sorry Dr. Lim, my social engineering profile will be a few hours late. My laptop failed last night.'),
    ('lecturer', 'student2', '2026-10-20 08:40:00', 'Thanks for letting me know, Daniel. Late work is accepted and the submission time is recorded.'),
]


def demo_report(title, student, filename):
    """Demo submission file: a real PDF or Word document, clearly marked as demo content."""
    lines = [title, f'Student: {student}', '', 'Summary',
             'This is demonstration content created for the Campus portal demo.',
             'It stands in for a real report so that grading, downloads and feedback can be shown.']
    return make_docx(lines) if filename.lower().endswith('.docx') else make_pdf(lines)


def seed_demo_content(app):
    """Add demo assignments, submissions (with files), grades and messages. Safe to run more than once."""
    with app.app_context():
        db = app.portal_db()
        users = {r['username']: r for r in db.execute("SELECT id,username,name FROM users WHERE username IN ('student','student2','lecturer')")}
        courses = {r['code']: r['id'] for r in db.execute('SELECT id,code FROM courses')}
        if len(users) < 3 or not {'ASC', 'VCS'} <= set(courses):
            raise SystemExit('Demo accounts and courses are missing. Run init-demo on an empty database first.')
        for student in ('student', 'student2'):
            for code in ('ASC', 'VCS'):
                db.execute('INSERT OR IGNORE INTO enrollments VALUES(?,?)', (users[student]['id'], courses[code]))
        for aid, code, title, description, due in DEMO_ASSIGNMENTS:
            db.execute('INSERT OR IGNORE INTO assignments VALUES(?,?,?,?,?)', (aid, courses[code], title, description, due))
        titles = {r['id']: r['title'] for r in db.execute('SELECT id,title FROM assignments')}
        added = 0
        for aid, username, filename, submitted, grade, feedback in DEMO_SUBMISSIONS:
            student = users[username]
            if db.execute('SELECT 1 FROM submissions WHERE assignment_id=? AND student_id=?', (aid, student['id'])).fetchone():
                continue
            storage = filename
            n = 2
            while (Path(app.config['UPLOADS']) / storage).exists():   # never overwrite an existing file
                stem, _, ext = filename.rpartition('.')
                storage, n = f'{stem} ({n}).{ext}', n + 1
            (Path(app.config['UPLOADS']) / storage).write_bytes(demo_report(titles[aid], student['name'], filename))
            db.execute('INSERT INTO submissions(assignment_id,student_id,filename,storage,submitted,grade,feedback) '
                       'VALUES(?,?,?,?,?,?,?)', (aid, student['id'], filename, storage, submitted, grade, feedback))
            added += 1
        seeded_messages = not db.execute('SELECT 1 FROM messages LIMIT 1').fetchone()
        if seeded_messages:
            db.executemany('INSERT INTO messages(sender_id,recipient_id,created,body) VALUES(?,?,?,?)',
                           [(users[s]['id'], users[r]['id'], at, body) for s, r, at, body in DEMO_MESSAGES])
        db.execute('INSERT INTO audit(action,detail) VALUES(?,?)', ('demo_content_seeded', f'submissions_added={added}'))
        db.commit()
        print(f'Demo content ready: {added} new submissions; '
              + ('demo messages added.' if seeded_messages else 'messages already present, left unchanged.'))


def add_course(app, code, title, lecturer_username):
    """Coordinator command: create a course taught by an existing lecturer. Returns the new course id."""
    code, title = code.strip().upper(), title.strip()
    if not re.fullmatch(r'[A-Z0-9]{2,10}', code):
        raise SystemExit('Course code must be 2-10 letters or digits, for example NET or ASC301.')
    if not 3 <= len(title) <= 120:
        raise SystemExit('Course title must contain 3-120 characters.')
    with app.app_context():
        db = app.portal_db()
        lecturer = db.execute("SELECT id FROM users WHERE username=? AND role='lecturer' AND active=1",
                              (lecturer_username.strip().lower(),)).fetchone()
        if not lecturer:
            raise SystemExit('Choose an existing, active lecturer username.')
        if db.execute('SELECT 1 FROM courses WHERE code=?', (code,)).fetchone():
            raise SystemExit(f'A course with code {code} already exists.')
        cursor = db.execute('INSERT INTO courses(code,title,lecturer_id) VALUES(?,?,?)', (code, title, lecturer['id']))
        db.execute('INSERT INTO audit(action,detail) VALUES(?,?)',
                   ('course_created', f'course={cursor.lastrowid}; code={code}; lecturer={lecturer["id"]}'))
        db.commit()
        return cursor.lastrowid


if __name__ == '__main__':
    portal = create_app()
    if len(sys.argv) > 1 and sys.argv[1] == 'init-demo':
        seed_demo(portal)
    elif len(sys.argv) == 2 and sys.argv[1] == 'demo-content':
        seed_demo_content(portal)
    elif len(sys.argv) == 3 and sys.argv[1] == 'invite-lecturer':
        with portal.app_context():
            token = portal.extensions['portal_security'].invitation(sys.argv[2].strip().lower())
            print('Lecturer invitation (valid for 48 hours, one use): ' + token)
    elif len(sys.argv) in (3, 4) and sys.argv[1] == 'reset-password':
        # reset-password <username> [new password]; without a password a random one is generated.
        with portal.app_context():
            db = portal.portal_db()
            user = db.execute('SELECT id FROM users WHERE username=?', (sys.argv[2].strip().lower(),)).fetchone()
            if not user:
                raise SystemExit('No account with that username.')
            password = sys.argv[3] if len(sys.argv) == 4 else secrets.token_urlsafe(14)
            if not 12 <= len(password) <= 128:
                raise SystemExit('Passwords must contain 12-128 characters.')
            db.execute('UPDATE users SET password=? WHERE id=?', (generate_password_hash(password), user['id']))
            db.execute('DELETE FROM auth_sessions WHERE user_id=?', (user['id'],))   # sign out everywhere
            db.execute('INSERT INTO audit(action,detail) VALUES(?,?)', ('password_reset_cli', f'user={user["id"]}'))
            db.commit()
            print(f'Password reset for {sys.argv[2].lower()}. Existing sessions were signed out.'
                  + ('' if len(sys.argv) == 4 else f' New password: {password}'))
    elif len(sys.argv) == 5 and sys.argv[1] == 'add-course':
        # add-course <CODE> "<Title>" <lecturer username>
        add_course(portal, sys.argv[2], sys.argv[3], sys.argv[4])
        print(f'Course {sys.argv[2].upper()} created. Enroll students with: run.bat enroll <username> {sys.argv[2].upper()}')
    elif len(sys.argv) == 4 and sys.argv[1] in ('enroll', 'assign-lecturer'):
        with portal.app_context():
            db = portal.portal_db()
            role = 'student' if sys.argv[1] == 'enroll' else 'lecturer'
            user = db.execute('SELECT id FROM users WHERE username=? AND role=? AND active=1', (sys.argv[2].lower(), role)).fetchone()
            course = db.execute('SELECT id FROM courses WHERE code=?', (sys.argv[3].upper(),)).fetchone()
            if not user or not course:
                raise SystemExit('Choose an existing active account with the correct role and a valid course code.')
            if role == 'student':
                db.execute('INSERT OR IGNORE INTO enrollments VALUES(?,?)', (user['id'], course['id']))
            else:
                db.execute('UPDATE courses SET lecturer_id=? WHERE id=?', (user['id'], course['id']))
            db.execute('INSERT INTO audit(action,detail) VALUES(?,?)', ('course_assignment_changed', f'user={user["id"]}; course={course["id"]}'))
            db.commit()
            print('Course assignment saved.')
    else:
        logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                            format='%(asctime)s %(message)s', datefmt='%H:%M:%S')
        # Keep server warnings/errors while hiding routine reloader chatter.
        logging.getLogger('werkzeug').setLevel(logging.WARNING)
        # Access lines carry their own timestamp, so print them as-is.
        access_handler = logging.StreamHandler(sys.stdout)
        access_handler.setFormatter(logging.Formatter('%(message)s'))
        access_log = logging.getLogger('portal.access')
        access_log.addHandler(access_handler)
        access_log.propagate = False
        colour = use_colour()
        port = int(os.environ.get('PORTAL_PORT', '5050'))
        host = os.environ.get('PORTAL_HOST', '127.0.0.1')
        auto_reload = os.environ.get('PORTAL_RELOAD') == '1'
        if not auto_reload or os.environ.get('WERKZEUG_RUN_MAIN') != 'true':
            display_host = '127.0.0.1' if host == '0.0.0.0' else ('::1' if host == '::' else host)
            if ':' in display_host:
                display_host = f'[{display_host}]'
            mode = ('auto-reload on | ' if auto_reload else '') + 'Ctrl+C to stop'
            print('', flush=True)
            print(paint('Campus is running', 'title', enabled=colour), flush=True)
            print(f'Portal    http://{display_host}:{port}', flush=True)
            print(f'Mode      {mode}', flush=True)
            print('', flush=True)
        if auto_reload:
            from werkzeug.serving import WSGIRequestHandler, run_simple

            class PortalRequestHandler(WSGIRequestHandler):
                def log_request(self, code='-', size='-'):
                    # The middleware logs each request without query strings.
                    pass

            run_simple(host, port, log_requests(portal, colour), use_reloader=True,
                       use_debugger=False, use_evalex=False, threaded=True,
                       exclude_patterns=['*/tests/*', '*/.venv/*', '*/__pycache__/*', '*/data/*'],
                       extra_files=[str(PROJECT_ROOT / '.env')],
                       request_handler=PortalRequestHandler)
        else:
            from waitress import serve
            serve(log_requests(portal, colour), host=host, port=port)
