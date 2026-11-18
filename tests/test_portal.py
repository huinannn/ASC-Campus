"""Security regression tests. Run: python -m unittest discover -s tests -v"""
from io import BytesIO
from contextlib import closing
from pathlib import Path
import tempfile
import sys
import sqlite3
import hashlib
import time
import unittest
import json
import re
from unittest.mock import MagicMock, patch

import pyotp

from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.test import EnvironBuilder
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from app import create_app
from integrations import ScanRejected, make_docx, make_pdf, scan_upload, resend_email


class DemoContentTest(unittest.TestCase):
    def test_demo_setup_fills_every_page_and_can_be_rerun(self):
        from app import seed_demo, seed_demo_content
        with tempfile.TemporaryDirectory() as temp:
            app = create_app({'TESTING': True, 'SECRET_KEY': 'test-only-key', 'MAIL_MODE': 'preview',
                              'DATABASE': str(Path(temp) / 'demo.sqlite'), 'UPLOADS': str(Path(temp) / 'uploads')})
            with patch('builtins.print'):
                seed_demo(app)
                seed_demo_content(app)   # second run must not duplicate anything
            with app.app_context():
                db = app.portal_db()
                counts = {t: db.execute(f'SELECT count(*) FROM {t}').fetchone()[0] for t in ('assignments', 'submissions', 'messages')}
                self.assertEqual(counts, {'assignments': 7, 'submissions': 9, 'messages': 6})
                self.assertEqual(db.execute('SELECT count(*) FROM submissions WHERE grade IS NOT NULL').fetchone()[0], 6)
                self.assertEqual(db.execute('SELECT count(*) FROM enrollments').fetchone()[0], 4)   # 2 students x 2 courses
                # No student has work in a course they are not enrolled in.
                self.assertEqual(db.execute('SELECT count(*) FROM submissions s JOIN assignments a ON a.id=s.assignment_id '
                                            'LEFT JOIN enrollments e ON e.student_id=s.student_id AND e.course_id=a.course_id '
                                            'WHERE e.student_id IS NULL').fetchone()[0], 0)
                for (storage,) in db.execute('SELECT storage FROM submissions'):
                    self.assertTrue((Path(temp) / 'uploads' / storage).is_file())
                emails = [r[0] for r in db.execute('SELECT email FROM users ORDER BY id')]
                self.assertEqual(emails, ['huinan26@gmail.com', 'huinan26+1@gmail.com', 'huinan26+2@gmail.com'])


class TemplateSafetyTest(unittest.TestCase):
    def test_every_post_form_carries_a_csrf_token(self):
        # Regression: the Security page form once shipped without one, so MFA setup always failed with 400.
        templates = Path(__file__).resolve().parents[1] / 'src' / 'templates'
        missing = []
        for page in sorted(templates.glob('*.html')):
            for form in re.finditer(r'<form[^>]*>(.*?)</form>', page.read_text(encoding='utf-8'), re.S | re.I):
                tag = form.group(0)[:form.group(0).index('>') + 1].lower()
                if 'method="post"' in tag and 'name="csrf"' not in form.group(1):
                    missing.append(f'{page.name}: {tag}')
        self.assertEqual(missing, [])


class AddCourseTest(unittest.TestCase):
    def test_add_course_command_validates_and_records(self):
        from app import add_course
        with tempfile.TemporaryDirectory() as temp:
            app = create_app({'TESTING': True, 'SECRET_KEY': 'test-only-key', 'MAIL_MODE': 'preview',
                              'DATABASE': str(Path(temp) / 'c.sqlite'), 'UPLOADS': str(Path(temp) / 'uploads')})
            with app.app_context():
                db = app.portal_db()
                db.execute("INSERT INTO users VALUES(1,'teacher','x','Teacher','t@example.com','lecturer',1)")
                db.execute("INSERT INTO users VALUES(2,'pupil','x','Pupil','p@example.com','student',1)")
                db.commit()
            course_id = add_course(app, 'net', ' Network Security ', 'teacher')
            for bad in [('N', 'Network', 'teacher'), ('NET2', 'No', 'teacher'), ('NET3', 'Valid title', 'pupil'),
                        ('NET', 'Duplicate', 'teacher'), ('NE T', 'Space in code', 'teacher')]:
                with self.assertRaises(SystemExit):
                    add_course(app, *bad)
            with app.app_context():
                db = app.portal_db()
                self.assertEqual(tuple(db.execute('SELECT code,title,lecturer_id FROM courses WHERE id=?', (course_id,)).fetchone()),
                                 ('NET', 'Network Security', 1))
                self.assertEqual(db.execute('SELECT count(*) FROM courses').fetchone()[0], 1)
                self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE action='course_created'").fetchone()[0], 1)


class PortalTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = 'TestPassword!2026'
        cls.password_hash = generate_password_hash(cls.password)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = create_app({'TESTING': True, 'SECRET_KEY': 'test-only-key', 'MAIL_MODE': 'preview',
                               'FILE_SCANNER': lambda data: None,
                               'DATABASE': str(Path(self.temp.name) / 'test.sqlite'),
                               'UPLOADS': str(Path(self.temp.name) / 'uploads')})
        with self.app.app_context():
            db = self.app.portal_db()
            for i, role in [(1, 'student'), (2, 'student'), (3, 'lecturer'), (5, 'lecturer')]:
                db.execute('INSERT INTO users VALUES(?,?,?,?,?,?,1)',
                           (i, f'user{i}', self.password_hash, f'User {i}', f'u{i}@example.com', role))
            db.execute("INSERT INTO courses VALUES(1,'SEC301','Security',3)")
            db.executemany('INSERT INTO enrollments VALUES(?,1)', [(1,), (2,)])
            db.execute("INSERT INTO assignments VALUES(1,1,'Security report','Submit a report','2026-12-01')")
            db.commit()
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def token(self, client=None):
        client = client or self.client
        with client.session_transaction() as sess:
            return sess['csrf']

    def login(self, user=1, client=None, password=None):
        client = client or self.client
        client.get('/login')
        return client.post('/login', data={'csrf': self.token(client), 'username': f'user{user}',
                                           'password': password or self.password})

    def post(self, path, data=None, client=None):
        client = client or self.client
        client.get('/profile')
        data = data or {}
        data['csrf'] = self.token(client)
        return client.post(path, data=data)

    def upload(self, client=None, filename='report.pdf', data=None):
        data = make_pdf(['My assignment']) if data is None else data
        client = client or self.client
        client.get('/profile')
        with closing(EnvironBuilder(path='/assignments/1', method='POST',
                                    data={'csrf': self.token(client), 'file': (BytesIO(data), filename)})) as builder:
            environ = builder.get_environ()
            try:
                return client.open(environ)
            finally:
                environ['wsgi.input'].close()

    def test_authenticated_pages_and_security_headers(self):
        self.assertEqual(self.client.get('/').status_code, 302)
        self.assertEqual(self.login().status_code, 302)
        for path in ['/', '/profile', '/grades', '/assignments/1']:
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
            self.assertEqual(response.headers['Cache-Control'], 'no-store')
            self.assertIn("frame-ancestors 'none'", response.headers['Content-Security-Policy'])

    def test_csrf_required_even_for_login(self):
        self.client.get('/login')
        for value in ['', 'incorrect', '非ASCII']:
            self.assertEqual(self.client.post('/login', data={'csrf': value}).status_code, 400)
        self.login()
        self.assertEqual(self.client.post('/profile', data={'name': 'Attacker'}).status_code, 400)

    def test_lockout_blocks_correct_password_until_expiry(self):
        for _ in range(5):
            self.assertEqual(self.login(password='wrong').status_code, 401)
        self.assertEqual(self.login().status_code, 401)
        with self.app.app_context():
            db = self.app.portal_db()
            db.execute('UPDATE attempts SET until=?', (time.time() - 1,))
            db.commit()
        self.assertEqual(self.login().status_code, 302)

    def test_login_accepts_email_and_shares_lockout_with_username(self):
        self.client.get('/login')
        response = self.client.post('/login', data={'csrf': self.token(), 'username': 'U1@Example.com', 'password': self.password})
        self.assertEqual(response.status_code, 302)
        self.post('/logout')
        # Alternating username and email must not double the number of guesses.
        for i in range(5):
            self.client.get('/login')
            name = 'user1' if i % 2 else 'u1@example.com'
            self.assertEqual(self.client.post('/login', data={'csrf': self.token(), 'username': name, 'password': 'wrong'}).status_code, 401)
        self.assertEqual(self.login().status_code, 401)

    def test_course_pages_follow_enrollment_and_teaching_rules(self):
        with self.app.app_context():
            db = self.app.portal_db()
            db.execute("INSERT INTO courses VALUES(2,'NET302','Networks',5)")   # user1 not enrolled, user3 not teaching
            db.execute("INSERT INTO submissions(assignment_id,student_id,filename,storage,grade,feedback) VALUES(1,1,'r.txt','x',88,'Nice work')")
            db.commit()
        self.login(1)
        self.assertEqual(self.client.get('/courses').status_code, 200)
        page = self.client.get('/courses/1')
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'88 / 100', page.data)
        self.assertIn(b'Nice work', page.data)
        self.assertEqual(self.client.get('/courses/2').status_code, 404)   # not enrolled
        self.post('/logout')
        self.login(3)
        self.assertEqual(self.client.get('/courses/1').status_code, 200)
        self.assertEqual(self.client.get('/courses/2').status_code, 403)   # another lecturer's course

    def test_course_assignments_are_paged_ten_at_a_time(self):
        with self.app.app_context():
            db = self.app.portal_db()
            db.executemany("INSERT INTO assignments(course_id,title,description,due) VALUES(1,?,'x',?)",
                           [(f'Extra {i:02d}', f'2027-01-{i:02d}') for i in range(1, 23)])   # 23 in total
            db.commit()
        self.login(1)
        first = self.client.get('/courses/1').get_data(as_text=True)
        self.assertEqual(first.count('class="row-link"'), 10)
        self.assertIn('Showing 1&ndash;10 of 23', first)
        last = self.client.get('/courses/1?page=3').get_data(as_text=True)
        self.assertEqual(last.count('class="row-link"'), 3)
        self.assertIn('aria-current="page">3<', last)
        clamped = self.client.get('/courses/1?page=99').get_data(as_text=True)   # out of range goes to the last page
        self.assertIn('Showing 21&ndash;23 of 23', clamped)

    def test_profile_reports_no_changes_and_checks_new_password_confirmation(self):
        self.login(1)
        self.client.get('/profile')
        response = self.client.post('/profile', data={'csrf': self.token(), 'name': 'User 1', 'email': 'u1@example.com', 'password': ''},
                                    follow_redirects=True)
        self.assertIn(b'No changes to save.', response.data)
        response = self.client.post('/profile', data={'csrf': self.token(), 'name': 'User 1', 'email': 'u1@example.com',
                                                       'password': self.password, 'new_password': 'Another-Pass-2026',
                                                       'confirm_new_password': 'Different-Pass-2026'}, follow_redirects=True)
        self.assertIn(b'The new passwords do not match.', response.data)
        with self.app.app_context():
            stored = self.app.portal_db().execute('SELECT password FROM users WHERE id=1').fetchone()[0]
        self.assertTrue(check_password_hash(stored, self.password))   # unchanged

    def test_course_tabs_search_and_due_filters(self):
        with self.app.app_context():
            db = self.app.portal_db()
            db.execute("INSERT INTO assignments VALUES(2,1,'Old lab','Packet capture exercise','2020-01-01')")
            db.execute("INSERT INTO assignments VALUES(3,1,'Far future essay','Reflection','2099-01-01')")
            db.execute("INSERT INTO submissions(assignment_id,student_id,filename,storage,grade) VALUES(2,1,'a.txt','x',70)")
            db.commit()
        self.login(1)
        titles = lambda url: re.findall(r'class="row-link"[^>]*><strong>([^<]+)</strong>', self.client.get(url).get_data(as_text=True))
        self.assertEqual(titles('/courses/1?status=graded'), ['Old lab'])
        self.assertEqual(sorted(titles('/courses/1?status=missing')), ['Far future essay', 'Security report'])
        self.assertEqual(titles('/courses/1?q=packet'), ['Old lab'])                       # searches the brief too
        self.assertEqual(titles('/courses/1?due=past'), ['Old lab'])
        self.assertEqual(sorted(titles('/courses/1?due=past&due=later')), ['Far future essay', 'Old lab'])
        self.assertEqual(titles('/courses/1?status=nonsense&q=far'), ['Far future essay'])  # unknown tab falls back to All

    def test_unknown_and_known_login_errors_are_identical(self):
        known = self.login(password='wrong')
        unknown = self.login(user=999, password='wrong')
        self.assertEqual(known.status_code, unknown.status_code)
        self.assertEqual(known.data, unknown.data)

    def test_role_and_ownership_boundaries(self):
        self.login()
        self.upload()
        self.assertEqual(self.client.get('/admin').status_code, 404)
        self.assertEqual(self.post('/submissions/1/grade', {'grade': '100'}).status_code, 403)
        other = self.app.test_client()
        self.login(2, other)
        self.assertEqual(other.get('/submissions/1/download').status_code, 404)
        self.assertNotIn(b'report.pdf', other.get('/assignments/1').data)
        self.assertNotIn(b'Security report', other.get('/grades').data)
        with self.client.get('/submissions/1/download') as response:
            self.assertEqual(response.data, make_pdf(['My assignment']))
        outsider = self.app.test_client()
        self.login(5, outsider)
        self.assertEqual(outsider.get('/assignments/1').status_code, 403)
        self.assertEqual(outsider.get('/submissions/1/download').status_code, 403)
        self.assertEqual(self.post('/submissions/1/grade', {'grade': '88'}, outsider).status_code, 403)

    def test_unenrolled_student_cannot_open_assignment(self):
        self.login()
        with self.app.app_context():
            db = self.app.portal_db()
            db.execute('DELETE FROM enrollments WHERE student_id=1')
            db.commit()
        self.assertEqual(self.client.get('/assignments/1').status_code, 404)
        self.assertEqual(self.upload().status_code, 404)

    def test_upload_grade_and_feedback_workflow(self):
        self.login()
        self.assertEqual(self.upload().status_code, 302)
        lecturer = self.app.test_client()
        self.login(3, lecturer)
        feedback = '<script>alert(1)</script>'
        self.assertEqual(self.post('/submissions/1/grade', {'grade': '86', 'feedback': feedback}, lecturer).status_code, 302)
        grades = self.client.get('/grades').data
        self.assertIn(b'86 / 100', grades)
        self.assertIn(b'&lt;script&gt;', grades)
        self.assertNotIn(b'<script>', grades)
        self.upload(data=b'Replacement attempt')
        with self.client.get('/submissions/1/download') as response:
            self.assertEqual(response.data, make_pdf(['My assignment']))
        self.assertEqual(lecturer.get('/grades').status_code, 403)

    def test_upload_validation_and_size_limit(self):
        self.login()
        for filename, content in [('malware.exe', b'MZ'), ('fake.pdf', b'not pdf'), ('notes.txt', b'plain text'),
                                  ('fake.docx', b'PK\x03\x04junk'), ('word-as.pdf', make_docx(['x'])), ('empty.pdf', b'')]:
            self.upload(filename=filename, data=content)
        with self.app.app_context():
            self.assertEqual(self.app.portal_db().execute('SELECT count(*) FROM submissions').fetchone()[0], 0)
        self.assertEqual(self.upload(data=b'x' * (5 * 1024 * 1024 + 100000)).status_code, 413)
        self.upload(filename='../../report.pdf')
        with self.app.app_context():
            row = self.app.portal_db().execute('SELECT * FROM submissions').fetchone()
            self.assertEqual(row['filename'], 'report.pdf')
            self.assertEqual(row['storage'], 'report.pdf')   # cleaned name, no '../'
        with self.client.get('/submissions/1/download') as download:
            self.assertIn('attachment;', download.headers['Content-Disposition'])

    def test_word_upload_status_table_and_remove(self):
        self.login()
        self.upload(filename='essay.docx', data=make_docx(['My essay']))
        page = self.client.get('/assignments/1').get_data(as_text=True)
        self.assertIn('Submitted for grading', page)
        self.assertIn('essay.docx', page)
        self.assertIn('Remove submission', page)
        with self.app.app_context():
            row = self.app.portal_db().execute('SELECT * FROM submissions').fetchone()
        stored = Path(self.app.config['UPLOADS']) / row['storage']
        self.assertTrue(stored.is_file())
        # Another student cannot remove it.
        other = self.app.test_client()
        self.login(2, client=other)
        other.get('/profile')
        self.assertEqual(other.post(f'/submissions/{row["id"]}/remove', data={'csrf': self.token(other)}).status_code, 404)
        # The owner can, while it is ungraded; the stored file is deleted too.
        self.client.get('/profile')
        self.client.post(f'/submissions/{row["id"]}/remove', data={'csrf': self.token()})
        with self.app.app_context():
            self.assertEqual(self.app.portal_db().execute('SELECT count(*) FROM submissions').fetchone()[0], 0)
        self.assertFalse(stored.exists())

    def test_graded_submission_cannot_be_removed(self):
        self.login()
        self.upload()
        with self.app.app_context():
            db = self.app.portal_db()
            db.execute('UPDATE submissions SET grade=90')
            db.commit()
        self.client.get('/profile')
        self.client.post('/submissions/1/remove', data={'csrf': self.token()})
        with self.app.app_context():
            self.assertEqual(self.app.portal_db().execute('SELECT count(*) FROM submissions').fetchone()[0], 1)

    def test_same_file_name_from_two_students_does_not_overwrite(self):
        self.login()
        self.upload(filename='report.pdf', data=make_pdf(['First student']))
        other = self.app.test_client()
        self.login(2, client=other)
        self.upload(client=other, filename='report.pdf', data=make_pdf(['Second student']))
        with self.app.app_context():
            rows = self.app.portal_db().execute('SELECT storage FROM submissions ORDER BY id').fetchall()
        self.assertEqual([r['storage'] for r in rows], ['report.pdf', 'report (2).pdf'])
        folder = Path(self.app.config['UPLOADS'])
        self.assertEqual((folder / 'report.pdf').read_bytes(), make_pdf(['First student']))
        self.assertEqual((folder / 'report (2).pdf').read_bytes(), make_pdf(['Second student']))

    def test_saving_an_unchanged_grade_reports_no_changes(self):
        self.login()
        self.upload()
        lecturer = self.app.test_client()
        self.login(3, client=lecturer)
        self.assertEqual(self.post('/submissions/1/grade', {'grade': '80', 'feedback': 'Good'}, lecturer).status_code, 302)
        response = lecturer.post('/submissions/1/grade', data={'csrf': self.token(lecturer), 'grade': '80', 'feedback': 'Good'},
                                 follow_redirects=True)
        self.assertIn(b'No changes to save.', response.data)
        with self.app.app_context():
            self.assertEqual(self.app.portal_db().execute(
                "SELECT count(*) FROM audit WHERE action='grade_updated'").fetchone()[0], 1)   # only the real change

    def test_lecturer_can_edit_and_add_assignments_only_in_own_course(self):
        fields = {'title': 'Updated report', 'description': 'New brief', 'due': '2026-12-20'}
        other = self.app.test_client()
        self.login(5, client=other)                                   # lecturer who does not teach SEC301
        self.assertEqual(self.post('/assignments/1/edit', fields, other).status_code, 403)
        self.assertEqual(self.post('/courses/1/assignments', fields, other).status_code, 403)
        student = self.app.test_client()
        self.login(1, client=student)
        self.assertIn(self.post('/assignments/1/edit', fields, student).status_code, (302, 403))
        with self.app.app_context():
            self.assertEqual(self.app.portal_db().execute('SELECT title FROM assignments WHERE id=1').fetchone()[0], 'Security report')
        lecturer = self.app.test_client()
        self.login(3, client=lecturer)
        self.post('/assignments/1/edit', dict(fields, due='2026-02-30'), lecturer)   # impossible date is rejected
        self.post('/courses/1/assignments', {'title': 'Old one', 'description': 'x', 'due': '2001-01-01'}, lecturer)   # past date rejected
        self.post('/assignments/1/edit', fields, lecturer)
        response = self.post('/courses/1/assignments', {'title': 'Lab 3', 'description': 'Do it', 'due': '2027-01-15'}, lecturer)
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            db = self.app.portal_db()
            self.assertEqual(tuple(db.execute('SELECT title,description,due FROM assignments WHERE id=1').fetchone()),
                             ('Updated report', 'New brief', '2026-12-20'))
            self.assertEqual(db.execute("SELECT count(*) FROM assignments WHERE course_id=1 AND title='Lab 3'").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT count(*) FROM assignments WHERE title='Old one'").fetchone()[0], 0)

    def test_message_tabs_search_and_person_filter(self):
        with self.app.app_context():
            db = self.app.portal_db()
            db.executemany('INSERT INTO messages(sender_id,recipient_id,body) VALUES(?,?,?)',
                           [(1, 3, 'Question about the report'), (3, 1, 'Answer about the report'), (2, 3, 'Private note from user 2')])
            db.commit()
        self.login(1)
        bodies = lambda url: re.findall(r'<p class="message-body">([^<]+)</p>', self.client.get(url).get_data(as_text=True))
        self.assertEqual(bodies('/messages?box=sent'), ['Question about the report'])
        self.assertEqual(bodies('/messages?box=received'), ['Answer about the report'])
        self.assertEqual(bodies('/messages?q=answer'), ['Answer about the report'])
        self.assertEqual(len(bodies('/messages?person=3')), 2)
        self.assertEqual(bodies('/messages?person=2'), bodies('/messages'))   # a stranger's id is ignored, never leaks messages
        self.assertNotIn('Private note', self.client.get('/messages?q=private').get_data(as_text=True))

    def test_profile_ignores_client_supplied_role_and_owner(self):
        self.login()
        self.post('/profile', {'name': 'Updated Name', 'email': 'new@example.com',
                               'password': self.password, 'role': 'admin', 'id': '2'})
        with self.app.app_context():
            db = self.app.portal_db()
            first = db.execute('SELECT * FROM users WHERE id=1').fetchone()
            self.assertEqual(first['name'], 'Updated Name')
            self.assertEqual(first['role'], 'student')
            self.assertEqual(db.execute('SELECT name FROM users WHERE id=2').fetchone()[0], 'User 2')

    def test_password_change_revokes_all_sessions(self):
        self.login()
        other = self.app.test_client()
        self.login(1, other)
        self.post('/profile', {'name': 'User One', 'email': 'one@example.com',
                               'password': self.password, 'new_password': 'NewPassword!2026', 'confirm_new_password': 'NewPassword!2026'})
        self.assertEqual(other.get('/').status_code, 302)
        self.assertEqual(self.login(password=self.password).status_code, 401)
        self.assertEqual(self.login(password='NewPassword!2026').status_code, 302)

    def test_logout_and_session_expiry(self):
        self.login()
        with self.client.session_transaction() as s:
            copied = dict(s)
        self.post('/logout')
        with self.client.session_transaction() as s:
            s.update(copied)
        self.assertEqual(self.client.get('/').status_code, 302)
        self.login()
        with self.app.app_context():
            db = self.app.portal_db()
            db.execute('UPDATE auth_sessions SET expires=0')
            db.commit()
        self.assertEqual(self.client.get('/').status_code, 302)

    def test_inactive_account_loses_access(self):
        self.login()
        with self.app.app_context():
            db = self.app.portal_db()
            db.execute('UPDATE users SET active=0 WHERE id=1')
            db.commit()
        self.assertEqual(self.client.get('/').status_code, 302)
        self.assertEqual(self.login().status_code, 401)

    def test_invalid_grade_is_rejected(self):
        self.login()
        self.upload()
        lecturer = self.app.test_client()
        self.login(3, lecturer)
        self.post('/submissions/1/grade', {'grade': '101'}, lecturer)
        with self.app.app_context():
            self.assertIsNone(self.app.portal_db().execute('SELECT grade FROM submissions').fetchone()[0])

    def test_unsupported_legacy_role_is_denied_and_disabled(self):
        token = 'legacy-session-token'
        with self.app.app_context():
            db = self.app.portal_db()
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute('INSERT INTO users VALUES(4,?,?,?,?,?,1)',
                           ('user4', self.password_hash, 'Legacy User', 'legacy@example.com', 'admin'))
            db.rollback()
            # Simulate a record retained from the old three-role schema.
            db.execute('PRAGMA ignore_check_constraints=ON')
            db.execute('INSERT INTO users VALUES(4,?,?,?,?,?,1)',
                       ('user4', self.password_hash, 'Legacy User', 'legacy@example.com', 'admin'))
            db.execute('INSERT INTO auth_sessions VALUES(?,?,?)',
                       (hashlib.sha256(token.encode()).hexdigest(), 4, time.time() + 1800))
            db.commit()
        self.assertEqual(self.login(4).status_code, 401)
        with self.client.session_transaction() as session:
            session['token'] = token
        self.assertEqual(self.client.get('/').status_code, 302)
        self.assertEqual(self.client.get('/admin').status_code, 404)
        self.assertNotIn('admin', self.app.view_functions)
        create_app(dict(self.app.config))
        with self.app.app_context():
            db = self.app.portal_db()
            self.assertEqual(db.execute('SELECT active FROM users WHERE id=4').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM auth_sessions WHERE user_id=4').fetchone()[0], 0)

    def begin_registration(self, role='student', email='new@example.com', invite='', username='newuser', answer='ABC234'):
        with patch('security.captcha_art', return_value=('ABC234', '<svg xmlns="http://www.w3.org/2000/svg"/>')):
            page = self.client.get('/register')
        token = re.search(r'name="captcha_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
        data = {'csrf': self.token(), 'captcha_token': token, 'captcha': answer, 'username': username,
                'name': 'New Campus User', 'email': email, 'role': role, 'invite': invite,
                'password': self.password, 'confirm_password': self.password}
        return self.client.post('/register', data=data), data

    def verification_details(self):
        self.client.get('/register/verify')
        with self.client.session_transaction() as state:
            raw = state['registration']
        with self.app.app_context():
            helper = self.app.extensions['portal_security']
            row = self.app.portal_db().execute('SELECT * FROM registrations WHERE token=?', (helper.digest(raw),)).fetchone()
            email = self.app.portal_db().execute('SELECT * FROM email_outbox WHERE registration=? ORDER BY id DESC LIMIT 1', (row['token'],)).fetchone()
            code = re.search(r'>\s*(\d{6})\s*</div>', email['html']).group(1)
            return dict(row), dict(email), code

    def complete_registration(self, **kwargs):
        response, _ = self.begin_registration(**kwargs)
        self.assertTrue(response.location.endswith('/register/verify'))
        row, email, code = self.verification_details()
        response = self.client.post('/register/verify', data={'csrf': self.token(), 'code': code})
        self.assertTrue(response.location.endswith('/register/mfa'))
        self.assertEqual(self.client.get('/register/mfa/qr').status_code, 200)
        response = self.client.post('/register/mfa', data={'csrf': self.token(), 'code': pyotp.TOTP(row['secret']).now()})
        self.assertEqual(response.status_code, 200)
        recovery = re.findall(r'[A-F0-9]{8}-[A-F0-9]{8}', response.get_data(as_text=True))
        self.assertEqual(len(recovery), 8)
        return row, email, recovery

    def test_registration_preview_then_authenticator_and_recovery(self):
        with patch('security.resend_email') as sender:
            row, email, codes = self.complete_registration()
            sender.assert_not_called()
        # Registration does not sign the person in: they must sign in themselves.
        self.assertEqual(self.client.get('/').status_code, 302)
        with self.app.app_context():
            db = self.app.portal_db()
            user = db.execute("SELECT * FROM users WHERE username='newuser'").fetchone()
            self.assertEqual(user['role'], 'student')
            security = db.execute('SELECT * FROM user_security WHERE user_id=?', (user['id'],)).fetchone()
            self.assertEqual(security['email_verified'], 0)  # Preview cannot prove mailbox ownership.
            self.assertIsNotNone(security['totp_secret'])
            digests = [r[0] for r in db.execute('SELECT digest FROM recovery_codes WHERE user_id=?', (user['id'],))]
            self.assertTrue(all(code not in digests for code in codes))
        self.client.get('/login')
        response = self.client.post('/login', data={'csrf': self.token(), 'username': 'newuser', 'password': self.password})
        self.assertTrue(response.location.endswith('/mfa'))
        self.assertEqual(self.client.get('/').status_code, 302)
        self.client.get('/mfa')
        response = self.client.post('/mfa', data={'csrf': self.token(), 'code': codes[0]})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get('/').status_code, 200)
        self.post('/logout')
        self.client.get('/login')
        self.client.post('/login', data={'csrf': self.token(), 'username': 'newuser', 'password': self.password})
        self.client.get('/mfa')
        self.client.post('/mfa', data={'csrf': self.token(), 'code': codes[0]})
        self.assertEqual(self.client.get('/').status_code, 302)

    def test_captcha_is_case_sensitive(self):
        with patch('security.captcha_art', return_value=('AbC2dE', '<svg xmlns="http://www.w3.org/2000/svg"/>')):
            page = self.client.get('/register')
        token = re.search(r'name="captcha_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
        data = {'csrf': self.token(), 'captcha_token': token, 'captcha': 'ABC2DE', 'username': 'newuser',
                'name': 'New Campus User', 'email': 'new@example.com', 'role': 'student', 'invite': '',
                'password': self.password, 'confirm_password': self.password}
        response = self.client.post('/register', data=data)
        self.assertTrue(response.location.endswith('/register'))   # wrong case is rejected
        with self.app.app_context():
            self.assertEqual(self.app.portal_db().execute('SELECT count(*) FROM registrations').fetchone()[0], 0)

    def test_captcha_refresh_issues_a_new_working_code(self):
        self.client.get('/register')
        with patch('security.captcha_art', return_value=('XyZ234', '<svg xmlns="http://www.w3.org/2000/svg"/>')):
            response = self.client.get('/register/captcha-refresh')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        body = response.get_json()
        self.assertEqual(body['expires_in'], 300)
        self.assertEqual(self.client.get(body['image']).status_code, 200)
        data = {'csrf': self.token(), 'captcha_token': body['token'], 'captcha': 'XyZ234', 'username': 'newuser',
                'name': 'New Campus User', 'email': 'new@example.com', 'role': 'student', 'invite': '',
                'password': self.password, 'confirm_password': self.password}
        self.assertTrue(self.client.post('/register', data=data).location.endswith('/register/verify'))

    def test_captcha_is_required_and_cannot_be_replayed(self):
        response, data = self.begin_registration(answer='WRONG1')
        self.assertTrue(response.location.endswith('/register'))
        data['captcha'] = 'ABC234'
        self.client.post('/register', data=data)
        with self.app.app_context():
            self.assertEqual(self.app.portal_db().execute('SELECT count(*) FROM registrations').fetchone()[0], 0)
        self.assertEqual(self.client.get('/register/captcha/not-a-token').status_code, 404)

    def test_lecturer_needs_matching_one_use_invitation(self):
        response, _ = self.begin_registration(role='lecturer')
        self.assertTrue(response.location.endswith('/register'))
        with self.app.app_context():
            invitation = self.app.extensions['portal_security'].invitation('teacher@example.com')
        response, _ = self.begin_registration(role='lecturer', invite=invitation, email='wrong@example.com')
        self.assertTrue(response.location.endswith('/register'))
        self.complete_registration(role='lecturer', invite=invitation, email='teacher@example.com')
        with self.app.app_context():
            db = self.app.portal_db()
            self.assertEqual(db.execute("SELECT role FROM users WHERE username='newuser'").fetchone()[0], 'lecturer')
            self.assertEqual(db.execute('SELECT used FROM lecturer_invites').fetchone()[0], 1)

    def test_email_code_attempt_expiry_and_resend_cooldown(self):
        self.begin_registration()
        row, email, code = self.verification_details()
        self.assertEqual(self.client.post('/register/resend', data={'csrf': self.token()}).status_code, 429)
        for _ in range(5):
            self.client.post('/register/verify', data={'csrf': self.token(), 'code': 'wrong'})
        self.client.post('/register/verify', data={'csrf': self.token(), 'code': code})
        with self.app.app_context():
            db = self.app.portal_db()
            self.assertEqual(db.execute('SELECT verified FROM registrations').fetchone()[0], 0)
            db.execute('UPDATE registrations SET attempts=0,otp_expires=?', (time.time()-1,))
            db.commit()
        self.client.post('/register/verify', data={'csrf': self.token(), 'code': code})
        with self.app.app_context():
            self.assertEqual(self.app.portal_db().execute('SELECT verified FROM registrations').fetchone()[0], 0)

    def test_mfa_enrollment_revokes_sessions_and_blocks_totp_replay(self):
        self.login()
        other = self.app.test_client()
        self.login(1, other)
        self.post('/security', {'password': self.password})
        with self.app.app_context():
            secret = self.app.portal_db().execute('SELECT secret FROM mfa_enrollments WHERE user_id=1').fetchone()[0]
        self.client.get('/security/mfa')
        response = self.client.post('/security/mfa', data={'csrf': self.token(), 'code': pyotp.TOTP(secret).now()})
        self.assertIn(b'Save your recovery codes', response.data)
        self.assertEqual(other.get('/').status_code, 302)
        self.assertEqual(self.login().location, '/mfa')
        self.client.get('/mfa')
        self.client.post('/mfa', data={'csrf': self.token(), 'code': pyotp.TOTP(secret).now()})
        self.assertEqual(self.client.get('/').status_code, 302)

    def test_mfa_challenge_expires_and_rate_limits(self):
        secret = pyotp.random_base32()
        with self.app.app_context():
            db = self.app.portal_db()
            db.execute('INSERT INTO user_security VALUES(1,?,-1,0)', (secret,))
            db.commit()
        self.login()
        with self.app.app_context():
            db = self.app.portal_db()
            db.execute('UPDATE mfa_challenges SET expires=0')
            db.commit()
        self.assertTrue(self.client.get('/mfa').location.endswith('/login'))
        self.login()
        for _ in range(5):
            self.client.get('/mfa')
            self.client.post('/mfa', data={'csrf': self.token(), 'code': 'invalid'})
        self.assertEqual(self.client.get('/').status_code, 302)

    def test_smtp_mode_sends_over_starttls(self):
        self.app.config.update(MAIL_MODE='smtp', SMTP_HOST='smtp.example.com', SMTP_PORT='587',
                               SMTP_USER='campus@example.com', SMTP_PASSWORD='app-password')
        with patch('smtplib.SMTP') as smtp:
            server = smtp.return_value.__enter__.return_value
            with self.app.test_request_context():
                _id, state = self.app.extensions['portal_security'].mail('student@example.com', 'profile', 'Student', changed=['Email'])
        self.assertEqual(state, 'sent')
        server.starttls.assert_called_once()
        server.login.assert_called_once_with('campus@example.com', 'app-password')
        sent = server.send_message.call_args[0][0]
        self.assertEqual(sent['To'], 'student@example.com')
        self.assertEqual(sent['From'], 'Campus <campus@example.com>')

    def test_registration_uses_resend_without_preview_routes(self):
        self.app.config.update(MAIL_MODE='resend', RESEND_API_KEY='test-only-key')
        with patch('security.resend_email') as sender:
            self.begin_registration()
            sender.assert_called_once()
            self.assertEqual(sender.call_args.args[1], 'new@example.com')
            code = re.search(r'>\s*(\d{6})\s*</div>', sender.call_args.args[3]).group(1)
        response = self.client.get('/register/verify')
        self.assertNotIn(code.encode(), response.data)
        self.assertNotIn(b'preview', response.data.lower())
        self.client.post('/register/verify', data={'csrf': self.token(), 'code': code})
        with self.app.app_context():
            row = self.app.portal_db().execute('SELECT * FROM email_outbox').fetchone()
            self.assertEqual(row['state'], 'sent')
            self.assertNotIn(code, row['html'])
        for path in ['/email-templates', '/email-templates/registration', '/email-previews', '/email-preview/1']:
            self.assertEqual(self.client.get(path).status_code, 404)

    def test_profile_notifications_old_and_new_email_and_private_views(self):
        self.login()
        with patch('security.resend_email') as sender:
            self.post('/profile', {'name': 'Updated User', 'email': 'updated@example.com', 'password': self.password})
            sender.assert_not_called()
        with self.app.app_context():
            rows = self.app.portal_db().execute('SELECT * FROM email_outbox WHERE user_id=1').fetchall()
            self.assertEqual({row['recipient'] for row in rows}, {'u1@example.com', 'updated@example.com'})
            message_id = rows[0]['id']
        self.assertEqual(self.client.get('/email-preview/' + str(message_id)).status_code, 404)
        other = self.app.test_client()
        self.login(2, other)
        self.assertEqual(other.get('/email-preview/' + str(message_id)).status_code, 404)

    def test_delivery_failure_is_reported_and_does_not_activate_account(self):
        self.app.config['MAIL_MODE'] = 'resend'
        with patch('security.resend_email', side_effect=RuntimeError('Email delivery is unavailable')):
            self.begin_registration()
        response = self.client.get('/register/verify')
        self.assertIn(b'Email delivery is unavailable', response.data)
        with self.app.app_context():
            db = self.app.portal_db()
            self.assertEqual(db.execute('SELECT state FROM email_outbox').fetchone()[0], 'failed')
            self.assertIsNone(db.execute("SELECT id FROM users WHERE username='newuser'").fetchone())
            db.execute('UPDATE registrations SET last_sent=0')
            db.commit()
        with patch('security.resend_email', side_effect=RuntimeError('Email delivery is unavailable')):
            self.client.post('/register/resend', data={'csrf': self.token()})
        self.assertIn(b'could not be sent', self.client.get('/register/verify').data)

    def test_messages_scoped_to_course_and_escaped(self):
        self.login()
        body = '<script>alert(1)</script> See https://example.com/course'
        self.assertEqual(self.post('/messages', {'recipient': '3', 'body': body}).status_code, 302)
        self.assertEqual(self.post('/messages', {'recipient': '2', 'body': 'private'}).status_code, 403)
        self.assertEqual(self.post('/messages', {'recipient': '5', 'body': 'private'}).status_code, 403)
        lecturer = self.app.test_client()
        self.login(3, lecturer)
        response = lecturer.get('/messages')
        self.assertIn(b'&lt;script&gt;', response.data)
        self.assertNotIn(b'<script>', response.data)
        self.assertIn(b'href="https://example.com/course"', response.data)
        other = self.app.test_client()
        self.login(2, other)
        self.assertNotIn(b'alert(1)', other.get('/messages').data)

    def test_unsafe_urls_rejected_in_messages_and_feedback(self):
        self.login()
        for value in ['javascript:alert(1)', 'data:text/html,test', 'file:///secret', 'https://user:pass@example.com', 'https://']:
            self.post('/messages', {'recipient': '3', 'body': value})
        self.upload()
        lecturer = self.app.test_client()
        self.login(3, lecturer)
        self.post('/submissions/1/grade', {'grade': '80', 'feedback': 'javascript:alert(1)'}, lecturer)
        with self.app.app_context():
            db = self.app.portal_db()
            self.assertEqual(db.execute('SELECT count(*) FROM messages').fetchone()[0], 0)
            self.assertIsNone(db.execute('SELECT grade FROM submissions').fetchone()[0])

    def test_profile_and_message_and_feedback_rate_limits(self):
        self.login()
        for _ in range(5):
            self.post('/profile', {'name': 'User One', 'email': 'u1@example.com', 'password': self.password})
        self.assertEqual(self.post('/profile', {'name': 'User One', 'email': 'u1@example.com', 'password': self.password}).status_code, 429)
        for _ in range(10):
            self.post('/messages', {'recipient': '3', 'body': 'Course question'})
        self.assertEqual(self.post('/messages', {'recipient': '3', 'body': 'One more'}).status_code, 429)
        self.upload()
        lecturer = self.app.test_client()
        self.login(3, lecturer)
        for _ in range(20):
            self.post('/submissions/1/grade', {'grade': '80', 'feedback': 'Good'}, lecturer)
        self.assertEqual(self.post('/submissions/1/grade', {'grade': '80', 'feedback': 'Good'}, lecturer).status_code, 429)

    def test_scanner_failure_or_detection_never_saves_file(self):
        self.login()
        def reject(_data):
            raise ScanRejected('File scanning is unavailable.')
        self.app.config['FILE_SCANNER'] = reject
        self.upload()
        with self.app.app_context():
            self.assertEqual(self.app.portal_db().execute('SELECT count(*) FROM submissions').fetchone()[0], 0)
        self.assertEqual(list(__import__('pathlib').Path(self.app.config['UPLOADS']).iterdir()), [])

    def test_clamd_protocol_accepts_only_complete_clean_result(self):
        config = {'CLAMAV_HOST': '127.0.0.1', 'CLAMAV_PORT': 3310}
        for reply, allowed in [(b'stream: OK\0', True), (b'stream: Test-Signature FOUND\0', False),
                               (b'stream: OK', False), (b'stream: ERROR\0', False)]:
            connection = MagicMock()
            connection.__enter__.return_value = connection
            connection.recv.side_effect = [reply, b'']
            with patch('integrations.socket.create_connection', return_value=connection):
                if allowed:
                    scan_upload(b'assignment', config)
                    self.assertEqual(connection.sendall.call_args_list[0].args[0], b'zINSTREAM\0')
                else:
                    with self.assertRaises(ScanRejected):
                        scan_upload(b'assignment', config)
        with patch('integrations.socket.create_connection', side_effect=OSError('offline')):
            with self.assertRaises(ScanRejected):
                scan_upload(b'assignment', config)

    def test_resend_adapter_is_opt_in_and_uses_idempotency(self):
        config = {'MAIL_MODE': 'preview', 'MAIL_FROM': 'Campus <onboarding@resend.dev>', 'RESEND_API_KEY': 'test-only-key'}
        with patch('integrations.requests.post') as network:
            with self.assertRaises(RuntimeError):
                resend_email(config, 'test@example.com', 'Test', '<p>Test</p>', 'id1')
            network.assert_not_called()
            config['MAIL_MODE'] = 'resend'
            network.return_value.status_code = 200
            network.return_value.content = b'{"id":"mail-id"}'
            resend_email(config, 'test@example.com', 'Test', '<p>Test</p>', 'id1')
            self.assertEqual(network.call_args.args[0], 'https://api.resend.com/emails')
            kwargs = network.call_args.kwargs
            self.assertFalse(kwargs['allow_redirects'])
            self.assertTrue(kwargs['verify'])
            self.assertEqual(kwargs['headers']['Idempotency-Key'], 'campus-id1')
            self.assertEqual(json.loads(kwargs['data'])['to'], ['test@example.com'])
            network.return_value.status_code = 403
            with self.assertRaises(RuntimeError):
                resend_email(config, 'test@example.com', 'Test', '<p>Test</p>', 'id1')

if __name__ == '__main__':
    unittest.main()
