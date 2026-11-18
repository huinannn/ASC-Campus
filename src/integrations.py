"""External adapters. Mail defaults to preview; no credentials are stored here."""
import json
import logging
import socket
import ssl
import struct
from urllib.parse import urlsplit

import requests

try:
    import certifi
except ImportError:  # fall back to the system trust store
    certifi = None


def tls_context():
    """Verified TLS context. Some Python builds (e.g. MSYS2) ship without a CA list, so use certifi's."""
    return ssl.create_default_context(cafile=certifi.where() if certifi else None)
import re


class ScanRejected(Exception):
    pass


def scan_upload(data, config):
    """Only an explicit clean INSTREAM response permits saving an upload."""
    if callable(config.get('FILE_SCANNER')):
        return config['FILE_SCANNER'](data)
    try:
        with socket.create_connection((config['CLAMAV_HOST'], config['CLAMAV_PORT']), timeout=10) as client:
            client.settimeout(15)
            client.sendall(b'zINSTREAM\0')
            for start in range(0, len(data), 65536):
                chunk = data[start:start + 65536]
                client.sendall(struct.pack('!I', len(chunk)) + chunk)
            client.sendall(struct.pack('!I', 0))
            reply = bytearray()
            while b'\0' not in reply and len(reply) < 4096:
                chunk = client.recv(1024)
                if not chunk:
                    break
                reply.extend(chunk)
        if b'\0' not in reply:
            raise ScanRejected('The scanner returned an incomplete result. Your file was not saved.')
        result = bytes(reply).split(b'\0', 1)[0]
        if result == b'stream: OK':
            return
        if result.endswith(b' FOUND'):
            raise ScanRejected('The scanner detected unsafe content. The file was not saved.')
        raise ScanRejected('The file could not be confirmed safe. Please try again later.')
    except OSError as error:
        raise ScanRejected('File scanning is unavailable. Your file was not saved; contact your course coordinator.') from error


def valid_email(value):
    return len(value) <= 160 and bool(re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', value))


def valid_web_url(value):
    try:
        parsed = urlsplit(value)
        return (parsed.scheme.lower() in ('https', 'http') and bool(parsed.hostname)
                and parsed.username is None and parsed.password is None
                and not re.search(r'[\x00-\x20\\<>]', value)
                and (parsed.port is None or 1 <= parsed.port <= 65535))
    except ValueError:
        return False


def safe_message(value):
    if any(ord(c) < 32 and c not in '\r\n' for c in value):
        return False
    for match in re.finditer(r'\b[a-zA-Z][a-zA-Z0-9+.-]*:[^\s<>]+', value):
        if not valid_web_url(match.group(0)):
            return False
    return True


def message_parts(value):
    """Return text/link segments, leaving all HTML escaping to Jinja."""
    pieces = []
    start = 0
    for match in re.finditer(r'https?://[^\s<>]+', value, flags=re.I):
        pieces.append({'text': value[start:match.start()], 'url': None})
        candidate = match.group(0)
        pieces.append({'text': candidate, 'url': candidate if valid_web_url(candidate) else None})
        start = match.end()
    pieces.append({'text': value[start:], 'url': None})
    return pieces


RESEND_URL = 'https://api.resend.com/emails'  # constant: never built from user or request data


def resend_email(config, recipient, subject, html, key, text=None):
    """Called only when PORTAL_MAIL_MODE=resend is explicitly configured."""
    if config['MAIL_MODE'] != 'resend':
        raise RuntimeError('Outbound delivery is disabled in preview mode')
    if not config.get('RESEND_API_KEY') or not config.get('MAIL_FROM'):
        raise RuntimeError('Email sender configuration is missing')
    payload = json.dumps({'from': config['MAIL_FROM'], 'to': [recipient], 'subject': subject, 'html': html,
                          **({'text': text} if text else {})}).encode()
    headers = {'Authorization': 'Bearer ' + config['RESEND_API_KEY'], 'Content-Type': 'application/json',
               'Idempotency-Key': 'campus-' + key, 'User-Agent': 'CampusPortal/1.0'}
    try:
        response = requests.post(RESEND_URL, data=payload, headers=headers, timeout=10,
                                 verify=certifi.where() if certifi else True, allow_redirects=False)
        if response.status_code >= 300:
            logging.getLogger('portal.mail').warning('Email delivery failed (HTTP %s). Check sender configuration.', response.status_code)
            raise RuntimeError('Email delivery is unavailable')
        result = json.loads(response.content[:16384])
        if not isinstance(result, dict) or not result.get('id'):
            raise RuntimeError('Email service returned an invalid response')
    except (requests.RequestException, ValueError) as error:
        logging.getLogger('portal.mail').warning('Email delivery is unavailable (network or response error).')
        # Never echo provider payloads, tokens or recipient details to logs/UI.
        raise RuntimeError('Email delivery is unavailable') from error


def smtp_email(config, recipient, subject, html, key, text=None):
    """Send through an SMTP server (e.g. Gmail with an app password) over verified TLS."""
    import smtplib
    from email.message import EmailMessage
    from email.utils import make_msgid
    host, user, password = config.get('SMTP_HOST'), config.get('SMTP_USER'), config.get('SMTP_PASSWORD')
    if not host or not user or not password:
        raise RuntimeError('Email sender configuration is missing')
    message = EmailMessage()
    sender = config.get('MAIL_FROM') or ''
    # Gmail only sends as the signed-in account, so ignore the Resend test sender here.
    message['From'] = sender if sender and 'resend.dev' not in sender else f'Campus <{user}>'
    message['To'] = recipient
    message['Subject'] = subject
    message['Message-ID'] = make_msgid('campus-' + key[:12])
    message.set_content(text or 'Open this email in an HTML-capable mail app to read it.')
    message.add_alternative(html, subtype='html')
    try:
        with smtplib.SMTP(host, int(config.get('SMTP_PORT') or 587), timeout=15) as server:
            server.starttls(context=tls_context())
            server.login(user, password)
            server.send_message(message)
    except smtplib.SMTPAuthenticationError as error:
        logging.getLogger('portal.mail').warning('SMTP login failed. Check SMTP_USER and the app password.')
        raise RuntimeError('Email delivery is unavailable') from error
    except (smtplib.SMTPException, OSError) as error:
        logging.getLogger('portal.mail').warning('SMTP delivery failed (%s).', type(error).__name__)
        raise RuntimeError('Email delivery is unavailable') from error


MAX_UPLOAD = 5 * 1024 * 1024


def valid_pdf(data):
    return data.startswith(b'%PDF-') and b'%%EOF' in data[-1024:]


def valid_docx(data):
    """A real Word document: a ZIP with the Word parts, no macros, no path tricks and no zip bomb."""
    import io
    import zipfile
    if not data.startswith(b'PK\x03\x04'):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            names = {e.filename for e in entries}
            if len(entries) > 1000 or sum(e.file_size for e in entries) > 50 * 1024 * 1024:
                return False
            if any(n.startswith(('/', '\\')) or '..' in n.replace('\\', '/').split('/') for n in names):
                return False
            if not {'[Content_Types].xml', 'word/document.xml'} <= names or 'word/vbaProject.bin' in names:
                return False
            return b'macroEnabled' not in archive.read('[Content_Types].xml')
    except (zipfile.BadZipFile, KeyError, RuntimeError, ValueError):
        return False


def valid_submission(name, data):
    """Only PDF and Word (.docx) files whose contents match their extension."""
    if not data or len(data) > MAX_UPLOAD:
        return False
    lowered = name.lower()
    if lowered.endswith('.pdf'):
        return valid_pdf(data)
    if lowered.endswith('.docx'):
        return valid_docx(data)
    return False


def _pdf_escape(text):
    return text.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')


def make_pdf(lines):
    """A small, valid one-page PDF with the given text lines (used for demo submissions)."""
    stream = ['BT', '/F1 12 Tf', '72 760 Td', '16 TL']
    for line in lines:
        stream.append(f'({_pdf_escape(line)}) Tj T*')
    stream.append('ET')
    content = '\n'.join(stream).encode('latin-1', 'replace')
    objects = [b'<< /Type /Catalog /Pages 2 0 R >>',
               b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
               b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
               b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
               b'<< /Length ' + str(len(content)).encode() + b' >>\nstream\n' + content + b'\nendstream']
    out = bytearray(b'%PDF-1.4\n')
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f'{number} 0 obj\n'.encode() + body + b'\nendobj\n'
    xref = len(out)
    out += f'xref\n0 {len(objects) + 1}\n0000000000 65535 f \n'.encode()
    for offset in offsets:
        out += f'{offset:010d} 00000 n \n'.encode()
    out += f'trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n'.encode()
    return bytes(out)


def make_docx(lines):
    """A small, valid Word document with one paragraph per line (used for demo submissions)."""
    import io
    import zipfile
    from xml.sax.saxutils import escape
    body = ''.join(f'<w:p><w:r><w:t xml:space="preserve">{escape(line)}</w:t></w:r></w:p>' for line in lines)
    parts = {
        '[Content_Types].xml': '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                               '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                               '<Default Extension="xml" ContentType="application/xml"/>'
                               '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        '_rels/.rels': '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                       '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
        'word/document.xml': '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                             f'<w:body>{body}</w:body></w:document>',
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, text in parts.items():
            archive.writestr(name, text)
    return buffer.getvalue()
