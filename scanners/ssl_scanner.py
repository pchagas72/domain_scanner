import datetime
import socket
import ssl

from utils.helper import log_error, log_info, log_notes, resolve_domain


def _parse_cert_time(value):
    if not value:
        return None
    text = ' '.join(value.strip().split())
    if text.endswith(' GMT'):
        text = text[:-4].strip()
    try:
        parsed = datetime.datetime.strptime(text, '%b %d %H:%M:%S %Y')
    except ValueError:
        return None
    return parsed.replace(tzinfo=datetime.timezone.utc)


def _day_phrase(count, suffix):
    unit = 'day' if abs(count) == 1 else 'days'
    return f'{count} {unit}{suffix}'


def certificate_lifetime(valid_from, valid_until, now=None):
    """Return days until expiry and a one-line reading of that lifetime."""
    starts = _parse_cert_time(valid_from)
    expires = _parse_cert_time(valid_until)
    if expires is None:
        return None, []

    now = now or datetime.datetime.now(datetime.timezone.utc)
    notes = []
    if starts is not None and now < starts:
        notes.append('Certificate is not valid yet.')

    days = (expires - now).days
    if days < 0:
        notes.append(f'Certificate expired {_day_phrase(abs(days), " ago")}.')
    elif days == 0:
        notes.append('Certificate expires today.')
    elif days <= 30:
        notes.append(f'Certificate expires in {_day_phrase(days, "")}.')
    else:
        notes.append(f'Certificate remains valid for {_day_phrase(days, "")}.')
    return days, notes


def get_ssl_certificate_info(hostname, port=443, helper=None):
    """Gets SSL certificate details and returns them as a dictionary."""
    if helper is not None:
        log_info(f'\n--- Scanning SSL Certificate for {hostname} ---', helper)

    _, resolved_name = resolve_domain(hostname, helper)
    if not resolved_name:
        error_msg = f'Could not resolve hostname {hostname}'
        log_error(error_msg, helper)
        return {'error': error_msg}

    try:
        context = ssl.create_default_context()
        with socket.create_connection((resolved_name, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=resolved_name) as ssock:
                cert = ssock.getpeercert()

                subject = dict(x[0] for x in cert.get('subject', []))
                issuer = dict(x[0] for x in cert.get('issuer', []))
                valid_from = cert.get('notBefore')
                valid_until = cert.get('notAfter')
                days_remaining, notes = certificate_lifetime(valid_from, valid_until)

                cert_data = {
                    'subject': subject.get('commonName', 'N/A'),
                    'issuer': issuer.get('commonName', 'N/A'),
                    'valid_from': valid_from,
                    'valid_until': valid_until,
                    'days_remaining': days_remaining,
                    'notes': notes,
                }

                if helper is not None:
                    log_info('\n**SSL Certificate Details:**', helper)
                    log_info(f"  Subject: {cert_data['subject']}", helper)
                    log_info(f"  Issuer: {cert_data['issuer']}", helper)
                    log_info(f"  Valid From: {cert_data['valid_from']}", helper)
                    log_info(f"  Valid Until: {cert_data['valid_until']}", helper)
                    log_notes(notes, helper)

                return cert_data
    except Exception as e:
        error_msg = f'SSL scan error for {resolved_name}: {e}'
        log_error(error_msg, helper)
        return {'error': error_msg}
