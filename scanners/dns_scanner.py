import re

import dns.exception
import dns.resolver

from utils.helper import log_error, log_info, log_notes, log_success

RECORD_TYPES = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME']


def _txt_value(record):
    """Turn a presentation-format TXT record into one string."""
    parts = re.findall(r'"([^"]*)"', record)
    if parts:
        return ''.join(parts)
    return record.strip()


def _is_null_mx(record):
    parts = record.split()
    if len(parts) < 2:
        return False
    return parts[1].rstrip('.') == ''


def _dmarc_policy(text):
    match = re.search(r'(?:^|;)\s*p\s*=\s*([a-zA-Z]+)', text)
    if not match:
        return None
    return match.group(1).lower()


def interpret_dns(domain, records, dmarc_status, dmarc_text):
    """Short notes for the mail records a class writeup usually cares about."""
    notes = []
    txts = [_txt_value(record) for record in records.get('TXT', [])]
    spf = next((text for text in txts if text.lower().startswith('v=spf1')), None)
    if spf is None:
        notes.append('No SPF record. Receivers cannot check which hosts may send mail for this domain.')
    else:
        match = re.search(r'(?:^|\s)([+\-~?])all(?:\s|$)', spf.lower())
        qualifier = match.group(1) if match else None
        if qualifier == '-':
            notes.append('SPF ends in -all, so receivers should reject mail from hosts that SPF does not list.')
        elif qualifier == '~':
            notes.append('SPF ends in ~all (soft fail). Mail from other hosts is suspicious but often still delivered.')
        elif qualifier == '+':
            notes.append('SPF ends in +all, which tells receivers any host may send mail for this domain.')
        elif qualifier == '?':
            notes.append('SPF ends in ?all, so it does not tell receivers to accept or reject other hosts.')
        else:
            notes.append(f'SPF record is present: {spf}')

    mx_records = records.get('MX', [])
    null_mx = [record for record in mx_records if _is_null_mx(record)]
    real_mx = [record for record in mx_records if not _is_null_mx(record)]
    if null_mx and not real_mx:
        notes.append('Null MX (0 .). This domain does not accept mail.')
    elif real_mx:
        notes.append('MX records are published, so this domain accepts mail at those servers.')
    else:
        notes.append('No MX records. Senders will fall back to the domain A or AAAA address.')

    if dmarc_status == 'failed':
        notes.append(f'DMARC lookup for _dmarc.{domain} did not complete.')
    elif dmarc_status == 'record' and dmarc_text:
        policy = _dmarc_policy(dmarc_text)
        if policy == 'reject':
            notes.append('DMARC policy is reject. Mail that fails authentication should be rejected.')
        elif policy == 'quarantine':
            notes.append('DMARC policy is quarantine. Mail that fails authentication should be treated as spam.')
        elif policy == 'none':
            notes.append('DMARC policy is none. Failures are monitored and not blocked.')
        else:
            notes.append(f'DMARC record found: {dmarc_text}')
    else:
        notes.append(
            f'No DMARC record at _dmarc.{domain}. There is no published policy for mail that fails authentication.'
        )
    return notes


def get_dns_records(domain, helper):
    """Queries for various DNS records and returns them as a dictionary."""
    if helper is not None:
        log_info(f'\n--- Querying DNS Records for {domain} ---', helper)

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 10
    resolver.nameservers = ['8.8.8.8', '1.1.1.1']

    dns_results = {}
    errors = []
    for record_type in RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, record_type)
            dns_results[record_type] = [rdata.to_text() for rdata in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            dns_results[record_type] = []
        except dns.exception.DNSException as exc:
            dns_results[record_type] = []
            errors.append(f'{record_type}: {exc.__class__.__name__}')

    dmarc_text = None
    dmarc_status = 'none'
    try:
        answers = resolver.resolve(f'_dmarc.{domain}', 'TXT')
        dmarc_records = [rdata.to_text() for rdata in answers]
        dns_results['DMARC'] = dmarc_records
        if dmarc_records:
            dmarc_text = _txt_value(dmarc_records[0])
            dmarc_status = 'record'
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        dns_results['DMARC'] = []
    except dns.exception.DNSException:
        dns_results['DMARC'] = []
        dmarc_status = 'failed'

    if helper is not None:
        for record_type, records in dns_results.items():
            if records:
                log_success(f'[+] Found {record_type} records:', helper)
                for record in records:
                    log_info(f'  - {record}', helper)
            else:
                log_info(f'[-] No {record_type} records found.', helper)

    notes = interpret_dns(domain, dns_results, dmarc_status, dmarc_text)
    dns_results['notes'] = notes
    log_notes(notes, helper)
    if errors:
        dns_results['error'] = 'DNS lookup failed for ' + ', '.join(errors)
        log_error(dns_results['error'], helper)
    return dns_results
