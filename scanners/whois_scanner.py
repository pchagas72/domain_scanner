import shutil
import socket
import requests
import whoisdomain as whois
from utils.helper import log_info, log_error, log_success

def get_whois_and_ip_info(domain, ipinfo_api_key, helper):
    """Performs WHOIS/IP lookup and returns results as a dictionary."""
    if helper is not None:
        log_info(f'\n--- Performing WHOIS and IP Lookup for {domain} ---', helper)

    if shutil.which('whois') is None:
        message = 'The whois command is not installed. Install the system whois package and retry.'
        log_error(message, helper)
        return {'error': message}

    results = {}
    try:
        query = whois.query(domain)
        if not query:
            message = f'WHOIS query failed for {domain}.'
            log_error(message, helper)
            return {'error': message}

        results['whois'] = {
            'owner': query.owner,
            'registrar': query.registrar,
            'creation_date': str(query.creation_date),
            'last_updated': str(query.last_updated),
            'expiration_date': str(query.expiration_date),
            'name_servers': query.name_servers,
            'emails': query.emails
        }

        if helper is not None:
            log_info('\n\n**WHOIS Information:**', helper)
            for key, value in results['whois'].items():
                log_info(f"  {key.replace('_', ' ').title()}: {value}", helper)

        if ipinfo_api_key and query.name_servers:
            results['ipinfo'] = []
            if helper is not None:
                log_info('\n**IPINFO scan results:**', helper)
            for server in query.name_servers:
                try:
                    ip_addr = socket.gethostbyname(server)
                    url = f'https://ipinfo.io/{ip_addr}/json?token={ipinfo_api_key}'
                    response = requests.get(url, timeout=5)
                    response.raise_for_status()
                    data = response.json()
                    results['ipinfo'].append(data)
                    log_success(f"  Geolocation - {server} ({ip_addr}): {data.get('city')}, {data.get('country')}", helper)
                except (socket.gaierror, requests.RequestException):
                    pass
        return results
    except Exception as e:
        message = f'An error occurred during WHOIS lookup: {e}'
        log_error(message, helper)
        return {'error': message}
