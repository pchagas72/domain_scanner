import socket
import threading
from queue import Queue

from utils.helper import log_error, log_info, log_notes, log_success, resolve_domain

# Expand if needed, or add to config file
COMMON_PORTS = [21, 22, 25, 53, 80, 443, 3306, 8080, 8443]
CONNECT_TIMEOUT = 1.0

PORT_NOTES = {
    21: 'Port 21 (FTP) is open. FTP is rarely intended on a public host and is usually unencrypted.',
    22: 'Port 22 (SSH) is open. Confirm remote administration is meant to be reachable.',
    25: 'Port 25 (SMTP) is open. Check that the server is not an open relay.',
    53: 'Port 53 (DNS) is open. An open resolver can be abused for reflection.',
    80: 'Port 80 (HTTP) is open. This is a normal web port.',
    443: 'Port 443 (HTTPS) is open. This is a normal web port.',
    3306: 'Port 3306 (MySQL) is open. Database ports should not be exposed to the network.',
    8080: 'Port 8080 is open. This is often an extra web or admin service.',
    8443: 'Port 8443 is open. This is often an extra HTTPS or admin service.',
}


def port_findings(open_ports):
    """Explain which open ports are ordinary and which deserve a closer look."""
    if not open_ports:
        return ['None of the common ports accepted a connection.']
    notes = []
    for port in sorted(open_ports):
        notes.append(PORT_NOTES.get(port, f'Port {port} is open.'))
    return notes


def _port_worker(target_ip, port_q, open_ports, lock):
    """Worker function for the multi-threaded port scan."""
    while True:
        port = port_q.get()
        try:
            if port is None:
                return
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(CONNECT_TIMEOUT)
            try:
                if sock.connect_ex((target_ip, port)) == 0:
                    with lock:
                        open_ports.append(port)
            except (socket.timeout, TimeoutError, OSError):
                pass
            finally:
                sock.close()
        finally:
            port_q.task_done()


def scan_ports(domain, helper):
    """Scans for common open ports on the target domain using threads."""
    if helper is not None:
        log_info(f'\n--- Scanning Common Ports for {domain} ---', helper)

    # Some domains only answer on www and do not redirect the apex name.
    target_ip, resolved_name = resolve_domain(domain, helper)
    if not target_ip:
        message = f'Hostname could not be resolved for {domain}.'
        log_error(message, helper)
        return {'open': [], 'notes': [], 'error': message}

    if helper is not None:
        if domain != resolved_name:
            log_info(f'[*] Resolved {domain} to {resolved_name} ({target_ip})', helper)
        else:
            log_info(f'[*] Resolved {domain} to IP: {target_ip}', helper)

    port_q = Queue()
    for port in COMMON_PORTS:
        port_q.put(port)

    open_ports = []
    lock = threading.Lock()
    threads = []

    for _ in range(len(COMMON_PORTS)):
        thread = threading.Thread(target=_port_worker, args=(target_ip, port_q, open_ports, lock))
        thread.daemon = True
        thread.start()
        threads.append(thread)
    for _ in threads:
        port_q.put(None)

    port_q.join()

    open_ports = sorted(open_ports)
    notes = port_findings(open_ports)
    if helper is not None:
        if open_ports:
            for port in open_ports:
                log_success(f'  [+] Port {port} is open', helper)
        else:
            log_info(f'[-] No common ports found open for {domain}.', helper)
        log_notes(notes, helper)

    return {'open': open_ports, 'notes': notes}
