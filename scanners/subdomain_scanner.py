import threading
import time
from queue import Queue

import dns.exception
import dns.resolver

from utils.helper import log_error, log_info, log_success

LOOKUP_TIMEOUT = 3


def _scan_subdomain_worker(domain, q, discovered_subdomains, lock, helper):
    """The worker function for the subdomain scanning threads."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = LOOKUP_TIMEOUT
    while True:
        subdomain = q.get()
        try:
            if subdomain is None:
                return
            full_name = f'{subdomain}.{domain}'
            try:
                answers = resolver.resolve(full_name, 'A')
                ip_address = answers[0].to_text() if answers else None
            except dns.exception.DNSException:
                ip_address = None
            if ip_address:
                with lock:
                    discovered_subdomains.append(full_name)
                    log_success(
                        f'[+] Discovered: {full_name.ljust(35)} (IP: {ip_address})',
                        helper,
                    )
        finally:
            q.task_done()


def run_subdomain_scan(domain, wordlist_file, num_threads, helper):
    """Orchestrates the multi-threaded subdomain scan."""
    log_info('\n--- Scanning for Subdomains ---', helper)
    log_info(
        f'[*] Target: {domain} | Wordlist: {wordlist_file} | Threads: {num_threads}',
        helper,
    )

    q = Queue()
    discovered_subdomains = []
    lock = threading.Lock()

    try:
        with open(wordlist_file, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                subdomain = line.strip()
                if subdomain:
                    q.put(subdomain)
    except FileNotFoundError:
        message = f"Wordlist file '{wordlist_file}' not found."
        log_error(message, helper)
        return {'found': [], 'error': message}

    total_subdomains = q.qsize()
    if total_subdomains == 0:
        message = 'Wordlist is empty. Aborting subdomain scan.'
        log_error(message, helper)
        return {'found': [], 'error': message}

    log_info(f'[*] Loaded {total_subdomains} potential subdomains.', helper)
    start_time = time.time()

    worker_count = max(int(num_threads), 1)
    threads = []
    for _ in range(worker_count):
        worker = threading.Thread(
            target=_scan_subdomain_worker,
            args=(domain, q, discovered_subdomains, lock, helper),
        )
        worker.daemon = True
        worker.start()
        threads.append(worker)
    for _ in threads:
        q.put(None)

    q.join()

    discovered_subdomains = sorted(set(discovered_subdomains))
    end_time = time.time()
    log_info('\n--- Subdomain Scan Complete ---', helper)
    log_info(f'Total time taken: {end_time - start_time:.2f} seconds', helper)
    found_count = len(discovered_subdomains)
    found_label = 'subdomain' if found_count == 1 else 'subdomains'
    log_info(f'Discovered {found_count} {found_label}.', helper)

    if discovered_subdomains:
        output_file = f'{domain}_subdomains.txt'
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                for sub in discovered_subdomains:
                    f.write(sub + '\n')
            log_success(f'[+] Subdomain results saved to {output_file}', helper)
        except OSError:
            message = f'Could not write to subdomain output file: {output_file}'
            log_error(message, helper)
            return {'found': discovered_subdomains, 'error': message}

    return {'found': discovered_subdomains}
