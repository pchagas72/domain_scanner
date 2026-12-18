import os
import re

import dns.exception
import dns.resolver
from dotenv import dotenv_values


class Helper:
    def __init__(self):
        self.color_green = '\033[92m'
        self.color_yellow = '\033[93m'
        self.color_blue = '\033[94m'
        self.color_red = '\033[91m'
        self.color_reset_colors = '\033[0m'
        self.color_bold = '\033[1m'
        self.config = {}
        self.output_path = None

    def set_output(self, path):
        """Start a new output file for this run. Later log lines append to it."""
        try:
            with open(path, 'w', encoding='utf-8'):
                pass
        except OSError as e:
            print(
                f'{self.color_red}[-] Critical Error: Could not write to output file {path}: {e}{self.color_reset_colors}'
            )
            self.output_path = None
            return False
        self.output_path = path
        return True

    def log(self, message: str, color: str = ''):
        """Prints to console and writes to an output file if specified."""
        log_message = f'{color}{message}{self.color_reset_colors}'
        print(log_message)

        if self.output_path:
            clean_message = re.sub(r'\033\[[0-9;]*m', '', message)
            try:
                with open(self.output_path, 'a', encoding='utf-8') as f:
                    f.write(clean_message + '\n')
            except IOError as e:
                print(
                    f'{self.color_red}[-] Critical Error: Could not write to output file {self.output_path}: {e}{self.color_reset_colors}'
                )

    def read_config_env(self, config_path: str):
        """Loads configuration from a .env file."""
        if os.path.exists(config_path):
            self.log(
                f'[*] Loading configuration from: {config_path}',
                self.color_yellow,
            )
            self.config = dotenv_values(config_path)
        else:
            self.log(
                f'[-] Config file not found at: {config_path}. Using command-line args and defaults.',
                self.color_red,
            )


def _resolve_ipv4(name, timeout):
    """Resolve one A record, giving up after `timeout` seconds."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    try:
        answers = resolver.resolve(name, 'A')
    except dns.exception.DNSException:
        return None
    if not answers:
        return None
    return answers[0].to_text()


def resolve_domain(domain, helper=None, timeout=5):
    """
    Tries to resolve a domain to an IP. If it fails, prepends 'www.' and tries again.
    Returns the IP address and the name that was successfully resolved.
    """
    ip_addr = _resolve_ipv4(domain, timeout)
    if ip_addr:
        return ip_addr, domain

    www_domain = f'www.{domain}'
    log_warning(f'Could not resolve {domain}, trying {www_domain}', helper)
    ip_addr = _resolve_ipv4(www_domain, timeout)
    if ip_addr:
        return ip_addr, www_domain
    return None, None


def log_info(message, helper):
    if helper is not None:
        helper.log(message, helper.color_blue)


def log_error(message, helper):
    if helper is not None:
        helper.log(message, helper.color_red)


def log_warning(message, helper):
    if helper is not None:
        helper.log(message, helper.color_yellow)


def log_success(message, helper):
    if helper is not None:
        helper.log(message, helper.color_green)


def log_notes(notes, helper):
    """Print a short interpretation after the raw scan results."""
    if not notes or helper is None:
        return
    log_warning('What this means:', helper)
    for note in notes:
        log_warning(f'  - {note}', helper)
