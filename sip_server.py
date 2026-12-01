import argparse
import json
import logging
import re
import secrets
import socket
import time
from ipaddress import ip_address
from pathlib import Path

from auth import DigestAuth
from proxy import Proxy
from registrar import Registrar
from sip_message import Message, address, host_port, name_uri, normalize_host, parameter, split_host_port


LOG = logging.getLogger('sip')
VERSION = 'v1.02'
ADDRESS_FAMILIES = {'ipv4': socket.AF_INET, 'ipv6': socket.AF_INET6}
ALLOW = 'REGISTER, OPTIONS, INVITE, ACK, CANCEL, BYE'
REASONS = {100: 'Trying', 200: 'OK', 400: 'Bad Request', 401: 'Unauthorized',
           403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed',
           407: 'Proxy Authentication Required', 408: 'Request Timeout',
           423: 'Interval Too Brief', 481: 'Call/Transaction Does Not Exist',
           483: 'Too Many Hops', 500: 'Server Internal Error'}


def load_config(path):
    def text(section, key):
        value = section[key]
        if not isinstance(value, str) or not value or any(ord(char) < 32 for char in value):
            raise ValueError(f'{key} must be a nonempty string without control characters')
        return value

    def integer(section, key, lower, upper):
        value = section[key]
        if type(value) is not int or not lower <= value <= upper:
            raise ValueError(f'{key} must be an integer from {lower} to {upper}')

    def boolean(section, key):
        if type(section[key]) is not bool:
            raise ValueError(f'{key} must be true or false')

    config = json.loads(path.read_text(encoding='utf-8'))
    server, auth, registrar, logs = (config[key] for key in ('server', 'auth', 'registrar', 'logging'))
    server.setdefault('address_family', 'ipv4')
    family = text(server, 'address_family')
    if family not in ADDRESS_FAMILIES:
        raise ValueError('address_family must be ipv4 or ipv6')
    for key in ('host', 'advertised_host', 'domain'):
        value = text(server, key)
        try:
            literal = ip_address(value)
        except ValueError:
            if not re.fullmatch(r'[a-zA-Z0-9.-]+', value):
                raise ValueError(f'{key} must be an unbracketed IP address or hostname') from None
            continue  # Hostname; the listener resolves it in the selected family.
        if '%' in value:
            raise ValueError(f'{key} does not support IPv6 scope IDs')
        if key != 'domain' and literal.version != int(family[-1]):
            raise ValueError(f'{key} must match address_family {family}')
        if key == 'advertised_host' and literal.is_unspecified:
            raise ValueError('advertised_host must be reachable by clients')
    integer(server, 'port', 1, 65535)
    if server['transport'] != 'udp':
        raise ValueError('only UDP is supported')
    boolean(auth, 'enabled')
    text(auth, 'realm')
    integer(auth, 'nonce_ttl_seconds', 1, 86400)
    integer(registrar, 'min_expires', 1, 86400)
    integer(registrar, 'max_expires', registrar['min_expires'], 86400)
    integer(registrar, 'default_expires', registrar['min_expires'], registrar['max_expires'])
    integer(registrar, 'cleanup_interval_seconds', 1, 3600)
    boolean(logs, 'log_sip_messages')
    if text(logs, 'level').upper() not in {'DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'}:
        raise ValueError('invalid logging level')
    users = {}
    if not isinstance(config['users'], list) or not config['users']:
        raise ValueError('users must be a nonempty list')
    for entry in config['users']:
        username = text(entry, 'username')
        if username in users or not re.fullmatch(r'[a-zA-Z0-9_.+-]+', username):
            raise ValueError(f'invalid or duplicate username: {username!r}')
        users[username] = text(entry, 'password')
        if 'expires_seconds' in entry:
            integer(entry, 'expires_seconds', registrar['min_expires'], registrar['max_expires'])
    return config, users


class SipServer:
    def __init__(self, sock, config, users):
        self.socket = sock
        self.config = config
        self.users = users
        server = config['server']
        self.hosts = {normalize_host(server[key]) for key in ('domain', 'host', 'advertised_host')}
        if self.hosts & {'127.0.0.1', '::1'}:
            self.hosts.add('localhost')
        account_expiries = {entry['username']: entry['expires_seconds'] for entry in config['users']
                            if 'expires_seconds' in entry}
        self.registrar = Registrar(config['registrar'], account_expiries)
        self.auth = DigestAuth(config['auth'], users) if config['auth']['enabled'] else None
        self.proxy = Proxy(self, host_port(normalize_host(server['advertised_host']), server['port']))

    def local_host(self, host):
        return host in self.hosts

    def log_message(self, direction, message, endpoint):
        if self.config['logging']['log_sip_messages']:
            LOG.info('%s %s %s Call-ID=%r', direction, endpoint, message.start, message.get('Call-ID'))

    def send(self, message, destination):
        self.log_message('TX', message, destination)
        try:
            self.socket.sendto(message.encode(), destination)
        except OSError as error:
            LOG.warning('Send to %s failed: %s', destination, error)

    def respond(self, transaction, status, extra=()):
        request = transaction.request
        vias = request.values('Via')
        to = request.get('To')
        if status != 100 and not parameter(to, 'tag'):
            to += ';tag=' + secrets.token_hex(8)
        headers = [('Via', value) for value in vias]
        headers.extend([('From', request.get('From')), ('To', to),
                        ('Call-ID', request.get('Call-ID')), ('CSeq', request.get('CSeq'))])
        headers.extend(extra)
        response = Message(f'SIP/2.0 {status} {REASONS[status]}', headers)
        self.proxy.reply(transaction, response)

    def authorize(self, transaction, username, method, uri):
        if self.auth is None:
            return True
        registration = method == 'REGISTER'
        request_header = 'Authorization' if registration else 'Proxy-Authorization'
        result = self.auth.verify(transaction.request.get(request_header), username, method, uri)
        if result == 'ok':
            return True
        status, header = (401, 'WWW-Authenticate') if registration else (407, 'Proxy-Authenticate')
        self.respond(transaction, status, [(header, self.auth.challenge(stale=result == 'stale'))])
        return False

    @staticmethod
    def _source_via(request, source):
        vias = request.values('Via')
        if not vias:
            raise ValueError('missing Via')
        sent_by, *params = vias[0].split(';')
        parts = sent_by.split()
        if len(parts) != 2 or parts[0].upper() != 'SIP/2.0/UDP':
            raise ValueError('invalid Via')
        sent_host, _ = split_host_port(parts[1])
        source_host = normalize_host(source[0])
        wants_rport = any(item.strip().lower() == 'rport' for item in params)
        params = [item for item in params if item.strip().split('=', 1)[0].lower() not in ('received', 'rport')]
        if wants_rport or sent_host != source_host:
            params.append(f'received={source_host}')
        if wants_rport:
            params.append(f'rport={source[1]}')
        vias[0] = ';'.join([sent_by, *params])
        request.replace_values('Via', vias)

    def _request(self, request, source):
        method, uri, _ = request.start.split()
        if request.cseq[1] != method or any(len(request.all(name)) != 1 or not request.get(name)
                                           for name in ('From', 'To', 'Call-ID', 'CSeq')):
            raise ValueError('missing or ambiguous transaction headers')
        self._source_via(request, source)
        max_forwards = request.get('Max-Forwards', '70')
        valid_hops = re.fullmatch(r'[0-9]{1,3}', max_forwards)
        hops = int(max_forwards) if valid_hops else 0
        if method == 'ACK':
            return self.proxy.ack(request, source, uri, hops)
        transaction = self.proxy.begin(request, source, method)
        if transaction is None:
            return
        if not valid_hops or hops > 255:
            self.respond(transaction, 400)
            return
        try:
            self._dispatch(transaction, method, uri, hops)
        except ValueError:
            self.respond(transaction, 400)

    def _dispatch(self, transaction, method, uri, hops):
        request = transaction.request
        if method == 'OPTIONS':
            self.respond(transaction, 200, [('Allow', ALLOW)])
        elif method == 'REGISTER':
            _, target_host = address(uri)
            user, host = address(name_uri(request.get('To')))
            if not self.local_host(host) or not self.local_host(target_host) or user not in self.users:
                self.respond(transaction, 404)
            elif self.authorize(transaction, user, method, uri):
                status, headers = self.registrar.register(user, request, transaction.source)
                self.respond(transaction, status, headers)
        elif method in ('INVITE', 'CANCEL', 'BYE'):
            if not hops:
                self.respond(transaction, 483)
                return
            if method == 'INVITE' and not parameter(request.get('To'), 'tag'):
                user, host = address(name_uri(request.get('From')))
                if not self.local_host(host):
                    self.respond(transaction, 403)
                    return
                if not self.authorize(transaction, user, method, uri):
                    return
            self.proxy.forward(request, transaction, method, uri, hops)
        else:
            self.respond(transaction, 405, [('Allow', ALLOW)])

    def serve(self):
        cleanup_interval = self.config['registrar']['cleanup_interval_seconds']
        next_cleanup = time.monotonic() + cleanup_interval
        self.socket.settimeout(0.2)
        while True:
            try:
                packet, source = self.socket.recvfrom(65535)
            except socket.timeout:
                pass
            else:
                if packet == b'\r\n\r\n':
                    self.socket.sendto(b'\r\n', source)
                elif packet != b'\r\n':
                    try:
                        message = Message.parse(packet)
                        self.log_message('RX', message, source)
                        if message.start.startswith('SIP/2.0 '):
                            self.proxy.response(message, source)
                        else:
                            self._request(message, source)
                    except ValueError as error:
                        LOG.debug('Discarded packet from %s: %s', source, error)
            self.proxy.tick()
            if time.monotonic() >= next_cleanup:
                self.registrar.cleanup()
                if self.auth:
                    self.auth.cleanup()
                next_cleanup = time.monotonic() + cleanup_interval


def main():
    parser = argparse.ArgumentParser(description='Minimal UDP SIP registrar and proxy')
    parser.add_argument('--version', action='version', version=VERSION)
    parser.add_argument('--config', type=Path, default=Path(__file__).with_name('config.json'))
    args = parser.parse_args()
    try:
        config, users = load_config(args.config)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f'Configuration error ({args.config}): {error}\n')
    logging.basicConfig(level=config['logging']['level'].upper(),
                        format='%(asctime)s %(levelname)s %(message)s')
    server = config['server']
    try:
        family = ADDRESS_FAMILIES[server['address_family']]
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((server['host'], server['port']))
            host, port = sock.getsockname()[:2]
            LOG.info('SIP listening on udp://%s (domain %s)', host_port(host, port), server['domain'])
            SipServer(sock, config, users).serve()
    except KeyboardInterrupt:
        LOG.info('SIP server stopped')
    except OSError as error:
        parser.exit(1, f'SIP socket error: {error}\n')


if __name__ == '__main__':
    main()
