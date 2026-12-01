import hashlib
import hmac
import re
import secrets
import time


FIELD = re.compile(r'\s*([\w-]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^,\s"]+))\s*(,|$)')


def digest(value):
    return hashlib.md5(value.encode('utf-8'), usedforsecurity=False).hexdigest()


def fields(header):
    scheme, _, value = header.partition(' ')
    if scheme.lower() != 'digest':
        return {}
    result = {}
    position = 0
    while position < len(value):
        match = FIELD.match(value, position)
        if not match or match[1].lower() in result:
            return {}
        result[match[1].lower()] = re.sub(r'\\(.)', r'\1', match[2]) if match[2] is not None else match[3]
        position = match.end()
    return result


class DigestAuth:
    def __init__(self, settings, users):
        self.realm = settings['realm']
        self.ttl = settings['nonce_ttl_seconds']
        self.users = users
        self.secret = secrets.token_bytes(32)
        self.counts = {}

    def _signature(self, payload):
        return hmac.digest(self.secret, payload.encode('ascii'), 'sha256').hex()

    def challenge(self, stale=False):
        payload = f'{int(time.time())}.{secrets.token_hex(12)}'
        realm = self.realm.replace('\\', '\\\\').replace('"', '\\"')
        return (f'Digest realm="{realm}", nonce="{payload}.{self._signature(payload)}", '
                f'algorithm=MD5, qop="auth"' + (', stale=true' if stale else ''))

    def verify(self, header, username, method, uri):
        data = fields(header)
        password = self.users.get(username)
        if (password is None or data.get('username') != username or data.get('realm') != self.realm
                or data.get('uri') != uri or data.get('algorithm', 'MD5').upper() != 'MD5'
                or data.get('qop') != 'auth' or not data.get('cnonce')
                or not re.fullmatch(r'[a-fA-F0-9]{8}', data.get('nc', ''))
                or not re.fullmatch(r'[a-fA-F0-9]{32}', data.get('response', ''))):
            return 'invalid'
        nonce = data.get('nonce', '')
        if not re.fullmatch(r'[0-9]{1,12}\.[0-9a-f]{24}\.[0-9a-f]{64}', nonce):
            return 'invalid'
        payload, signature = nonce.rsplit('.', 1)
        if not hmac.compare_digest(signature, self._signature(payload)):
            return 'invalid'
        expires = int(payload.split('.')[0]) + self.ttl
        ha1 = digest(f'{username}:{self.realm}:{password}')
        ha2 = digest(f'{method}:{uri}')
        expected = digest(f"{ha1}:{nonce}:{data['nc']}:{data['cnonce']}:auth:{ha2}")
        if not hmac.compare_digest(data['response'].lower(), expected):
            return 'invalid'
        if time.time() >= expires:
            return 'stale'
        key = nonce, username, data['cnonce']
        count = int(data['nc'], 16)
        if count <= self.counts.get(key, (0, 0))[0]:
            return 'invalid'
        self.counts[key] = count, expires
        return 'ok'

    def cleanup(self):
        now = time.time()
        self.counts = {key: record for key, record in self.counts.items() if record[1] > now}
