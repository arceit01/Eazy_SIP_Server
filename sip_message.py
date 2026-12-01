import re
from dataclasses import dataclass
from ipaddress import IPv6Address


COMPACT = dict(v="via", f="from", t="to", i="call-id", m="contact",
               l="content-length", c="content-type", k="supported")
TOKEN = r"[A-Za-z0-9.!%*_+`'~-]+"
LIST_SEPARATOR = re.compile(r'"(?:\\.|[^"\\])*"|<[^>]*>|(,)')
HOST_PORT = r'(\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::([0-9]+))?'
Endpoint = tuple[str, int] | tuple[str, int, int, int]


def header_key(name):
    name = name.lower()
    return COMPACT.get(name, name)


def split_values(value):
    start = 0
    for match in LIST_SEPARATOR.finditer(value):
        if match[1]:
            yield value[start:match.start()].strip()
            start = match.end()
    yield value[start:].strip()


def name_uri(value):
    if '<' in value:
        return value.split('<', 1)[1].split('>', 1)[0].strip()
    return value.split(';', 1)[0].strip()


def parameter(value, name):
    value = value.rsplit('>', 1)[-1]
    match = re.search(rf'(?:^|;)\s*{re.escape(name)}\s*=\s*([^;\s]+)', value, re.I)
    return match[1] if match else ''


def normalize_host(host):
    if ':' in host:
        return str(IPv6Address(host.removeprefix('[').removesuffix(']')))
    return host.lower()


def host_port(host, port):
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def split_host_port(value):
    match = re.fullmatch(HOST_PORT, value)
    if not match:
        raise ValueError('invalid SIP host or port')
    return normalize_host(match[1]), match[2]


def address(uri):
    """Parse the user and host from a SIP URI."""
    match = re.fullmatch(rf'sip:(?:([^\s@<>]+)@)?{HOST_PORT}(?:[;?][^\s<>]*)?', uri, re.I)
    if not match:
        raise ValueError('invalid SIP URI')
    return match[1] or '', normalize_host(match[2])


@dataclass
class Message:
    start: str
    headers: list[tuple[str, str]]
    body: bytes = b''

    @classmethod
    def parse(cls, packet):
        header, separator, body = packet.partition(b'\r\n\r\n')
        if not separator:
            raise ValueError('missing header terminator')
        start, *lines = header.decode('utf-8').split('\r\n')
        if any(re.search(r'[\x00-\x08\x0a-\x1f\x7f]', line) for line in (start, *lines)):
            raise ValueError('invalid control character in headers')
        if not (re.fullmatch(r'SIP/2\.0 [1-6][0-9]{2} [^\r\n]*', start)
                or re.fullmatch(rf'{TOKEN} \S+ SIP/2\.0', start)):
            raise ValueError('invalid start line')
        headers = []
        for line in lines:
            if line.startswith((' ', '\t')) and headers:
                name, previous = headers[-1]
                headers[-1] = name, previous + ' ' + line.strip()
                continue
            name, colon, value = line.partition(':')
            if not colon or not re.fullmatch(TOKEN, name.rstrip()):
                raise ValueError('invalid header')
            headers.append((name.rstrip(), value.strip()))
        message = cls(start, headers, body)
        lengths = message.all('Content-Length')
        if lengths:
            if len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,5}', lengths[0]):
                raise ValueError('invalid Content-Length')
            length = int(lengths[0])
            if length > len(body):
                raise ValueError('truncated body')
            message.body = body[:length]
        return message

    def all(self, name):
        key = header_key(name)
        return [value for field, value in self.headers if header_key(field) == key]

    def get(self, name, default=''):
        return next(iter(self.all(name)), default)

    def values(self, name):
        return [part for value in self.all(name) for part in split_values(value)]

    def remove(self, name):
        key = header_key(name)
        self.headers = [(field, value) for field, value in self.headers
                        if header_key(field) != key]

    def replace_values(self, name, values):
        self.remove(name)
        self.headers.extend((name, value) for value in values)

    def encode(self):
        lines = [self.start, *(f'{name}: {value}' for name, value in self.headers
                               if header_key(name) != 'content-length'),
                 f'Content-Length: {len(self.body)}', '', '']
        return '\r\n'.join(lines).encode('utf-8') + self.body

    @property
    def cseq(self):
        number, method = self.get('CSeq').split()
        if not re.fullmatch(r'[0-9]{1,10}', number) or int(number) >= 2**31:
            raise ValueError('invalid CSeq')
        return int(number), method
