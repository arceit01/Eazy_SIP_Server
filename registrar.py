import math
import time
from dataclasses import dataclass

from sip_message import Endpoint, address, name_uri, parameter


@dataclass
class Binding:
    contact: str
    uri: str
    endpoint: Endpoint
    call_id: str
    cseq: int
    expires_at: float


class Registrar:
    def __init__(self, settings, account_expiries):
        self.default = settings['default_expires']
        self.account_expiries = account_expiries
        self.minimum = settings['min_expires']
        self.maximum = settings['max_expires']
        self.bindings = {}

    def lookup(self, user):
        binding = self.bindings.get(user)
        if binding and binding.expires_at > time.monotonic():
            return binding
        return None

    def cleanup(self):
        for user in list(self.bindings):
            if not self.lookup(user):
                del self.bindings[user]

    def register(self, user, request, endpoint):
        contacts = request.values('Contact')
        if len(contacts) > 1 or (contacts and not contacts[0]):
            return 400, []
        if contacts:
            contact = contacts[0]
            wildcard = contact == '*'
            limit = self.account_expiries.get(user, self.default)
            expires = parameter(contact, 'expires') or request.get('Expires', str(limit))
            if not (expires.isascii() and expires.isdecimal() and len(expires) <= 10):
                return 400, []
            expires = int(expires)
            if wildcard and expires != 0:
                return 400, []
            if 0 < expires < self.minimum:
                return 423, [('Min-Expires', str(self.minimum))]
            uri = '*' if wildcard else name_uri(contact)
            if not wildcard:
                address(uri)
            current = self.lookup(user)
            call_id, cseq = request.get('Call-ID'), request.cseq[0]
            if current and current.call_id == call_id and cseq <= current.cseq:
                return 500, []
            if expires:
                granted = min(expires, limit, self.maximum)
                self.bindings[user] = Binding(f'<{uri}>', uri, endpoint, call_id, cseq,
                                              time.monotonic() + granted)
                return 200, [('Contact', f'<{uri}>;expires={granted}')]
            elif current and (wildcard or current.uri == uri):
                del self.bindings[user]
        binding = self.lookup(user)
        if binding:
            remaining = math.ceil(binding.expires_at - time.monotonic())
            return 200, [('Contact', f'{binding.contact};expires={remaining}')]
        return 200, []
