import secrets
import time
from dataclasses import dataclass

from sip_message import Endpoint, Message, address, name_uri, parameter, split_host_port


@dataclass
class Transaction:
    request: Message
    source: Endpoint
    expires_at: float
    response: Message | None = None
    forwarded: Message | None = None
    destination: Endpoint | None = None
    branch: str = ''
    next_send: float = 0
    interval: float = 0.5


@dataclass
class CallRoute:
    call_id: str
    caller: Endpoint
    callee: Endpoint
    expires_at: float


class Proxy:
    def __init__(self, server, advertised):
        self.server = server
        self.advertised = advertised
        self.advertised_host_port = split_host_port(advertised)
        self.transactions = {}
        self.branches = {}
        self.routes = {}

    def transaction(self, request, source, method):
        via = request.values('Via')[0]
        return source, via.split(';', 1)[0].lower(), parameter(via, 'branch'), request.get('Call-ID'), request.cseq[0], method

    def begin(self, request, source, method):
        key = self.transaction(request, source, method)
        previous = self.transactions.get(key)
        if previous:
            if previous.response:
                self.server.send(previous.response, source)
            return None
        transaction = Transaction(request, source, time.monotonic() + 64)
        self.transactions[key] = transaction
        return transaction

    def reply(self, transaction, response):
        transaction.response = response
        self.server.send(response, transaction.source)

    def _with_hop(self, request, target, branch, hops):
        via = f'SIP/2.0/UDP {self.advertised};branch={branch};rport'
        forwarded = Message(f'{request.cseq[1]} {target} SIP/2.0', [('Via', via), *request.headers], request.body)
        forwarded.replace_values('Max-Forwards', [str(hops - 1)])
        forwarded.remove('Proxy-Authorization')
        return forwarded

    def _initial(self, request, source, uri):
        user, host = address(uri)
        binding = self.server.registrar.lookup(user) if self.server.local_host(host) else None
        if not binding:
            return None
        token = secrets.token_hex(16)
        self.routes[token] = CallRoute(request.get('Call-ID'), source, binding.endpoint,
                                       time.monotonic() + 43200)
        return binding.endpoint, binding.uri, token

    def _in_dialog(self, request, source):
        routes = request.values('Route')
        if len(routes) != 1:
            return None
        uri = name_uri(routes[0])
        user, _ = address(uri)
        if not user or not uri.lower().endswith(';lr'):
            return None
        authority = uri[:-3].rsplit('@', 1)[-1]
        if split_host_port(authority) != self.advertised_host_port:
            return None
        route = self.routes.get(user)
        if not route or route.call_id != request.get('Call-ID'):
            return None
        if source == route.caller:
            target = route.callee
        elif source == route.callee:
            target = route.caller
        else:
            return None
        route.expires_at = time.monotonic() + 43200
        return target

    def forward(self, request, transaction, method, uri, hops):
        source = transaction.source
        branch = 'z9hG4bK' + secrets.token_hex(12)
        token = ''
        if method == 'CANCEL':
            invite = self.transactions.get(self.transaction(request, source, 'INVITE'))
            if not invite or not invite.forwarded:
                self.server.respond(transaction, 481)
                return
            self.server.respond(transaction, 200)
            if invite.response and int(invite.response.start.split()[1]) >= 200:
                return
            destination, branch = invite.destination, invite.branch
            forwarded = self._related(invite.forwarded, method)
        else:
            if method == 'INVITE' and not parameter(request.get('To'), 'tag') and not request.all('Route'):
                initial = self._initial(request, source, uri)
                if not initial:
                    self.server.respond(transaction, 404)
                    return
                destination, uri, token = initial
            else:
                destination = self._in_dialog(request, source)
                if not destination:
                    self.server.respond(transaction, 481)
                    return
            forwarded = self._with_hop(request, uri, branch, hops)
            forwarded.remove('Route')
            if token:
                forwarded.headers.insert(1, ('Record-Route', f'<sip:{token}@{self.advertised};lr>'))
        transaction.forwarded = forwarded
        transaction.destination = destination
        transaction.branch = branch
        transaction.next_send = time.monotonic() + transaction.interval
        self.branches[branch, method] = transaction
        self.server.send(forwarded, destination)

    @staticmethod
    def _related(invite, method, to=None):
        fields = ['Via', 'From', 'To', 'Call-ID', 'Max-Forwards', 'Route']
        headers = [(field, value) for field in fields for value in
                   ([to] if field == 'To' and to else invite.all(field))]
        headers.append(('CSeq', f'{invite.cseq[0]} {method}'))
        return Message(f'{method} {invite.start.split()[1]} SIP/2.0', headers)

    def ack(self, request, source, uri, hops):
        invite = self.transactions.get(self.transaction(request, source, 'INVITE'))
        if invite and invite.response and int(invite.response.start.split()[1]) >= 300:
            return
        destination = self._in_dialog(request, source)
        if destination and hops:
            forwarded = self._with_hop(request, uri, 'z9hG4bK' + secrets.token_hex(12), hops)
            forwarded.remove('Route')
            self.server.send(forwarded, destination)

    def response(self, response, source):
        vias = response.values('Via')
        if not vias:
            return
        number, method = response.cseq
        transaction = self.branches.get((parameter(vias[0], 'branch'), method))
        if (not transaction or source != transaction.destination or number != transaction.request.cseq[0]
                or response.get('Call-ID') != transaction.request.get('Call-ID')):
            return
        status = int(response.start.split()[1])
        previous = int(transaction.response.start.split()[1]) if transaction.response else 0
        if status >= 300 and method == 'INVITE':
            self.server.send(self._related(transaction.forwarded, 'ACK', response.get('To')), source)
        if method == 'CANCEL' or (previous >= 200 and status != previous):
            if status >= 200 and method == 'CANCEL':
                transaction.next_send = 0
            return
        if method == 'INVITE' or status >= 200:
            transaction.next_send = 0
        if status == 100:
            return
        response.replace_values('Via', vias[1:])
        self.reply(transaction, response)
        if status >= 200:
            transaction.expires_at = time.monotonic() + 32

    def tick(self):
        now = time.monotonic()
        for key, transaction in list(self.transactions.items()):
            method = key[-1]
            if transaction.expires_at <= now:
                if transaction.forwarded and method != 'CANCEL' and (
                        not transaction.response or int(transaction.response.start.split()[1]) < 200):
                    self.server.respond(transaction, 408)
                    transaction.next_send = 0
                    transaction.expires_at = now + 32
                    continue
                self.transactions.pop(key)
                self.branches.pop((transaction.branch, method), None)
            elif transaction.next_send and transaction.next_send <= now:
                self.server.send(transaction.forwarded, transaction.destination)
                transaction.interval = min(transaction.interval * 2, 4)
                transaction.next_send = now + transaction.interval
        self.routes = {token: route for token, route in self.routes.items() if route.expires_at > now}
