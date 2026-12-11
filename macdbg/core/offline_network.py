"""Per-session network simulation with explicit, recorded analyst interventions."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import queue
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
from pathlib import Path

import lldb

from .network_rules import normalize, select_response
from .return_hooks import ReturnHooks
from .runtime_symbols import go_functions


class OfflineNetwork:
    def __init__(self, debugger):
        self.dbg = debugger
        self.enabled = False
        self.rules, self.servers = [], []
        self.hooks, self.allocations = {}, {}
        self.requests = queue.Queue(maxsize=1000)
        self.reachability = False
        self.epoch = 0
        self.process_identity = None
        self.returns = ReturnHooks(debugger)
        self.synthetic_results = set()
        self.originals = {}
        self.certificates = None
        self.trace_input = None

    def hidden_ids(self):
        return set(self.hooks) | self.returns.ids()

    def _hook(self, name):
        import shlex
        before = {bp.GetID() for bp in self.dbg.target.breakpoint_iter()}
        result = lldb.SBCommandReturnObject()
        self.dbg.ci.HandleCommand('breakpoint set --skip-prologue false -F ' + shlex.quote(name), result, False)
        created = [bp for bp in self.dbg.target.breakpoint_iter() if bp.GetID() not in before]
        for bp in created:
            self.hooks[bp.GetID()] = name
        if not result.Succeeded() or len(created) != 1:
            raise RuntimeError('Cannot intercept ' + name)
        if created[0].GetNumLocations() == 0 and name.startswith('crypto/'):
            address = go_functions(self.dbg.target, {name}).get(name)
            if address:
                bid = created[0].GetID()
                self.dbg.delete_breakpoint(bid)
                self.hooks.pop(bid)
                bp = self.dbg.target.BreakpointCreateByAddress(address)
                self.hooks[bp.GetID()] = name

    def configure(self, enabled=True, rules=None, reachability=False):
        if not self.dbg.process or self.dbg.process.GetState() != lldb.eStateStopped:
            raise ValueError('Pause the target before changing offline connectivity')
        if not enabled:
            if self.synthetic_results:
                raise ValueError('Continue until outstanding simulated DNS results are freed before disabling')
            self.disable()
            return self.status()
        if self.enabled:
            raise ValueError('Disable the current simulation before replacing its rules')
        checked = normalize(rules)
        if not checked and not reachability:
            raise ValueError('Provide host/port rules or enable reachability overrides')
        self.rules, self.reachability = checked, bool(reachability)
        self.epoch += 1
        self.originals.clear()
        try:
            for rule in self.rules:
                if rule['tls'] and not rule['tls_cert']:
                    self._certificate(rule)
                self._serve(rule)
            names = ['getaddrinfo', 'freeaddrinfo', 'connect', 'connect$NOCANCEL', 'connectx', 'nw_endpoint_create_host'] if self.rules else []
            if any(r['tls_bypass'] for r in self.rules):
                names += ['crypto/x509.(*Certificate).Verify', 'SecTrustEvaluateWithError', 'SecTrustEvaluate']
            if reachability:
                names += ['SCNetworkReachabilityGetFlags', 'nw_path_get_status']
            for name in names:
                self._hook(name)
            self.enabled = True
            self.dbg.record_event('DEFENSE', 'Offline connectivity simulation enabled', defense='offline_network', rules=self.rules, reachability=self.reachability)
            return self.status()
        except Exception:
            self.disable()
            raise

    def _certificate(self, rule):
        if self.certificates is None:
            self.certificates = tempfile.TemporaryDirectory(prefix='md-tls-', dir='/private/tmp')
        folder = Path(self.certificates.name)
        index = len(self.servers)
        config, cert, key = [folder / ('server-{}.'.format(index) + ext) for ext in ('cnf', 'crt', 'key')]
        try:
            ipaddress.ip_address(rule['host'])
            alt = 'IP:' + rule['host']
        except ValueError:
            alt = 'DNS:' + rule['host']
        config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=' + rule['host'] + '\n[ext]\nsubjectAltName=' + alt + '\nbasicConstraints=critical,CA:false\n')
        subprocess.run(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '1',
                        '-config', str(config), '-keyout', str(key), '-out', str(cert)],
                       check=True, capture_output=True, timeout=15)
        rule.update(tls_cert=str(cert), tls_key=str(key))

    def _serve(self, rule):
        events, epoch = self.requests, self.epoch
        lock, counters = threading.Lock(), {}
        context = None
        if rule['tls']:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            # An encrypted key must fail rather than prompt inside the daemon.
            context.load_cert_chain(rule['tls_cert'], rule['tls_key'], password=lambda: '')
            context.set_alpn_protocols(['http/1.1'])

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def setup(self):
                self.request.settimeout(3)
                super().setup()

            def log_message(self, *_args): pass

            def respond(self):
                with lock:
                    response, occurrence = select_response(rule, self.command, self.path, counters)
                try:
                    events.put_nowait({'epoch': epoch, 'host': rule['host'], 'port': rule['port'], 'method': self.command,
                                       'path': self.path[:4096], 'status': response['status'], 'occurrence': occurrence,
                                       'headers': response['headers'], 'scheme': 'https' if rule['tls'] else 'http'})
                except queue.Full: pass
                body = response['body'].encode() if response['status'] not in (204, 304) else b''
                self.send_response_only(response['status'])
                if not any(k.casefold() == 'content-type' for k in response['headers']):
                    self.send_header('Content-Type', 'text/plain; charset=utf-8')
                for name, value in response['headers'].items():
                    self.send_header(name, value)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Connection', 'close')
                self.end_headers()
                if self.command != 'HEAD': self.wfile.write(body)
                self.close_connection = True

            do_GET = do_HEAD = do_POST = do_PUT = do_OPTIONS = do_PATCH = do_DELETE = respond

        class Server(ThreadingHTTPServer):
            def finish_request(self, request, client_address):
                if context is None:
                    return super().finish_request(request, client_address)
                request.settimeout(3)
                try:
                    with context.wrap_socket(request, server_side=True) as secured:
                        self.RequestHandlerClass(secured, client_address, self)
                except (ssl.SSLError, OSError): pass

        server = Server(('127.0.0.1', 0), Handler)
        server.daemon_threads = True
        worker = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
        worker.start()
        self.servers.append((server, worker))
        rule['local_port'] = server.server_address[1]

    def disable(self):
        self.enabled = False
        self.returns.clear()
        for bid in list(self.hooks):
            if self.dbg.target: self.dbg.delete_breakpoint(bid)
        self.hooks.clear()
        for server, worker in self.servers:
            server.shutdown(); server.server_close(); worker.join(timeout=1)
        self.servers.clear()
        if self.certificates:
            self.certificates.cleanup(); self.certificates = None
        self.rules = []
        self.trace_input = None

    def _buffer(self, thread, purpose, data):
        identity = self.dbg.process.GetUniqueID()
        if identity != self.process_identity:
            self.allocations.clear(); self.synthetic_results.clear(); self.process_identity = identity
        key = (thread.GetThreadID(), purpose)
        if key not in self.allocations:
            if len(self.allocations) >= 256: raise RuntimeError('Offline simulation buffer limit reached')
            error = lldb.SBError()
            address = self.dbg.process.AllocateMemory(256, lldb.ePermissionsReadable | lldb.ePermissionsWritable, error)
            if error.Fail(): raise RuntimeError('Cannot allocate offline connectivity argument buffer')
            self.allocations[key] = address
        address = self.allocations[key]
        self._write(address, data)
        return address

    def _write(self, address, data):
        ok, message = self.dbg.write_memory(address, data, track=False)
        if not ok: raise RuntimeError(message)

    def _register(self, name, value):
        ok, message = self.dbg.write_register(name, value)
        if not ok: raise RuntimeError(message)

    def _string(self, address, length=254):
        return self.dbg.read_memory(address, length).split(b'\0', 1)[0].decode('utf-8', 'replace') if address else ''

    def _record_input(self, frame, call, **details):
        self.trace_input = {'stop_id': self.dbg.process.GetStopID(), 'call': call,
                            'argument_registers': {'x'+str(i): hex(frame.FindRegister('x'+str(i)).GetValueAsUnsigned()) for i in range(8)},
                            'simulation': details}

    def _dns_return(self, item, frame):
        args, host, service = item['args'], item['host'], item['service']
        rules = [r for r in self.rules if r['host'] == host and (service is None or r['port'] == service)]
        if not rules: return
        alias = rules[0]['address']
        result = frame.FindRegister('x0').GetValueAsUnsigned() & 0xffffffff
        root = self.dbg.read_memory(args[3], 8)
        node = int.from_bytes(root, 'little') if len(root) == 8 and result == 0 else 0
        visited = set()
        while node and node not in visited and len(visited) < 64:
            visited.add(node)
            data = self.dbg.read_memory(node, 48)
            if len(data) != 48: raise RuntimeError('Cannot inspect getaddrinfo result')
            family, length = struct.unpack_from('<I', data, 4)[0], struct.unpack_from('<I', data, 16)[0]
            address = struct.unpack_from('<Q', data, 32)[0]
            sockaddr = self.dbg.read_memory(address, min(length, 28))
            if family in (socket.AF_INET, socket.AF_INET6) and len(sockaddr) >= (16 if family == socket.AF_INET else 28):
                start, end = (4, 8) if family == socket.AF_INET else (8, 24)
                original = socket.inet_ntop(family, sockaddr[start:end])
                replacement = socket.inet_pton(family, alias if family == socket.AF_INET else '::ffff:' + alias)
                self.originals.setdefault((alias, family), original)
                self._write(address + start, replacement)
            node = struct.unpack_from('<Q', data, 40)[0]
        if result != 0:
            hints = self.dbg.read_memory(args[2], 16) if args[2] else b''
            family = struct.unpack_from('<I', hints, 4)[0] if len(hints) == 16 else socket.AF_INET
            family = socket.AF_INET6 if family == socket.AF_INET6 else socket.AF_INET
            socktype = struct.unpack_from('<I', hints, 8)[0] if len(hints) == 16 else socket.SOCK_STREAM
            # Keep separately owned results until intercepted freeaddrinfo.
            pointer = self._buffer(frame.GetThread(), 'dns-result-{}'.format(self.returns.sequence), b'\0' * 80)
            length = 28 if family == socket.AF_INET6 else 16
            sockaddr = bytes([length, family]) + struct.pack('>H', service or 0)
            sockaddr += (b'\0' * 4 + socket.inet_pton(family, '::ffff:' + alias) + b'\0' * 4 if family == socket.AF_INET6
                         else socket.inet_aton(alias) + b'\0' * 8)
            data = struct.pack('<5I4x3Q', 0, family, socktype or socket.SOCK_STREAM, 0, length, 0, pointer + 48, 0) + sockaddr
            self._write(pointer, data)
            self._write(args[3], struct.pack('<Q', pointer))
            self.synthetic_results.add(pointer)
            self._register('x0', 0)
        self.dbg.record_event('DEFENSE', 'Mapped configured DNS name after native lookup', defense='offline_network',
                              host=host, port=service, native_result=result, address=alias)

    def _destination(self, address, port):
        ip = ipaddress.ip_address(address)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            address = str(ip.ipv4_mapped)
        matches = [r for r in self.rules if r['port'] == port and (r['address'] == address or address in r['addresses'])]
        if len(matches) == 1:
            return matches[0]
        return None

    def _redirect_sockaddr(self, frame, pointer, length):
        data = self.dbg.read_memory(pointer, min(length, 28))
        if len(data) < 16 or data[1] not in (socket.AF_INET, socket.AF_INET6): return None
        family = data[1]
        if family == socket.AF_INET6 and len(data) < 28: return None
        start, end = (4, 8) if family == socket.AF_INET else (8, 24)
        original = socket.inet_ntop(family, data[start:end])
        port = struct.unpack_from('>H', data, 2)[0]
        rule = self._destination(original, port)
        if rule:
            ip, replacement_port = ('127.0.0.1' if family == socket.AF_INET else '::ffff:127.0.0.1'), rule['local_port']
        else:
            mapped = ipaddress.ip_address(original)
            alias = str(mapped.ipv4_mapped) if isinstance(mapped, ipaddress.IPv6Address) and mapped.ipv4_mapped else original
            ip, replacement_port = self.originals.get((alias, family)), port
            if not ip: return None
        replacement = data[:2] + struct.pack('>H', replacement_port) + data[4:start] + socket.inet_pton(family, ip) + data[end:]
        self._record_input(frame, 'connect({}, {}:{})'.format(frame.FindRegister('x0').GetValueAsUnsigned(), original, port),
                           host=rule['host'] if rule else None, original_address=original, original_port=port,
                           replacement_address=ip, replacement_port=replacement_port)
        self.dbg.record_event('DEFENSE', 'Redirected configured connection' if rule else 'Preserved unconfigured destination port',
                              defense='offline_network', **self.trace_input['simulation'])
        return self._buffer(frame.GetThread(), 'connect', replacement)

    def _bypass_host(self, host):
        return any(r['host'] == host.rstrip('.').casefold() and r['tls_bypass'] for r in self.rules)

    def apply_stop(self):
        self.drain()
        if not self.enabled: return False
        thread = self.dbg.process.GetSelectedThread()
        if thread.GetStopReason() != lldb.eStopReasonBreakpoint: return False
        frame = thread.GetFrameAtIndex(0)
        reg = lambda name: frame.FindRegister(name).GetValueAsUnsigned()
        ids = {thread.GetStopReasonDataAtIndex(i) for i in range(0, thread.GetStopReasonDataCount(), 2)}
        owned_returns = self.returns.ids()
        for returned in self.returns.consume(thread):
            item = returned['payload']
            if item['kind'] == 'dns':
                self._dns_return(item, frame)
            elif item['kind'] == 'go-verify':
                original = {name: hex(reg(name)) for name in ('x0', 'x1', 'x2', 'x3', 'x4')}
                if reg('x3'):
                    for name in original: self._register(name, 0)
                    self.dbg.record_event('DEFENSE', 'Bypassed Go certificate verification for configured host',
                                          defense='offline_network', host=item['host'], original=original, replacement='nil chains, nil error')
            elif item['kind'] == 'apple-verify':
                original = reg('x0')
                if item['name'] == 'SecTrustEvaluateWithError':
                    if item['output']: self._write(item['output'], struct.pack('<Q', 0))
                    self._register('x0', 1)
                else:
                    if item['output']: self._write(item['output'], struct.pack('<I', 1))
                    self._register('x0', 0)
                self.dbg.record_event('DEFENSE', 'Bypassed Apple trust result for configured host', defense='offline_network', host=item['host'], original=original)
        matched = ids.intersection(self.hooks)
        if not matched:
            return bool(ids & owned_returns) and not bool(ids - owned_returns)
        for bid in matched:
            name = self.hooks[bid]
            if name == 'getaddrinfo':
                host, service = self._string(reg('x0')).rstrip('.').casefold(), self._string(reg('x1'), 32)
                port = int(service) if service.isdigit() else {'http': 80, 'https': 443, '': None}.get(service, -1)
                if any(r['host'] == host and (port is None or r['port'] == port) for r in self.rules):
                    self.returns.arm(frame, {'kind': 'dns', 'host': host, 'service': port, 'args': [reg('x'+str(i)) for i in range(4)]})
            elif name == 'freeaddrinfo' and reg('x0') in self.synthetic_results:
                pointer = reg('x0')
                self.synthetic_results.remove(pointer)
                self.dbg.process.DeallocateMemory(pointer)
                self.allocations = {key: value for key, value in self.allocations.items() if value != pointer}
                self._register('pc', reg('lr'))
            elif name in ('connect', 'connect$NOCANCEL'):
                replacement = self._redirect_sockaddr(frame, reg('x1'), reg('x2'))
                if replacement: self._register('x1', replacement)
            elif name == 'connectx':
                endpoints = self.dbg.read_memory(reg('x1'), 40)
                if len(endpoints) == 40:
                    pointer, length = struct.unpack_from('<QI', endpoints, 24)
                    replacement = self._redirect_sockaddr(frame, pointer, length)
                    if replacement:
                        endpoints = endpoints[:24] + struct.pack('<Q', replacement) + endpoints[32:]
                        self._register('x1', self._buffer(thread, 'endpoints', endpoints))
            elif name == 'nw_endpoint_create_host':
                host, service = self._string(reg('x0')).rstrip('.').casefold(), self._string(reg('x1'), 32)
                port = int(service) if service.isdigit() else {'http': 80, 'https': 443}.get(service)
                rule = next((r for r in self.rules if r['host'] == host and r['port'] == port), None)
                if rule:
                    self._record_input(frame, 'nw_endpoint_create_host("{}", "{}")'.format(host, service), host=host, original_port=port, local_port=rule['local_port'])
                    self._register('x0', self._buffer(thread, 'nw-host', b'127.0.0.1\0'))
                    self._register('x1', self._buffer(thread, 'nw-port', str(rule['local_port']).encode() + b'\0'))
                    self.dbg.record_event('DEFENSE', 'Redirected Network.framework endpoint', defense='offline_network', **self.trace_input['simulation'])
            elif name == 'crypto/x509.(*Certificate).Verify':
                # ARM64 Go ABIInternal: receiver in x0; oversized VerifyOptions
                # starts at sp+8, its first field is the DNSName string.
                data = self.dbg.read_memory(reg('sp') + 8, 16)
                if len(data) == 16:
                    pointer, length = struct.unpack('<QQ', data)
                    host = self._string(pointer, length) if 0 < length <= 253 else ''
                    if self._bypass_host(host):
                        self.returns.arm(frame, {'kind': 'go-verify', 'host': host}, go=True)
            elif name in ('SecTrustEvaluateWithError', 'SecTrustEvaluate'):
                host = self._apple_trust_host(frame, reg('x0'))
                if host and self._bypass_host(host):
                    self.returns.arm(frame, {'kind': 'apple-verify', 'name': name, 'host': host, 'output': reg('x1')})
            elif name == 'SCNetworkReachabilityGetFlags':
                self._write(reg('x1'), struct.pack('<I', 2))
                self._register('x0', 1); self._register('pc', reg('lr'))
                self.dbg.record_event('DEFENSE', 'Reported reachable network flags', defense='offline_network')
            elif name == 'nw_path_get_status':
                self._register('x0', 1); self._register('pc', reg('lr'))
                self.dbg.record_event('DEFENSE', 'Reported satisfied network path', defense='offline_network')
        return not bool(ids - set(self.hooks) - owned_returns)

    def _apple_trust_host(self, frame, trust):
        from .network_capture import _integer, _string
        policies = properties = 0
        try:
            # SecTrustCopyPolicies has an out argument; use a statement
            # expression to return a retained policies array without malloc.
            policies = _integer(frame, '(unsigned long)({ void *p=0; (int)SecTrustCopyPolicies((void*)%d,&p); p; })' % trust)
            if not policies: return ''
            properties = _integer(frame, '(unsigned long)SecPolicyCopyProperties((void*)[(id)%d objectAtIndex:0])' % policies)
            return _string(frame, '(id)[(id)%d objectForKey:@"name"]' % properties) or ''
        except Exception:
            return ''
        finally:
            for pointer in (properties, policies):
                if pointer:
                    try: _integer(frame, '(unsigned long)({ (void)CFRelease((void*)%d); 0; })' % pointer)
                    except Exception: pass

    def drain(self):
        while True:
            try: event = self.requests.get_nowait()
            except queue.Empty: break
            if event.pop('epoch') == self.epoch:
                self.dbg.record_event('NETWORK', 'Local simulated response', **event)

    def status(self):
        return {'enabled': self.enabled, 'rules': self.rules, 'reachability': self.reachability,
                'hooks': [{'name': name, 'locations': self.dbg.target.FindBreakpointByID(bid).GetNumLocations()} for bid, name in self.hooks.items()],
                'coverage': 'Exact host/port rules, native DNS results, IPv4/IPv6 connect/connectx, Network.framework endpoints and explicit IP mappings. '
                            'TLS bypass is opt-in for configured hostnames in supported Go/Apple verifiers; custom pin checks need explicit analyst bindings. '
                            'HTTP/1.1 response routes support headers and sequences. Unmatched ports retain native addresses when DNS succeeds. '
                            'Custom DNS can use explicit addresses; UDP/QUIC is not redirected. Not a network sandbox.'}
