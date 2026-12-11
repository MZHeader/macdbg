"""Validated, bounded HTTP response scripts for offline analysis."""
import ipaddress
import re


def response(item, default=None):
    result = dict(default or {'status': 200, 'body': 'online', 'headers': {}})
    result.update({key: item[key] for key in ('status', 'body', 'headers') if key in item})
    result['status'] = int(result['status'])
    if not 200 <= result['status'] <= 599 or not isinstance(result['body'], str) or len(result['body'].encode()) > 65536:
        raise ValueError('Responses require status 200–599 and a body of at most 64 KiB')
    headers = result['headers']
    if not isinstance(headers, dict) or len(headers) > 64:
        raise ValueError('Provide at most 64 response headers')
    for name, value in headers.items():
        if not isinstance(name, str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise ValueError('Invalid response header name')
        if not isinstance(value, str) or any(ord(c) < 32 or ord(c) > 126 for c in value):
            raise ValueError('Response header values must be printable ASCII')
        if name.casefold() in ('content-length', 'transfer-encoding', 'connection'):
            raise ValueError('Response framing headers are generated automatically')
    if sum(len(k) + len(v) for k, v in headers.items()) > 16384:
        raise ValueError('Response headers exceed 16 KiB')
    return result


def normalize(rules):
    if not isinstance(rules, list) or len(rules) > 16:
        raise ValueError('Provide at most 16 host/port rules')
    checked, endpoints, hosts = [], set(), {}
    for item in rules:
        host = str(item['host']).rstrip('.').casefold()
        try:
            literal = str(ipaddress.ip_address(host))
        except ValueError:
            literal = None
            if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?', host):
                raise ValueError('Use literal domain names or IP addresses')
        port = int(item.get('port', 80))
        if not 1 <= port <= 65535 or (host, port) in endpoints:
            raise ValueError('Use distinct host/port pairs and ports 1–65535')
        endpoints.add((host, port))
        hosts.setdefault(host, len(hosts) + 1)
        tls = bool(item.get('tls', port == 443))
        bypass = bool(item.get('tls_bypass', False))
        cert, key = item.get('tls_cert'), item.get('tls_key')
        if port == 443 and not tls:
            raise ValueError('Port 443 requires TLS')
        if tls and not bypass and (not cert or not key):
            raise ValueError('HTTPS requires tls_cert and tls_key, or explicit tls_bypass')
        if bool(cert) != bool(key) or (not tls and (cert or key or bypass)):
            raise ValueError('TLS certificate/key must be paired and require TLS')
        addresses = [str(ipaddress.ip_address(a)) for a in item.get('addresses', [])]
        if literal:
            addresses.append(literal)
        if len(addresses) > 32:
            raise ValueError('At most 32 explicit IP addresses per rule')
        fallback = response(item)
        routes = []
        for route in item.get('routes', []):
            path, method = route.get('path'), str(route.get('method', '*')).upper()
            if not isinstance(path, str) or not path.startswith('/') or len(path) > 4096 or not re.fullmatch(r'[A-Z]+|\*', method):
                raise ValueError('Routes require an exact /path and HTTP method or *')
            sequence = route.get('responses', [route])
            if not isinstance(sequence, list) or not 1 <= len(sequence) <= 32:
                raise ValueError('A route requires 1–32 responses; the last response repeats')
            routes.append({'path': path, 'method': method, 'responses': [response(r, fallback) for r in sequence]})
        if len(routes) > 64:
            raise ValueError('At most 64 response routes per rule')
        checked.append({**fallback, 'host': host, 'port': port, 'tls': tls, 'tls_bypass': bypass,
                        'tls_cert': str(cert) if cert else None, 'tls_key': str(key) if key else None,
                        'address': '127.77.{}.1'.format(hosts[host]), 'addresses': list(dict.fromkeys(addresses)),
                        'routes': routes})
    return checked


def select_response(rule, method, path, counters):
    for index, route in enumerate(rule['routes']):
        if route['path'] == path and route['method'] in ('*', method):
            occurrence = counters.get(index, 0)
            counters[index] = occurrence + 1
            return route['responses'][min(occurrence, len(route['responses']) - 1)], occurrence + 1
    return rule, 1
