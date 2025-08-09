import sys
import time

from core.requester import requester, requester_preflight
from core.utils import host, load_json

details = load_json(sys.path[0] + '/db/details.json')

def passive_tests(url, headers):
    root = host(url)
    acao_header, acac_header = headers.get('access-control-allow-origin', None), headers.get('access-control-allow-credentials', None)
    if acao_header == '*':
        info = details['wildcard value']
        info['acao header'] = acao_header
        info['acac header'] = acac_header
        return {url : info}
    if root:
        if host(acao_header) and root != host(acao_header):
            info = details['third party allowed']
            info['acao header'] = acao_header
            info['acac header'] = acac_header
            return {url : info}


def active_tests(url, root, scheme, header_dict, delay):
    origin = scheme + '://' + root
    headers = requester(url, scheme, header_dict, origin)
    acao_header, acac_header = headers.get('access-control-allow-origin', None), headers.get('access-control-allow-credentials', None)
    if acao_header is None:
        return
    
    origin = scheme + '://' + 'example.com'
    headers = requester(url, scheme, header_dict, origin)
    acao_header, acac_header = headers.get('access-control-allow-origin', None), headers.get('access-control-allow-credentials', None)
    if acao_header and acao_header == (origin):
        info = details['origin reflected']
        info['acao header'] = acao_header
        info['acac header'] = acac_header
        return {url : info}
    time.sleep(delay)

    origin = scheme + '://' + root + '.example.com'
    headers = requester(url, scheme, header_dict, origin)
    acao_header, acac_header = headers.get('access-control-allow-origin', None), headers.get('access-control-allow-credentials', None)
    if acao_header and acao_header == (origin):
        info = details['post-domain wildcard']
        info['acao header'] = acao_header
        info['acac header'] = acac_header
        return {url : info}
    time.sleep(delay)

    origin = scheme + '://d3v' + root
    headers = requester(url, scheme, header_dict, origin)
    acao_header, acac_header = headers.get('access-control-allow-origin', None), headers.get('access-control-allow-credentials', None)
    if acao_header and acao_header == (origin):
        info = details['pre-domain wildcard']
        info['acao header'] = acao_header
        info['acac header'] = acac_header
        return {url : info}
    time.sleep(delay)

    origin = 'null'
    headers = requester(url, '', header_dict, origin)
    acao_header, acac_header = headers.get('access-control-allow-origin', None), headers.get('access-control-allow-credentials', None)
    if acao_header and acao_header == 'null':
        info = details['null origin allowed']
        info['acao header'] = acao_header
        info['acac header'] = acac_header
        return {url : info}
    time.sleep(delay)

    origin = scheme + '://' + root + '_.example.com'
    headers = requester(url, scheme, header_dict, origin)
    acao_header, acac_header = headers.get('access-control-allow-origin', None), headers.get('access-control-allow-credentials', None)
    if acao_header and acao_header == origin:
        info = details['unrecognized underscore']
        info['acao header'] = acao_header
        info['acac header'] = acac_header
        return {url : info}
    time.sleep(delay)

    origin = scheme + '://' + root + '%60.example.com'
    headers = requester(url, scheme, header_dict, origin)
    acao_header, acac_header = headers.get('access-control-allow-origin', None), headers.get('access-control-allow-credentials', None)
    if acao_header and '`.example.com' in acao_header:
        info = details['broken parser']
        info['acao header'] = acao_header
        info['acac header'] = acac_header
        return {url : info}
    time.sleep(delay)

    if root.count('.') > 1:
        origin = scheme + '://' + root.replace('.', 'x', 1)
        headers = requester(url, scheme, header_dict, origin)
        acao_header, acac_header = headers.get('access-control-allow-origin', None), headers.get('access-control-allow-credentials', None)
        if acao_header and acao_header == origin:
            info = details['unescaped regex']
            info['acao header'] = acao_header
            info['acac header'] = acac_header
            return {url : info}
        time.sleep(delay)
    origin = 'http://' + root
    headers = requester(url, 'http', header_dict, origin)
    acao_header, acac_header = headers.get('access-control-allow-origin', None), headers.get('access-control-allow-credentials', None)
    if acao_header and acao_header.startswith('http://'):
        info = details['http origin allowed']
        info['acao header'] = acao_header
        info['acac header'] = acac_header
        return {url : info}
    else:
        # Passive checks
        res = passive_tests(url, headers)
        if res:
            return res

    # Preflight checks (OPTIONS). Only if we have an Origin response at least once.
    # These checks are advisory and enhance coverage.
    test_origin = scheme + '://' + root
    pf_headers = requester_preflight(url, scheme, header_dict, test_origin, req_method='GET', req_headers='X-Test-Header')
    if pf_headers:
        acam = pf_headers.get('access-control-allow-methods', '')
        acah = pf_headers.get('access-control-allow-headers', '')
        vary = pf_headers.get('vary', '')
        # Vary: Origin advisory
        if (headers.get('access-control-allow-origin') in (test_origin, '*')) and ('origin' not in vary.lower()):
            info = details.get('missing vary origin', {
                'class': 'missing vary origin',
                'description': 'Access-Control-Allow-Origin present but response does not include Vary: Origin, which can cause cache-based leaks.',
                'severity': 'medium',
                'exploitation': 'Shared caches may serve authorized responses to other origins.'
            })
            info['acao header'] = headers.get('access-control-allow-origin')
            info['acac header'] = headers.get('access-control-allow-credentials')
            return {url: info}
        # Weak preflight allow-all methods/headers heuristic
        if '*' in acam or '*' in acah:
            info = details.get('overly broad preflight', {
                'class': 'overly broad preflight',
                'description': 'Preflight allows wildcard methods or headers, indicating lax CORS policy.',
                'severity': 'medium',
                'exploitation': 'Attacker can use non-standard methods/headers to broaden attack surface.'
            })
            info['acao header'] = headers.get('access-control-allow-origin')
            info['acac header'] = headers.get('access-control-allow-credentials')
            return {url: info}

    return None
