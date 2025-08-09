import urllib3
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from core.colors import bad

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Added better error handling.
# Added verbose options.

def requester(url, scheme, headers, origin):
    headers['Origin'] = origin
    try:
        # Session with retries and timeouts for resiliency
        session = requests.Session()
        retries = Retry(total=2, backoff_factor=0.3, status_forcelist=[429, 500, 502, 503, 504], allowed_methods=["GET", "HEAD"])  # type: ignore[arg-type]
        adapter = HTTPAdapter(max_retries=retries)
        session.mount('http://', adapter)
        session.mount('https://', adapter)
        response = session.get(url, headers=headers, verify=False, timeout=8)
        headers = response.headers
        for key, value in headers.items():
            if key.lower() == 'access-control-allow-origin':
                return headers
    except requests.exceptions.RequestException as e:
        es = str(e)
        if 'Failed to establish a new connection' in es or 'NewConnectionError' in es:
            print('%s %s is unreachable' % (bad, url))
        elif isinstance(e, requests.exceptions.ConnectTimeout) or 'Read timed out' in es or 'Timeout' in es:
            print('%s %s timed out' % (bad, url))
        elif 'TooManyRedirects' in es:
            print('%s %s has too many redirects' % (bad, url))
    return {}


def requester_preflight(url, scheme, headers, origin, req_method='GET', req_headers='X-PING'):
    """Send a CORS preflight (OPTIONS) request and return response headers.
    Returns an empty dict on failure.
    """
    hdrs = dict(headers)
    hdrs['Origin'] = origin
    hdrs['Access-Control-Request-Method'] = req_method
    hdrs['Access-Control-Request-Headers'] = req_headers
    try:
        session = requests.Session()
        retries = Retry(total=1, backoff_factor=0.2, status_forcelist=[429, 500, 502, 503, 504], allowed_methods=["OPTIONS"])  # type: ignore[arg-type]
        adapter = HTTPAdapter(max_retries=retries)
        session.mount('http://', adapter)
        session.mount('https://', adapter)
        response = session.options(url, headers=hdrs, verify=False, timeout=8, allow_redirects=False)
        return response.headers
    except requests.exceptions.RequestException:
        return {}
