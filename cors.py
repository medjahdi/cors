#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
import json
import argparse
from requests.exceptions import ConnectionError

from core.tests import active_tests
from core.utils import host, prompt, format_result, extractHeaders, create_url_list, create_stdin_list
from core.colors import bad, end, red, run, good, grey, green, white, yellow


art= '''

 ░▒▓██████▓▒░ ░▒▓██████▓▒░░▒▓███████▓▒░ ░▒▓███████▓▒░ 
░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒  ▒▓█▓▒░▒▓█▓▒  ▒▓█▓▒░▒▓█▓▒░        
░▒▓█▓▒░      ░▒▓█▓▒  ▒▓█▓▒░▒▓█▓▒  ▒▓█▓▒░▒▓█▓▒░        
░▒▓█▓▒░      ░▒▓█▓▒  ▒▓█▓▒░▒▓███████▓▒░ ░▒▓██████▓▒░  
░▒▓█▓▒░      ░▒▓█▓▒  ▒▓█▓▒░▒▓█▓▒  ▒▓█▓▒░      ░▒▓█▓▒░ 
░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒  ▒▓█▓▒░▒▓█▓▒  ▒▓█▓▒░      ░▒▓█▓▒░ 
 ░▒▓██████▓▒░ ░▒▓██████▓▒░░▒▓█▓▒  ▒▓█▓▒░▒▓███████▓▒░                                                
'''
print(f"{red}{art}{end}")
print('''
V1.0
dev @medjahdi
''')
try:
    import concurrent.futures
    from urllib.parse import urlparse
    import asyncio
    try:
        import aiohttp
    except Exception:
        aiohttp = None
except ImportError:
    print(' %s CORS needs Python > 3.4 to run.' % bad)
    quit()

parser = argparse.ArgumentParser()
parser.add_argument('-u', help='target url', dest='target')
parser.add_argument('-o', help='json output file', dest='json_file')
parser.add_argument('--jsonl', help='line-delimited JSON output file', dest='jsonl_file')
parser.add_argument('-i', help='input file urls/subdomains', dest='inp_file')
parser.add_argument('-t', help='thread count', dest='threads', type=int, default=2)
parser.add_argument('-d', help='request delay', dest='delay', type=float, default=0)
parser.add_argument('--async', dest='use_async', action='store_true', help='use async scanning with aiohttp (faster for many URLs)')
parser.add_argument('-q', help='don\'t print help tips', dest='quiet', action='store_true')
parser.add_argument('--fail-on', help='exit with code 1 if any finding >= level (low|medium|high)', choices=['low','medium','high'], dest='fail_on')
parser.add_argument('--headers', help='add headers', dest='header_dict', nargs='?', const=True)
args = parser.parse_args()

delay = args.delay
quiet = args.quiet
target = args.target
threads = args.threads
inp_file = args.inp_file
json_file = args.json_file
jsonl_file = args.jsonl_file
fail_on = args.fail_on
header_dict = args.header_dict
use_async = args.use_async and aiohttp is not None

if type(header_dict) == bool:
    header_dict = extractHeaders(prompt())
elif type(header_dict) == str:
    header_dict = extractHeaders(header_dict)
else:
    header_dict = {
        'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:70.0) Gecko/20100101 Firefox/70.0',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
        'Accept-Encoding': 'gzip',
        'DNT': '1',
        'Connection': 'close',
    }


# PIPE output from other tools such as httprobe etc
if sys.stdin.isatty():
    urls = create_url_list(target, inp_file)
else:
    urls = create_stdin_list(target, sys.stdin)


def cors(target, header_dict, delay):
    url = target
    root = host(url)
    parsed = urlparse(url)
    netloc = parsed.netloc
    scheme = parsed.scheme
    url = scheme + '://' + netloc + parsed.path
    try:
        return active_tests(url, root, scheme, header_dict, delay)
    except ConnectionError as exc:
        print('%s Unable to connect to %s' % (bad, root))

async def cors_async(session, target, header_dict, delay):
    # Reuse existing active_tests by making lightweight HEAD to validate URL and then deferring to sync path via thread
    # For simplicity, run in a thread pool to reuse active_tests without duplicating logic.
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, cors, target, header_dict, delay)

if urls:
    if len(urls) > 1:
        print(' %s Estimated scan time: %i secs' % (run, round(len(urls) * 1.75)))
    results = []
    if use_async:
        # Async mode: schedule in event loop (still calls sync test in executor for reuse)
        async def run_all():
            connector = aiohttp.TCPConnector(ssl=False) if aiohttp else None
            async with aiohttp.ClientSession(connector=connector) as session:
                tasks = [cors_async(session, url, header_dict, delay) for url in urls]
                for coro in asyncio.as_completed(tasks):
                    result = await coro
                    results.append(result)
                    if result:
                        for i in result:
                            print(' %s %s' % (good, i))
                            print('   %s-%s Class: %s' % (yellow, end, result[i]['class']))
                            if not quiet:
                                print('   %s-%s Description: %s' % (yellow, end, result[i]['description']))
                                print('   %s-%s Severity: %s' % (yellow, end, result[i]['severity']))
                                print('   %s-%s Exploitation: %s' % (yellow, end, result[i]['exploitation']))
                            print('   %s-%s ACAO Header: %s' % (yellow, end, result[i]['acao header']))
                            print('   %s-%s ACAC Header: %s\n' % (yellow, end, result[i]['acac header']))
        asyncio.run(run_all())
    else:
        threadpool = concurrent.futures.ThreadPoolExecutor(max_workers=threads)
        futures = (threadpool.submit(cors, url, header_dict, delay) for url in urls)
        for each in concurrent.futures.as_completed(futures):
            result = each.result()
            results.append(result)
            if result:
                for i in result:
                    print(' %s %s' % (good, i))
                    print('   %s-%s Class: %s' % (yellow, end, result[i]['class']))
                    if not quiet:
                        print('   %s-%s Description: %s' % (yellow, end, result[i]['description']))
                        print('   %s-%s Severity: %s' % (yellow, end, result[i]['severity']))
                        print('   %s-%s Exploitation: %s' % (yellow, end, result[i]['exploitation']))
                    print('   %s-%s ACAO Header: %s' % (yellow, end, result[i]['acao header']))
                    print('   %s-%s ACAC Header: %s\n' % (yellow, end, result[i]['acac header']))
    results = format_result(results)
    if results:
        # Optional JSON output
        if json_file:
            with open(json_file, 'w+') as file:
                json.dump(results, file, indent=4)
        # Optional JSONL output
        if jsonl_file:
            with open(jsonl_file, 'w+', encoding='utf-8') as f:
                for url, info in results.items():
                    row = {'url': url}
                    row.update(info)
                    f.write(json.dumps(row, ensure_ascii=False) + "\n")
    else:
        print(' %s No misconfigurations found.' % bad)

    # Fail-on severity threshold
    if fail_on and results:
        sev_rank = {'low': 1, 'Medium': 2, 'medium': 2, 'high': 3}
        threshold = sev_rank[fail_on]
        for info in results.values():
            sev = sev_rank.get(str(info.get('severity', '')).lower(), sev_rank.get(str(info.get('severity', '')), 0))
            if sev >= threshold:
                sys.exit(1)
else:
    print(' %s No valid URLs to test.' % bad)
