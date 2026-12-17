"""Digital Footprint Investigator: passive, single-page public website inspection."""
import csv
import io
import ipaddress
import json
import re
import socket
import ssl
from datetime import datetime, timezone
import time
from urllib.parse import urlsplit, urlunsplit, urljoin, urldefrag, quote

import certifi
import urllib3
from bs4 import BeautifulSoup

MAX_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5
MAX_LINKS = 1000
REDIRECTS = {301, 302, 303, 307, 308}
SECURITY_HEADERS = {
    'Strict-Transport-Security': 'Encourages future HTTPS connections.',
    'Content-Security-Policy': 'Restricts resource loading and script execution.',
    'X-Frame-Options': 'Restricts framing of the page.',
    'X-Content-Type-Options': 'Prevents MIME sniffing when set to nosniff.',
    'Referrer-Policy': 'Controls referrer information.',
    'Permissions-Policy': 'Restricts access to selected browser features.',
}


def normalize_url(value):
    value = value.strip()
    if not value or any(ord(c) < 32 or ord(c) == 127 for c in value) or '\\' in value:
        raise ValueError('Enter a valid public website URL.')
    if '://' not in value:
        value = 'https://' + value
    p = urlsplit(value)
    if p.scheme not in ('http', 'https') or not p.hostname or p.username is not None or p.password is not None:
        raise ValueError('Only HTTP/HTTPS URLs without credentials are supported.')
    port = p.port or (443 if p.scheme == 'https' else 80)
    if port != (443 if p.scheme == 'https' else 80):
        raise ValueError('Only standard HTTP and HTTPS ports are supported.')
    if p.port == 0 or '%' in p.hostname:
        raise ValueError('Invalid host or port.')
    host = p.hostname.encode('idna').decode('ascii').lower().rstrip('.')
    if not host or len(host) > 253:
        raise ValueError('Invalid hostname.')
    netloc = f'[{host}]' if ':' in host else host
    path = quote(p.path or '/', safe="/%:@!$&'()*+,;=-._~")
    query = quote(p.query, safe="/%?:@!$&'()*+,;=-._~[]")
    return urlunsplit((p.scheme, netloc, path, query, ''))


def public_addresses(host, port):
    """Reject nonpublic DNS results; connect to a checked IP, not the hostname."""
    addresses = list(dict.fromkeys(row[4][0] for row in socket.getaddrinfo(
        host, port, type=socket.SOCK_STREAM)))
    if not addresses:
        raise ValueError('No IP address found for this host.')
    for value in addresses:
        ip = ipaddress.ip_address(value)
        if (not ip.is_global or ip.is_multicast or ip.is_reserved or
                getattr(ip, 'ipv4_mapped', None) is not None or
                getattr(ip, 'sixtofour', None) is not None or
                getattr(ip, 'teredo', None) is not None):
            raise ValueError('Private, local and special-use addresses are not allowed.')
    # Prefer IPv4 where available to accommodate IPv4-only local networks.
    return sorted(addresses, key=lambda address: ':' in address)


def parse_cookie(raw, source_url):
    parts = [part.strip() for part in raw.split(';')]
    name, sep, _ = parts[0].partition('=')
    if not sep or not name.strip():
        return None
    attrs = {}
    for part in parts[1:]:
        key, _, val = part.partition('=')
        attrs[key.strip().lower()] = val.strip()
    secure = 'secure' in attrs
    http_only = 'httponly' in attrs
    same_site = attrs.get('samesite', '').capitalize()
    notes = []
    if not secure:
        notes.append('Secure not set')
    if not http_only:
        notes.append('HttpOnly not set (may be intentional)')
    if 'samesite' not in attrs:
        notes.append('SameSite not explicit; browser defaults vary')
    elif same_site not in ('Lax', 'Strict', 'None'):
        notes.append('Invalid SameSite value')
    elif same_site == 'None' and not secure:
        notes.append('SameSite=None requires Secure')
    if name.startswith('__Secure-') and not secure:
        notes.append('__Secure- prefix requires Secure')
    if name.startswith('__Host-') and (not secure or 'domain' in attrs or attrs.get('path') != '/'):
        notes.append('__Host- requires Secure, Path=/ and no Domain')
    return {'Name': name.strip(), 'Source host': urlsplit(source_url).hostname,
            'Secure': secure, 'HttpOnly': http_only, 'SameSite': same_site or 'Not set',
            'Observations': '; '.join(notes) or 'None'}


def fetch_page(value):
    current = normalize_url(value)
    start = time.monotonic()
    history, cookies = [], []
    for hop in range(MAX_REDIRECTS + 1):
        if time.monotonic() - start > 30:
            raise ValueError('Request exceeded the analysis time budget.')
        p = urlsplit(current)
        port = 443 if p.scheme == 'https' else 80
        addresses = public_addresses(p.hostname, port)
        target = p.path or '/'
        if p.query:
            target += '?' + p.query
        headers = {'Host': p.netloc, 'User-Agent': 'DigitalFootprintInvestigator/3.2',
                   'Accept': 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.1',
                   'Accept-Encoding': 'identity'}
        # The validated address is pinned, while TLS verifies the original host.
        last_error = None
        for address in addresses[:3]:
            options = {'port': port, 'timeout': urllib3.Timeout(connect=4, read=8), 'retries': False}
            if p.scheme == 'https':
                pool = urllib3.HTTPSConnectionPool(address, cert_reqs='CERT_REQUIRED',
                    ca_certs=certifi.where(), assert_hostname=p.hostname,
                    server_hostname=p.hostname, **options)
            else:
                pool = urllib3.HTTPConnectionPool(address, **options)
            response = None
            try:
                response = pool.urlopen('GET', target, headers=headers,
                    redirect=False, preload_content=False, retries=False)
                status = response.status
                # Reuse the verified TLS connection; do not open a second connection.
                certificate = {}
                connection = response.connection
                sock = getattr(connection, 'sock', None)
                if p.scheme == 'https' and isinstance(sock, ssl.SSLSocket):
                    try:
                        cert = sock.getpeercert()
                        expires = cert.get('notAfter')
                        expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(expires), timezone.utc) if expires else None
                        certificate = {
                            'TLS version': sock.version(),
                            'Issuer': ', '.join(f'{k}={v}' for rdn in cert.get('issuer', ()) for k, v in rdn),
                            'Subject': ', '.join(f'{k}={v}' for rdn in cert.get('subject', ()) for k, v in rdn),
                            'Valid from': cert.get('notBefore'),
                            'Valid until': expires,
                            'Days until expiry': (expiry - datetime.now(timezone.utc)).days if expiry else None,
                        }
                    except (OSError, ValueError):
                        pass
                response_headers = {k.lower(): v for k, v in response.headers.items()
                                    if k.lower() != 'set-cookie'}
                location = response.headers.get('Location')
                for raw in response.headers.getlist('Set-Cookie'):
                    cookie = parse_cookie(raw, current)
                    if cookie:
                        cookies.append(cookie)
                if status in REDIRECTS and location:
                    next_url = normalize_url(urljoin(current, location))
                    history.append({'URL': current, 'Status': status, 'Redirect to': next_url})
                    current = next_url
                    break
                content_type = response_headers.get('content-type', '').lower()
                is_html = not content_type or 'text/html' in content_type or 'application/xhtml+xml' in content_type
                body = b''
                truncated = False
                if is_html:
                    # Skip compressed responses rather than risk excessive decompression.
                    if response_headers.get('content-encoding', 'identity').lower() not in ('', 'identity'):
                        raise ValueError('Server returned unsupported compressed content.')
                    chunks = bytearray()
                    while len(chunks) <= MAX_BYTES:
                        if time.monotonic() - start > 30:
                            raise ValueError('Request exceeded the analysis time budget.')
                        chunk = response.read(min(65536, MAX_BYTES + 1 - len(chunks)), decode_content=False)
                        if not chunk:
                            break
                        chunks.extend(chunk)
                    truncated = len(chunks) > MAX_BYTES
                    body = bytes(chunks[:MAX_BYTES])
                return {'url': current, 'status': status, 'headers': response_headers,
                        'history': history, 'cookies': cookies, 'body': body,
                        'html': is_html, 'truncated': truncated,
                        'seconds': round(time.monotonic() - start, 2),
                        'network': {'Hostname': p.hostname, 'Connected IP': address,
                                    'DNS IPv4': [a for a in addresses if ':' not in a],
                                    'DNS IPv6': [a for a in addresses if ':' in a]},
                        'certificate': certificate,
                        'analyzed_at': datetime.now(timezone.utc).isoformat()}
            except urllib3.exceptions.HTTPError as exc:
                last_error = exc
                # Do not repeat requests after receiving a response.
                if response is not None:
                    raise
            finally:
                if response is not None:
                    response.close()
                pool.close()
        else:
            raise ValueError(f'Could not connect to website: {last_error}')
    raise ValueError(f'Too many redirects (maximum {MAX_REDIRECTS}).')


def page_metadata(soup, url):
    def meta(name):
        tag = soup.find('meta', attrs={'name': re.compile('^' + re.escape(name) + '$', re.I)})
        return str(tag.get('content', '')).strip() if tag else ''
    canonical = soup.find('link', rel='canonical', href=True)
    try:
        canonical_url = urljoin(url, canonical['href']) if canonical else ''
    except ValueError:
        canonical_url = ''
    return {'Page title': soup.title.get_text(' ', strip=True) if soup.title else '',
            'Description': meta('description'), 'Generator': meta('generator'),
            'Robots': meta('robots'), 'Canonical URL': canonical_url,
            'Language': soup.html.get('lang', '') if soup.html else '',
            'Author': meta('author'), 'Viewport': meta('viewport'),
            'Open Graph title': str((soup.find('meta', property='og:title') or {}).get('content', '')),
            'Open Graph description': str((soup.find('meta', property='og:description') or {}).get('content', '')),
            'H1 headings': [h.get_text(' ', strip=True) for h in soup.find_all('h1', limit=20)]}


def discover_links(soup, url):
    base_tag = soup.find('base', href=True)
    try:
        base = urljoin(url, base_tag['href']) if base_tag else url
    except ValueError:
        base = url
    seen, links = set(), []
    host = urlsplit(url).hostname
    for tag in soup.find_all('a', href=True):
        try:
            href = tag['href'].strip()
            if not href or href.startswith('#'):
                continue
            target = urldefrag(urljoin(base, href))[0]
            parsed = urlsplit(target)
            if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username is not None or parsed.password is not None:
                continue
        except ValueError:
            continue
        if target in seen:
            continue
        seen.add(target)
        links.append({'Text': tag.get_text(' ', strip=True) or 'Unnamed link',
                      'URL': target, 'Type': 'Internal' if parsed.hostname == host else 'External'})
        if len(links) >= MAX_LINKS:
            break
    return links


def detect_technologies(soup, headers, metadata):
    html = str(soup).lower()
    resources = ' '.join(str(t.get('src') or t.get('href') or '') for t in soup.find_all(['script', 'link'])).lower()
    generator = metadata['Generator'].lower()
    signatures = {
        'WordPress': [('wp-content / wp-includes', 'wp-content' in resources or 'wp-includes' in resources), ('Generator', 'wordpress' in generator)],
        'React': [('React markup or script', 'data-reactroot' in html or 'react-dom' in resources or 'react.js' in resources)],
        'Next.js': [('Next.js assets or page data', '/_next/' in resources or '__next_data__' in html)],
        'Vue.js': [('Vue script or markup', 'vue.js' in resources or 'vue.min.js' in resources or 'v-cloak' in html)],
        'Nuxt': [('Nuxt assets or data', '/_nuxt/' in resources or '__nuxt__' in html)],
        'Angular': [('Angular attributes or script', 'ng-version=' in html or 'ng-app=' in html or 'angular.js' in resources)],
        'Bootstrap': [('Bootstrap resource', 'bootstrap' in resources)],
        'jQuery': [('jQuery resource', 'jquery' in resources)],
        'Shopify': [('Shopify CDN', 'cdn.shopify.com' in resources), ('Generator', 'shopify' in generator)],
        'Drupal': [('Generator', 'drupal' in generator), ('Drupal settings', 'drupalsettings' in html)],
        'Google Analytics / Tag Manager': [('Google tracking script', 'googletagmanager.com' in resources or 'google-analytics.com' in resources)],
        'Cloudflare': [('CF-Ray header', 'cf-ray' in headers), ('Server header', 'cloudflare' in headers.get('server', '').lower())],
    }
    return [{'Technology': name, 'Evidence': ', '.join(label for label, found in rules if found)}
            for name, rules in signatures.items() if any(found for _, found in rules)]


# Known providers are matched by hostname, not by arbitrary text in a URL.
TRACKER_DOMAINS = {
    'Google Analytics': ('google-analytics.com', 'analytics.google.com'),
    'Google Tag Manager': ('googletagmanager.com',),
    'Google Ads': ('doubleclick.net', 'googleadservices.com', 'googlesyndication.com'),
    'Meta Pixel': ('connect.facebook.net',),
    'Microsoft Clarity': ('clarity.ms',),
    'Hotjar': ('hotjar.com', 'hotjar.io'),
    'Segment': ('segment.com', 'segment.io'),
    'Matomo Cloud': ('matomo.cloud',),
    'TikTok tracking': ('analytics.tiktok.com',),
}


def detect_trackers(soup, url):
    base_tag = soup.find('base', href=True)
    try:
        base = urljoin(url, base_tag['href']) if base_tag else url
    except ValueError:
        base = url
    found = set()
    for tag in soup.find_all(['script', 'iframe', 'img', 'link']):
        raw = tag.get('src') or tag.get('href') or ''
        if not raw:
            continue
        try:
            target = urlsplit(urljoin(base, raw))
            host = (target.hostname or '').lower().rstrip('.')
            if target.scheme not in ('http', 'https'):
                continue
        except ValueError:
            continue
        for provider, domains in TRACKER_DOMAINS.items():
            if any(host == d or host.endswith('.' + d) for d in domains):
                found.add((provider, host))
    return [{'Provider': provider, 'Resource host': host} for provider, host in sorted(found)]


def inspect_security(page, soup):
    https = urlsplit(page['url']).scheme == 'https'
    headers = page['headers']
    rows = []
    for name, purpose in SECURITY_HEADERS.items():
        value = headers.get(name.lower(), '').strip()
        status = 'Present' if value else 'Not observed'
        if name == 'Strict-Transport-Security':
            if not https:
                status = 'Not applicable'
            elif value:
                age = re.search(r'(?:^|;)\s*max-age\s*=\s*([0-9]+)(?=\s*(?:;|$))', value, re.I)
                if not age or not age.group(1).strip('0'):
                    status = 'Review value'
        elif name == 'X-Frame-Options':
            if not value and re.search(r'(?:^|;)\s*frame-ancestors\s+[^;]+', headers.get('content-security-policy', ''), re.I):
                status = 'Alternative CSP observed'
            elif value and value.upper() not in ('DENY', 'SAMEORIGIN'):
                status = 'Review value'
        elif name == 'X-Content-Type-Options' and value and value.lower() != 'nosniff':
            status = 'Review value'
        rows.append({'Header': name, 'Status': status, 'Value': value, 'Purpose': purpose})
    mixed = set()
    if https:
        base_tag = soup.find('base', href=True)
        try:
            base = urljoin(page['url'], base_tag['href']) if base_tag else page['url']
        except ValueError:
            base = page['url']
        for tag, attr in [('script', 'src'), ('link', 'href'), ('img', 'src'), ('iframe', 'src'), ('source', 'src'), ('video', 'src'), ('audio', 'src'), ('embed', 'src'), ('object', 'data')]:
            for element in soup.find_all(tag, **{attr: True}):
                if tag == 'link' and not set(element.get('rel', [])) & {'stylesheet', 'preload', 'modulepreload', 'icon'}:
                    continue
                try:
                    resource = urljoin(base, element[attr].strip())
                    if urlsplit(resource).scheme == 'http':
                        mixed.add(resource)
                except ValueError:
                    continue
    disclosed = {name: headers[name] for name in ('server', 'x-powered-by', 'x-aspnet-version') if name in headers}
    return {'https': https, 'security_headers': rows, 'potential_mixed_content': sorted(mixed),
            'server_information': disclosed}


def analyze(url):
    return build_report(fetch_page(url))


def demo_report():
    """Exercise the real parser without DNS or network access."""
    url = 'http://garden.example/'
    return build_report({
        'demo': True, 'url': url, 'status': 200, 'history': [],
        'body': b"""<html lang="en"><head><title>Campus Garden</title>
        <meta name="description" content="Student garden project"></head>
        <body><a href="/projects">Projects</a><a href="/about">About</a>
        <a href="https://club.example/">Garden club</a></body></html>""",
        'headers': {'x-content-type-options': 'nosniff'},
        'cookies': [parse_cookie('theme=light; SameSite=Lax', url)],
        'html': True, 'truncated': False, 'seconds': 0,
        'network': {'Hostname': 'garden.example', 'Connection': 'Offline demo'},
        'certificate': None, 'analyzed_at': 'Offline example'
    })


def summary(report):
    """Only fixed keys and counts. Never copy free text into this export."""
    return {
        'demo': bool(report.get('demo')),
        'incomplete': bool(report['truncated'] or not report['html'] or report['status'] >= 400),
        'internal_links': sum(r['Type'] == 'Internal' for r in report['links']),
        'external_links': sum(r['Type'] == 'External' for r in report['links']),
        'cookie_records': len(report['cookies']),
        'cookies_to_review': sum(r['Observations'] != 'None' for r in report['cookies']),
        'tracker_indicators': len(report['trackers']),
        'redirects': len(report['history']),
    }


def build_report(page):
    page = page.copy()
    body = page.pop('body')
    soup = BeautifulSoup(body, 'html.parser')
    metadata = page_metadata(soup, page['url'])
    technologies = detect_technologies(soup, page['headers'], metadata)
    security = inspect_security(page, soup)
    # Do not export arbitrary response headers (which may contain tokens).
    page.pop('headers')
    return {**page, 'metadata': metadata, 'links': discover_links(soup, page['url']),
            'technologies': technologies, 'trackers': detect_trackers(soup, page['url']), **security}


def csv_export(rows, fields):
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for row in rows:
        # Prevent untrusted website text from becoming spreadsheet formulas.
        safe = {}
        for key in fields:
            value = str(row.get(key, ''))
            if value.lstrip().startswith(('=', '+', '-', '@')) or value.startswith(('\t', '\r', '\n')):
                value = "'" + value
            safe[key] = value
        writer.writerow(safe)
    return output.getvalue()


def main():
    import streamlit as st
    st.set_page_config(page_title='Digital Footprint Investigator', page_icon='🔍', layout='wide', initial_sidebar_state='expanded')
    st.markdown('\n<style>\n.stApp {background: radial-gradient(ellipse at 85% 0%, #12334b 0%, transparent 36%), #0a1220; color:#e5edf7;}\n[data-testid="stHeader"] {background:transparent;}\n[data-testid="stSidebar"] {background:#101d2e; border-right:1px solid #24374b;}\n.stApp [data-testid="stMarkdownContainer"] p, .stApp label, .stApp h1, .stApp h2, .stApp h3 {color:#e5edf7;}\n[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p {color:#b9cadd;}\n.block-container {max-width:1440px; padding-top:2.5rem; padding-bottom:3rem;}\n.dfi-hero {position:relative; overflow:hidden; padding:34px; border:1px solid #29465b; border-radius:22px; background:linear-gradient(115deg,#142b40,#102033 65%,#103b43); margin-bottom:24px;}\n.dfi-hero:after {content:\'\'; position:absolute; right:-35px; top:-100px; width:340px; height:340px; border-radius:50%; border:1px solid #3b887f55; box-shadow:0 0 0 30px #3b887f18,0 0 0 60px #3b887f11,0 0 0 90px #3b887f0a; pointer-events:none;}\n.dfi-kicker {font-size:11px; font-weight:800; letter-spacing:2.4px; color:#59e2cb; text-transform:uppercase;}\n.dfi-hero h1 {font-size:clamp(28px,4vw,46px); line-height:1.12; margin:12px 0; letter-spacing:-1.7px; color:#f4f9ff!important; max-width:800px;}\n.dfi-hero p {color:#a8bed2!important; font-size:15px; max-width:650px; margin:0 0 18px;}\n.dfi-chip {display:inline-block; border:1px solid #36625f; border-radius:100px; padding:6px 12px; font-size:11px; color:#8cebd9; margin-right:6px; background:#183c4055;}\n[data-testid="stForm"] {border:1px solid #2b4055; border-radius:16px; padding:20px; background:#111f30;}\n[data-testid="stMetric"] {border:1px solid #2a4055; background:linear-gradient(145deg,#17283c,#101c2b); border-radius:14px; padding:16px; min-height:105px;}\n[data-testid="stMetricValue"] {color:#69e5cf; font-weight:700; font-size:clamp(22px,2.5vw,32px);}\n[data-testid="stMetricLabel"] {color:#b3c6d9;}\n[data-testid="stBaseButton-primary"], .stFormSubmitButton button {background:#54d9c3!important; color:#092220!important; border:0!important; border-radius:10px!important; font-weight:700;}\n.stFormSubmitButton button p {color:#092220!important;}\n.stButton button,.stDownloadButton button {border-radius:10px;}\n[data-baseweb="tab-list"] {gap:8px; flex-wrap:wrap; background:#111d2c; padding:8px; border-radius:12px;}\n[data-baseweb="tab"] {border-radius:8px; padding:10px 12px; color:#aebfd1;}\n[data-baseweb="tab"][aria-selected="true"] {background:#20413f; color:#7af2d9;}\n[data-testid="stDataFrame"] {border:1px solid #2b4055; border-radius:12px; overflow:hidden;}\n.dfi-grid {display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; margin:20px 0;}\n.dfi-feature {border:1px solid #263c50; background:#111f30; padding:20px; border-radius:14px; min-height:120px;}\n.dfi-feature b {display:block;color:#e5edf7;font-size:16px;margin:8px 0;}\n.dfi-feature span {color:#9fb3c8;font-size:13px;line-height:1.5;}\n.dfi-feature i {color:#59e2cb;font-style:normal;font-size:12px;font-weight:700;letter-spacing:1px;}\n.dfi-section {font-size:11px; font-weight:800; letter-spacing:2px; color:#59e2cb; margin:20px 0 4px;}\n</style>\n', unsafe_allow_html=True)
    st.markdown('<div class="dfi-hero"><div class="dfi-kicker">DFI / Web intelligence workspace</div><h1>Digital Footprint Investigator</h1><p>Explore the public-facing metadata, network information, technology and security configuration of a website in one workspace.</p><span class="dfi-chip">● Passive inspection</span><span class="dfi-chip">Single-page analysis</span><span class="dfi-chip">v3.2</span></div>', unsafe_allow_html=True)
    with st.sidebar:
        st.markdown('### ◈ DFI Workspace')
        st.caption('PASSIVE WEB INTELLIGENCE')
        st.write('Analyze a public webpage you own or are permitted to inspect. No login, port scanning or exploitation.')
        st.info('Single-page snapshot. Results are observations, not a vulnerability assessment.')
        st.caption('Version 3.2 · Privacy review')
        st.markdown('**Features**')
        st.markdown('Website metadata · Links · Network & TLS · Technologies · Trackers · Security · Cookies · Export')
        if st.button('Clear current report'):
            st.session_state.pop('report', None)
    st.markdown('<div class="dfi-section">01 / START INVESTIGATION</div>', unsafe_allow_html=True)
    with st.form('website_form'):
        url = st.text_input('Website URL', placeholder='https://example.com')
        submitted = st.form_submit_button('Analyze website', type='primary', width='stretch')
    if st.button('Try offline demo'):
        st.session_state['report'] = demo_report()
    if submitted:
        st.session_state.pop('report', None)
        try:
            with st.spinner('Fetching public website information...'):
                st.session_state['report'] = analyze(url)
        except (ValueError, OSError, urllib3.exceptions.HTTPError):
            st.error('Could not load the page. Check the public URL, connection and certificate. Private addresses are blocked.')
    report = st.session_state.get('report')
    if report is None:
        st.markdown('<div class="dfi-section">INVESTIGATION MODULES</div><div class="dfi-grid"><div class="dfi-feature"><i>01</i><b>Website intelligence</b><span>Page metadata and redirect history.</span></div><div class="dfi-feature"><i>02</i><b>Network & TLS</b><span>DNS addresses and certificate information.</span></div><div class="dfi-feature"><i>03</i><b>Link discovery</b><span>Explore internal and external references.</span></div><div class="dfi-feature"><i>04</i><b>Technology signals</b><span>Identify observable framework signatures.</span></div><div class="dfi-feature"><i>05</i><b>Privacy indicators</b><span>Review tracking references and cookie flags.</span></div><div class="dfi-feature"><i>06</i><b>Security & reports</b><span>Inspect response headers and export findings.</span></div></div>', unsafe_allow_html=True)
        st.info('Enter a public website URL to start. Avoid URLs containing private tokens or credentials.')
        return
    st.markdown('<div class="dfi-section">02 / INVESTIGATION RESULTS</div>', unsafe_allow_html=True)
    st.subheader('Analysis overview')
    if report.get('demo'):
        st.info('Offline demo · All data is fictional. No website was contacted.')
    st.text('Final URL: ' + report['url'])
    if report['status'] >= 400:
        st.warning('The server returned an error response. Findings apply only to that response.')
    if not report['html']:
        st.warning('Non-HTML response. Only HTTP headers and cookies were inspected.')
    if report['truncated']:
        st.warning('HTML exceeded 2 MiB. Page-content findings are incomplete.')
    links = report['links']
    header_rows = report['security_headers']
    applicable = [row for row in header_rows if row['Status'] != 'Not applicable']
    observed = sum(row['Status'] == 'Present' for row in applicable)
    columns = st.columns(5)
    columns[0].metric('HTTP status', report['status'])
    columns[1].metric('Connection', 'HTTPS' if report['https'] else 'HTTP')
    columns[2].metric('Unique links', len(links))
    columns[3].metric('Tech indicators', len(report['technologies']))
    columns[4].metric('Headers present', f'{observed}/{len(applicable)}')
    st.caption(f"Fetch duration: {report['seconds']} s • Redirects: {len(report['history'])} • Header count is not a security score.")
    overview, network_tab, link_tab, tech_tab, tracker_tab, security_tab, cookies_tab, export_tab = st.tabs(
        ['Overview', 'Network & TLS', 'Links', 'Technologies', 'Trackers', 'Security', 'Cookies', 'Export'])
    with overview:
        counts = summary(report)
        st.subheader('Privacy review')
        left, right = st.columns(2)
        left.metric('Cookies to review', counts['cookies_to_review'])
        right.metric('Tracking indicators', counts['tracker_indicators'])
        if counts['cookies_to_review']:
            st.write('Open Cookies to review each flag in light of what the cookie does.')
        if counts['tracker_indicators']:
            st.write('Check the listed providers against your privacy notice. A reference alone does not prove tracking.')
        if not report['https']:
            st.write('Use HTTPS before collecting any visitor data.')
        st.caption('The Export tab includes a counts-only summary for sharing.')
        st.subheader('Website metadata')
        st.dataframe([{'Field': k, 'Value': ', '.join(v) if isinstance(v, list) else v or 'Not observed'}
                      for k, v in report['metadata'].items()], hide_index=True, width='stretch')
        if report['history']:
            st.subheader('Redirect history')
            st.dataframe(report['history'], hide_index=True, width='stretch')
    with network_tab:
        st.subheader('Network information')
        st.dataframe([{'Field': k, 'Value': ', '.join(v) if isinstance(v, list) else str(v)}
                      for k, v in report['network'].items()], hide_index=True, width='stretch')
        st.caption('DNS results are A/AAAA addresses resolved by this machine. They may belong to a CDN or proxy, not the origin server.')
        st.subheader('TLS certificate information')
        if report['certificate']:
            st.dataframe([{'Field': k, 'Value': str(v) if v is not None else 'Not observed'}
                          for k, v in report['certificate'].items()], hide_index=True, width='stretch')
        elif report['https']:
            st.info('HTTPS was verified, but certificate details were not available from the reused connection.')
        else:
            st.info('Not applicable: the final response uses HTTP.')
    with link_tab:
        a, b = st.columns(2)
        a.metric('Internal links', sum(row['Type'] == 'Internal' for row in links))
        b.metric('External links', sum(row['Type'] == 'External' for row in links))
        kind = st.selectbox('Link type', ['All', 'Internal', 'External'])
        search = st.text_input('Search links').lower()
        filtered = [row for row in links if (kind == 'All' or row['Type'] == kind)
                    and (search in row['Text'].lower() or search in row['URL'].lower())]
        if filtered:
            st.dataframe(filtered, hide_index=True, width='stretch')
        else:
            st.info('No matching links observed.')
        st.caption('Internal means the same hostname; links are not fetched. Up to 1,000 unique links.')
    with tech_tab:
        st.subheader('Technology indicators')
        if report['technologies']:
            st.dataframe(report['technologies'], hide_index=True, width='stretch')
        else:
            st.info('No known technology signatures observed.')
        st.caption('Signature-based estimates can miss technologies or produce false positives.')
    with tracker_tab:
        st.subheader('Tracking and analytics indicators')
        st.metric('Known provider indicators', len({r['Provider'] for r in report['trackers']}))
        if report['trackers']:
            st.dataframe(report['trackers'], hide_index=True, width='stretch')
        else:
            st.info('No known tracking resource hosts observed in the inspected HTML.')
        st.caption('A resource reference does not prove active tracking. No scripts are executed and no third-party resources are fetched.')
    with security_tab:
        if report['https']:
            st.success('Final response uses HTTPS with certificate verification.')
        else:
            st.warning('Final response uses unencrypted HTTP.')
        st.subheader('Security summary')
        st.dataframe([
            {'Check': 'HTTPS', 'Observation': 'Verified HTTPS' if report['https'] else 'Plain HTTP'},
            {'Check': 'Mixed-content references', 'Observation': str(len(report['potential_mixed_content'])) if report['https'] and report['html'] else 'Not applicable'},
            {'Check': 'Selected security headers', 'Observation': f'{observed}/{len(applicable)} with expected presence or basic value'},
            {'Check': 'Server information headers', 'Observation': str(len(report['server_information'])) + ' observed'},
            {'Check': 'Cookie configuration', 'Observation': str(sum(r['Observations'] != 'None' for r in report['cookies'])) + ' records to review' if report['cookies'] else 'No cookies observed'},
        ], hide_index=True, width='stretch')
        st.subheader('Security headers')
        st.dataframe(header_rows, hide_index=True, width='stretch')
        st.caption('Missing headers or technology disclosure do not automatically mean a vulnerability.')
        st.subheader('Potential mixed content')
        if not report['https'] or not report['html']:
            st.info('Not applicable to this response.')
        elif report['potential_mixed_content']:
            st.warning(f"Found {len(report['potential_mixed_content'])} HTTP resource reference(s).")
            st.dataframe([{'Resource': x} for x in report['potential_mixed_content']], hide_index=True)
        else:
            st.info('No HTTP resource references observed in inspected HTML.')
        st.subheader('Server information')
        if report['server_information']:
            st.json(report['server_information'])
        else:
            st.info('No selected server disclosure headers observed.')
    with cookies_tab:
        rows = report['cookies']
        if rows:
            a, b, c, d = st.columns(4)
            a.metric('Set-Cookie records', len(rows))
            b.metric('Secure attribute', sum(row['Secure'] for row in rows))
            c.metric('HttpOnly attribute', sum(row['HttpOnly'] for row in rows))
            d.metric('Valid explicit SameSite', sum(row['SameSite'] in ('Lax', 'Strict', 'None') for row in rows))
            st.dataframe(rows, hide_index=True, width='stretch')
        else:
            st.info('No Set-Cookie records observed.')
        st.caption('Cookie values are never displayed or saved. Attributes depend on cookie purpose; JavaScript cookies are not inspected. Cookies are not replayed across redirects.')
    with export_tab:
        st.subheader('Download findings')
        st.download_button('Counts only (JSON)', json.dumps(counts, indent=2),
                           file_name='footprint_summary.json', mime='application/json', type='primary')
        st.caption('Excludes URLs, hostnames, IPs, cookie names and page text.')
        st.warning('Detailed exports below can include sensitive URLs and metadata. Review before sharing.')
        st.download_button('Full report (JSON)', json.dumps(report, indent=2, ensure_ascii=False),
                           file_name='footprint_report.json', mime='application/json')
        st.download_button('Filtered links (CSV)', csv_export(filtered, ['Text', 'URL', 'Type']),
                           file_name='footprint_links.csv', mime='text/csv')
        st.download_button('Tracking indicators (CSV)', csv_export(report['trackers'], ['Provider', 'Resource host']),
                           file_name='footprint_trackers.csv', mime='text/csv')
        st.download_button('Security headers (CSV)', csv_export(header_rows, ['Header', 'Status', 'Value', 'Purpose']),
                           file_name='footprint_headers.csv', mime='text/csv')
    st.divider()
    st.caption('Limitations: no JavaScript execution, crawling, authenticated content, or browser-level validation. Run locally; hosted deployments require additional network isolation and rate limits.')


if __name__ == '__main__':
    main()
