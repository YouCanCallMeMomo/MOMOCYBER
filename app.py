#!/usr/bin/env python3
"""MOMOCYBER - Cybersecurity Toolbox Backend"""

from flask import Flask, send_from_directory, request, jsonify
from flask_socketio import SocketIO, emit, join_room
from flask_cors import CORS
import subprocess, threading, socket as net_socket, ssl as ssl_lib
import json, os, hashlib, re, time, urllib.request, urllib.parse
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, 'frontend')
WORDLISTS_DIR = os.path.join(BASE_DIR, 'wordlists')
os.makedirs(WORDLISTS_DIR, exist_ok=True)

app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path='')
app.config['SECRET_KEY'] = 'momocyber-2024'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading',
                    logger=False, engineio_logger=False)

# ── Validation ────────────────────────────────────────────
def validate_host(h):
    h = h.strip().lower()
    h = re.sub(r'^https?://', '', h).split('/')[0].split(':')[0]
    if re.match(r'^[\d\.]+$', h):  # IP
        parts = h.split('.')
        if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            return h
    elif re.match(r'^[a-z0-9][a-z0-9\-\.]{1,253}[a-z0-9]$', h):
        return h
    return None

def ensure_scheme(url):
    if not url.startswith(('http://', 'https://')):
        return 'http://' + url
    return url

# ── Subprocess Streaming ──────────────────────────────────
def stream_cmd(cmd, sid, tool, timeout=300):
    def _run():
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, bufsize=1)
            t0 = time.time()
            socketio.emit('out', {'tool': tool, 'type': 'cmd',
                                  'data': '$ ' + ' '.join(cmd)}, room=sid)
            for line in iter(proc.stdout.readline, ''):
                if time.time() - t0 > timeout:
                    proc.kill()
                    socketio.emit('out', {'tool': tool, 'type': 'error',
                                         'data': '[!] Timeout'}, room=sid)
                    return
                if line.strip():
                    socketio.emit('out', {'tool': tool, 'type': 'output',
                                         'data': line.rstrip()}, room=sid)
            proc.wait()
            socketio.emit('out', {'tool': tool, 'type': 'done',
                                  'data': f'[+] Done in {time.time()-t0:.1f}s (exit:{proc.returncode})'}, room=sid)
        except FileNotFoundError:
            socketio.emit('out', {'tool': tool, 'type': 'error',
                                  'data': f'[!] {cmd[0]} not found. Run: ./setup.sh'}, room=sid)
        except Exception as e:
            socketio.emit('out', {'tool': tool, 'type': 'error', 'data': str(e)}, room=sid)
    threading.Thread(target=_run, daemon=True).start()

def emit_t(sid, tool, t, d):
    socketio.emit('out', {'tool': tool, 'type': t, 'data': d}, room=sid)

# ── Socket Events ─────────────────────────────────────────
@socketio.on('connect')
def on_connect():
    join_room(request.sid)
    emit('connected', {'sid': request.sid})

# ── NMAP ─────────────────────────────────────────────────
@socketio.on('nmap')
def nmap(data):
    target = validate_host(data.get('target', ''))
    if not target:
        emit('out', {'tool': 'nmap', 'type': 'error', 'data': '[!] Invalid target'})
        return
    mode = data.get('mode', 'basic')
    flags = {
        'quick':   ['-T4', '--open', '-F'],
        'basic':   ['-T4', '--open', '-sV', '--version-light'],
        'full':    ['-T4', '--open', '-sV', '-sC', '-p-'],
        'udp':     ['-sU', '--top-ports', '100'],
        'stealth': ['-T2', '-sS', '--open'],
        'vuln':    ['-T4', '--script', 'vuln'],
        'os':      ['-T4', '-O', '--open'],
    }.get(mode, ['-T4', '--open', '-sV', '--version-light'])
    stream_cmd(['nmap'] + flags + [target], request.sid, 'nmap', timeout=600)

# ── GOBUSTER ─────────────────────────────────────────────
@socketio.on('gobuster')
def gobuster(data):
    target = data.get('target', '').strip()
    mode = data.get('mode', 'dir')
    wl_key = data.get('wordlist', 'common')
    sid = request.sid
    wl_map = {
        'common': 'common.txt',
        'small': 'directory-list-2.3-small.txt',
        'medium': 'directory-list-2.3-medium.txt',
        'subdomains': 'subdomains-top1million-5000.txt',
        'api': 'api-endpoints.txt',
    }
    wl = os.path.join(WORDLISTS_DIR, wl_map.get(wl_key, 'common.txt'))
    if not os.path.exists(wl):
        emit_t(sid, 'gobuster', 'error', f'[!] Wordlist missing. Run ./setup.sh first.')
        return
    if mode == 'dir':
        url = ensure_scheme(target)
        cmd = ['gobuster', 'dir', '-u', url, '-w', wl, '-t', '20', '--no-error', '-q']
    elif mode == 'dns':
        host = validate_host(target)
        if not host:
            emit_t(sid, 'gobuster', 'error', '[!] Invalid host')
            return
        cmd = ['gobuster', 'dns', '-d', host, '-w', wl, '-t', '20', '-q']
    elif mode == 'vhost':
        url = ensure_scheme(target)
        cmd = ['gobuster', 'vhost', '-u', url, '-w', wl, '-t', '20', '-q']
    else:
        emit_t(sid, 'gobuster', 'error', '[!] Invalid mode')
        return
    stream_cmd(cmd, sid, 'gobuster', timeout=600)

# ── DNS LOOKUP ───────────────────────────────────────────
@socketio.on('dns')
def dns_lookup(data):
    target = validate_host(data.get('target', ''))
    if not target:
        emit('out', {'tool': 'dns', 'type': 'error', 'data': '[!] Invalid target'})
        return
    rtypes = data.get('types', ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA'])
    sid = request.sid
    def _run():
        emit_t(sid, 'dns', 'info', f'[*] Querying DNS records for: {target}')
        emit_t(sid, 'dns', 'output', '─' * 60)
        has_dig = not subprocess.run(['which', 'dig'], capture_output=True).returncode
        for rtype in rtypes:
            emit_t(sid, 'dns', 'output', f'\n[>] {rtype} Records:')
            if has_dig:
                r = subprocess.run(['dig', '+short', rtype, target], capture_output=True, text=True, timeout=10)
                lines = r.stdout.strip().split('\n')
                for l in lines:
                    if l.strip():
                        emit_t(sid, 'dns', 'output', f'    {l}')
                if not r.stdout.strip():
                    emit_t(sid, 'dns', 'warning', '    (no records)')
            else:
                try:
                    url = f'https://dns.google/resolve?name={target}&type={rtype}'
                    req = urllib.request.Request(url, headers={'User-Agent': 'MOMOCYBER/1.0'})
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        result = json.loads(resp.read())
                    answers = result.get('Answer', [])
                    for ans in answers:
                        emit_t(sid, 'dns', 'output', f'    {ans.get("data","")} [TTL:{ans.get("TTL","")}]')
                    if not answers:
                        emit_t(sid, 'dns', 'warning', '    (no records)')
                except Exception as e:
                    emit_t(sid, 'dns', 'error', f'    Error: {e}')
        emit_t(sid, 'dns', 'done', '[+] DNS lookup complete')
    threading.Thread(target=_run, daemon=True).start()

# ── WHOIS / IP INFO ──────────────────────────────────────
@socketio.on('whois')
def whois_lookup(data):
    raw = data.get('target', '').strip()
    target = validate_host(raw)
    sid = request.sid
    if not target:
        emit_t(sid, 'whois', 'error', '[!] Invalid target format')
        return
    def _run():
        emit_t(sid, 'whois', 'info', f'[*] Looking up: {target}')
        emit_t(sid, 'whois', 'output', '─' * 60)
        # Resolve IP
        try:
            ip = net_socket.gethostbyname(target)
            if ip != target:
                emit_t(sid, 'whois', 'info', f'[*] Resolved: {target} → {ip}')
        except:
            ip = target
        # ip-api.com
        try:
            url = f'http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,query,hosting'
            req = urllib.request.Request(url, headers={'User-Agent': 'MOMOCYBER/1.0'})
            with urllib.request.urlopen(req, timeout=10) as resp:
                info = json.loads(resp.read())
            if info.get('status') == 'success':
                rows = [
                    ('IP Address', info.get('query')),
                    ('Country', f"{info.get('country')} ({info.get('countryCode')})"),
                    ('Region', info.get('regionName')),
                    ('City', info.get('city')),
                    ('ZIP', info.get('zip')),
                    ('Coordinates', f"{info.get('lat')}, {info.get('lon')}"),
                    ('Timezone', info.get('timezone')),
                    ('ISP', info.get('isp')),
                    ('Organization', info.get('org')),
                    ('AS', info.get('as')),
                    ('Hosting/DC', str(info.get('hosting', False))),
                ]
                emit_t(sid, 'whois', 'output', '\n[IP-API Information]')
                for k, v in rows:
                    emit_t(sid, 'whois', 'output', f'  {k:<14}: {v}')
        except Exception as e:
            emit_t(sid, 'whois', 'error', f'[!] ip-api error: {e}')
        # WHOIS subprocess
        emit_t(sid, 'whois', 'output', '\n[WHOIS Data]')
        r = subprocess.run(['whois', target], capture_output=True, text=True, timeout=30)
        for line in r.stdout.split('\n'):
            if line.strip() and not line.startswith('%') and not line.startswith('#'):
                emit_t(sid, 'whois', 'output', f'  {line.strip()}')
        emit_t(sid, 'whois', 'done', '[+] Done')
    threading.Thread(target=_run, daemon=True).start()

# ── HTTP HEADERS ─────────────────────────────────────────
@socketio.on('headers')
def http_headers(data):
    target = ensure_scheme(data.get('target', '').strip())
    sid = request.sid
    def _run():
        emit_t(sid, 'headers', 'info', f'[*] Analyzing: {target}')
        try:
            import urllib.request as ur
            req = ur.Request(target, headers={'User-Agent': 'Mozilla/5.0 MOMOCYBER/1.0'})
            with ur.urlopen(req, timeout=15) as resp:
                headers = dict(resp.getheaders())
                status = resp.status
        except Exception as e:
            emit_t(sid, 'headers', 'error', f'[!] Connection error: {e}')
            return
        emit_t(sid, 'headers', 'output', f'\nHTTP Status: {status}')
        emit_t(sid, 'headers', 'output', '─' * 60)
        emit_t(sid, 'headers', 'output', '\n[All Headers]')
        for k, v in headers.items():
            emit_t(sid, 'headers', 'output', f'  {k}: {v}')
        # Security analysis
        emit_t(sid, 'headers', 'output', '\n[Security Header Analysis]')
        score = 0
        sec_headers = {
            'Strict-Transport-Security': ('HSTS', 20),
            'Content-Security-Policy': ('CSP', 20),
            'X-Frame-Options': ('Clickjacking Protection', 15),
            'X-Content-Type-Options': ('MIME Sniffing Protection', 10),
            'Referrer-Policy': ('Referrer Policy', 10),
            'Permissions-Policy': ('Permissions Policy', 10),
            'X-XSS-Protection': ('XSS Protection', 10),
            'Cache-Control': ('Cache Control', 5),
        }
        for hdr, (name, pts) in sec_headers.items():
            val = headers.get(hdr, '')
            if val:
                emit_t(sid, 'headers', 'ok', f'  [✓] {name}: {val}')
                score += pts
            else:
                emit_t(sid, 'headers', 'missing', f'  [✗] {name}: MISSING')
        # Bad headers
        bad = {'Server': 'Reveals server version', 'X-Powered-By': 'Reveals tech stack',
               'X-AspNet-Version': 'Reveals ASP.NET version'}
        for hdr, reason in bad.items():
            if hdr in headers:
                emit_t(sid, 'headers', 'warning', f'  [!] {hdr}: {headers[hdr]} ({reason})')
        grade = 'A+' if score>=90 else 'A' if score>=80 else 'B' if score>=65 else 'C' if score>=50 else 'D' if score>=35 else 'F'
        emit_t(sid, 'headers', 'done', f'\n[+] Security Score: {score}/100 — Grade: {grade}')
    threading.Thread(target=_run, daemon=True).start()

# ── SSL CHECKER ──────────────────────────────────────────
@socketio.on('ssl')
def ssl_check(data):
    raw = data.get('target', '').strip()
    host = validate_host(raw)
    if not host:
        emit('out', {'tool': 'ssl', 'type': 'error', 'data': '[!] Invalid host'})
        return
    port = int(data.get('port', 443))
    sid = request.sid
    def _run():
        emit_t(sid, 'ssl', 'info', f'[*] SSL/TLS Check: {host}:{port}')
        try:
            ctx = ssl_lib.create_default_context()
            with net_socket.create_connection((host, port), timeout=15) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
            emit_t(sid, 'ssl', 'output', '─' * 60)
            emit_t(sid, 'ssl', 'ok', f'[✓] Connection established')
            emit_t(sid, 'ssl', 'output', f'\n[Protocol]')
            emit_t(sid, 'ssl', 'output', f'  Version : {version}')
            emit_t(sid, 'ssl', 'output', f'  Cipher  : {cipher[0]}')
            emit_t(sid, 'ssl', 'output', f'  Bits    : {cipher[2]}')
            emit_t(sid, 'ssl', 'output', f'\n[Certificate]')
            subj = dict(x[0] for x in cert.get('subject', []))
            issuer = dict(x[0] for x in cert.get('issuer', []))
            emit_t(sid, 'ssl', 'output', f'  Subject : {subj.get("commonName","?")}')
            emit_t(sid, 'ssl', 'output', f'  Issuer  : {issuer.get("organizationName","?")}')
            emit_t(sid, 'ssl', 'output', f'  Issued  : {cert.get("notBefore","?")}')
            emit_t(sid, 'ssl', 'output', f'  Expires : {cert.get("notAfter","?")}')
            sans = cert.get('subjectAltName', [])
            if sans:
                emit_t(sid, 'ssl', 'output', f'  SANs    : {", ".join(v for _,v in sans[:10])}')
            # Version check
            if version in ('TLSv1', 'TLSv1.1'):
                emit_t(sid, 'ssl', 'warning', f'[!] {version} is deprecated and insecure!')
            elif version == 'TLSv1.2':
                emit_t(sid, 'ssl', 'warning', '[~] TLSv1.2 is acceptable but TLSv1.3 preferred')
            else:
                emit_t(sid, 'ssl', 'ok', f'[✓] {version} — Modern protocol')
            emit_t(sid, 'ssl', 'done', '[+] SSL check complete')
        except ssl_lib.SSLCertVerificationError as e:
            emit_t(sid, 'ssl', 'error', f'[✗] Certificate verification FAILED: {e}')
        except Exception as e:
            emit_t(sid, 'ssl', 'error', f'[!] Error: {e}')
    threading.Thread(target=_run, daemon=True).start()

# ── NIKTO ────────────────────────────────────────────────
@socketio.on('nikto')
def nikto(data):
    target = ensure_scheme(data.get('target', '').strip())
    stream_cmd(['nikto', '-h', target, '-C', 'all', '-nointeractive'], request.sid, 'nikto', timeout=600)

# ── NUCLEI ───────────────────────────────────────────────
@socketio.on('nuclei')
def nuclei(data):
    target = ensure_scheme(data.get('target', '').strip())
    severity = data.get('severity', 'medium,high,critical')
    tags = data.get('tags', '')
    cmd = ['nuclei', '-u', target, '-severity', severity, '-silent', '-nc']
    if tags:
        cmd += ['-tags', tags]
    stream_cmd(cmd, request.sid, 'nuclei', timeout=600)

# ── SQLMAP ───────────────────────────────────────────────
@socketio.on('sqlmap')
def sqlmap(data):
    target = ensure_scheme(data.get('target', '').strip())
    level = data.get('level', '1')
    risk = data.get('risk', '1')
    extra = data.get('extra', '')
    cmd = ['sqlmap', '-u', target, '--level', level, '--risk', risk,
           '--batch', '--smart', '--random-agent', '--output-dir', '/tmp/sqlmap_out']
    if extra:
        cmd += extra.split()
    stream_cmd(cmd, request.sid, 'sqlmap', timeout=600)

# ── WHATWEB ──────────────────────────────────────────────
@socketio.on('whatweb')
def whatweb(data):
    target = ensure_scheme(data.get('target', '').strip())
    stream_cmd(['whatweb', '-v', '-a', '3', target], request.sid, 'whatweb', timeout=120)

# ── HASH GENERATOR ───────────────────────────────────────
@app.route('/api/hash', methods=['POST'])
def hash_gen():
    d = request.json
    text = d.get('text', '')
    algo = d.get('algo', 'sha256').lower()
    algos = {
        'md5': hashlib.md5, 'sha1': hashlib.sha1,
        'sha256': hashlib.sha256, 'sha512': hashlib.sha512,
        'sha3_256': hashlib.sha3_256, 'sha3_512': hashlib.sha3_512,
    }
    if algo not in algos:
        return jsonify({'error': 'Unknown algorithm'}), 400
    h = algos[algo](text.encode()).hexdigest()
    return jsonify({'hash': h, 'algo': algo, 'input_len': len(text)})

# ── VIRUSTOTAL ───────────────────────────────────────────
@app.route('/api/virustotal', methods=['POST'])
def virustotal():
    d = request.json
    apikey = d.get('apikey', '')
    target = d.get('target', '').strip()
    ioc_type = d.get('type', 'url')
    if not apikey:
        return jsonify({'error': 'API key required'}), 400
    try:
        import urllib.request as ur
        if ioc_type == 'ip':
            url = f'https://www.virustotal.com/api/v3/ip_addresses/{target}'
        elif ioc_type == 'domain':
            url = f'https://www.virustotal.com/api/v3/domains/{target}'
        elif ioc_type == 'hash':
            url = f'https://www.virustotal.com/api/v3/files/{target}'
        else:
            import base64 as b64
            url_id = b64.urlsafe_b64encode(target.encode()).decode().rstrip('=')
            url = f'https://www.virustotal.com/api/v3/urls/{url_id}'
        req = ur.Request(url, headers={'x-apikey': apikey, 'User-Agent': 'MOMOCYBER/1.0'})
        with ur.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read())
        return jsonify(data)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ── SHODAN ───────────────────────────────────────────────
@app.route('/api/shodan', methods=['POST'])
def shodan():
    d = request.json
    apikey = d.get('apikey', '')
    ip = d.get('ip', '').strip()
    if not apikey or not ip:
        return jsonify({'error': 'API key and IP required'}), 400
    try:
        url = f'https://api.shodan.io/shodan/host/{ip}?key={apikey}'
        req = urllib.request.Request(url, headers={'User-Agent': 'MOMOCYBER/1.0'})
        with urllib.request.urlopen(req, timeout=20) as resp:
            return jsonify(json.loads(resp.read()))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ── SERVE FRONTEND ───────────────────────────────────────
@app.route('/')
def index():
    return send_from_directory(FRONTEND_DIR, 'index.html')

@app.route('/<path:path>')
def static_files(path):
    return send_from_directory(FRONTEND_DIR, path)

if __name__ == '__main__':
    print('\n  ███╗   ███╗ ██████╗ ███╗   ███╗ ██████╗')
    print('  ████╗ ████║██╔═══██╗████╗ ████║██╔═══██╗')
    print('  ██╔████╔██║██║   ██║██╔████╔██║██║   ██║')
    print('  ██║╚██╔╝██║██║   ██║██║╚██╔╝██║██║   ██║')
    print('  ██║ ╚═╝ ██║╚██████╔╝██║ ╚═╝ ██║╚██████╔╝')
    print('  ╚═╝     ╚═╝ ╚═════╝ ╚═╝     ╚═╝ ╚═════╝')
    print('\n  CYBER Security Toolbox — http://localhost:5001\n')
    socketio.run(app, host='0.0.0.0', port=5001, debug=False)
