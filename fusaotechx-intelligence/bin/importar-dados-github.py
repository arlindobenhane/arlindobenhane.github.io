#!/usr/bin/env python3
"""Converte os dados das ferramentas de código aberto para os ficheiros usados pela plataforma (resources/oss).

Uso: python3 -I bin/importar-dados-github.py PASTA_DOS_REPOSITORIOS PASTA_DOS_PACOTES
Só é preciso para atualizar os dados. O servidor não usa Python.
"""
import glob, ipaddress, json, os, re, sys, tomllib
from urllib.parse import urlparse

R, P = sys.argv[1].rstrip('/'), sys.argv[2].rstrip('/')
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'resources', 'oss')
os.makedirs(OUT, exist_ok=True)
load = lambda f: json.load(open(f, encoding='utf-8'))


def save(name, data):
    with open(f'{OUT}/{name}', 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, separators=(',', ':'))
    print(f'{name}: {len(data)} entradas, {os.path.getsize(f"{OUT}/{name}") // 1024} KB')


def reg(url):
    h = (urlparse(url).hostname or '').lower()
    p = h.split('.')
    n = 3 if len(p) > 2 and len(p[-1]) == 2 and p[-2] in ('co', 'com', 'org', 'net', 'gov', 'edu', 'ac') else 2
    return '.'.join(p[-n:])


# ---------------------------------------------------------------- nomes de utilizador
# Fora do catálogo: conteúdo sexual, encontros, saúde, política e religião (revelam aspetos íntimos de uma pessoa).
CAT = {'social': 'Redes sociais', 'gaming': 'Jogos', 'tech': 'Tecnologia', 'hobby': 'Passatempos', 'coding': 'Programação', 'misc': 'Outros', 'finance': 'Finanças', 'business': 'Negócios', 'music': 'Música', 'shopping': 'Compras', 'images': 'Fotografia', 'blog': 'Blogues', 'art': 'Arte', 'video': 'Vídeo', 'news': 'Notícias', 'archived': 'Arquivo'}
PRIVATE = {'porn', 'dating', 'gambling', 'religion', 'health', 'medicine', 'politics', 'erotic', 'lgbt', 'webcam', 'nsfw', 'adult', 'sex'}
PRIVATE_RE = re.compile(r'porn|xxx|sex|nude|fetish|bdsm|escort|onlyfans|fansly|chaturbate|xvideo|xhamster|hentai|dating|tinder|grindr|swing|kink|cam4|bongacams|stripchat|erotic|adult|lgbt|gay|casino|poker|\bbet|christian|islam|church|cancer|depress|recovery|7cups|patient', re.I)
KNOWN = {'github.com', 'gitlab.com', 'keybase.io', 'tiktok.com', 'medium.com', 'pinterest.com', 'youtube.com', 'reddit.com', 'stackoverflow.com', 'ycombinator.com', 'dev.to', 'docker.com', 'codeberg.org', 'bsky.app', 'mastodon.social', 'instagram.com', 'x.com', 'twitter.com', 'facebook.com', 'linkedin.com', 't.me', 'snapchat.com', 'twitch.tv'}
seen = set(KNOWN)

w = load(f'{R}/webbreacher/whatsmyname/wmn-data.json')
wmn = []
for s in w['sites']:
    d = reg(s['uri_check'])
    if s['cat'] not in CAT or s.get('protection') or s.get('post_body') or s.get('valid') is False or not s['uri_check'].startswith('http') or d in KNOWN or PRIVATE_RE.search(s['name'] + ' ' + s['uri_check']) or not s['e_string']:
        continue
    seen.add(d)
    wmn.append({k: v for k, v in {'n': s['name'], 'u': s['uri_check'], 'p': s.get('uri_pretty'), 'c': CAT[s['cat']], 'k': 'par', 'ec': s['e_code'], 'es': [s['e_string']], 'mc': s['m_code'], 'ms': [s['m_string']] if s['m_string'] else None, 'h': s.get('headers'), 'x': s.get('strip_bad_char'), 's': 'WhatsMyName'}.items() if v})
save('nomes-whatsmyname.json', wmn)

sm = []
sh = load(glob.glob(f'{P}/sherlock_project-*/sherlock_project/resources/data.json')[0])
for n, s in sh.items():
    if not isinstance(s, dict) or s.get('isNSFW') or s.get('request_payload') or s.get('request_method') == 'POST':
        continue
    d = reg(s['url'])
    if d in seen or PRIVATE_RE.search(n + ' ' + s['url']):
        continue
    kind = {'status_code': 'codigo', 'message': 'texto', 'response_url': 'destino'}[s['errorType'] if isinstance(s['errorType'], str) else s['errorType'][0]]
    msg = s.get('errorMsg')
    seen.add(d)
    f = lambda u: u.replace('{}', '{account}')
    sm.append({k: v for k, v in {'n': n, 'u': f(s.get('urlProbe') or s['url']), 'p': f(s['url']) if s.get('urlProbe') else None, 'c': 'Outros', 'k': kind, 'ms': [msg] if isinstance(msg, str) else msg, 'r': s.get('regexCheck'), 'h': s.get('headers'), 's': 'Sherlock'}.items() if v})
n_sherlock = len(sm)

m = load(glob.glob(f'{P}/maigret-*/maigret/resources/data.json')[0])
TAG = {'forum': 'Fóruns', 'discussion': 'Fóruns', 'social': 'Redes sociais', 'gaming': 'Jogos', 'coding': 'Programação', 'tech': 'Tecnologia', 'music': 'Música', 'streaming': 'Vídeo', 'video': 'Vídeo', 'photo': 'Fotografia', 'art': 'Arte', 'design': 'Arte', 'blog': 'Blogues', 'news': 'Notícias', 'shopping': 'Compras', 'finance': 'Finanças', 'crypto': 'Finanças', 'business': 'Negócios', 'professional': 'Negócios', 'education': 'Educação', 'research': 'Educação', 'science': 'Educação', 'books': 'Livros e escrita', 'writing': 'Livros e escrita', 'hobby': 'Passatempos', 'sport': 'Desporto', 'travel': 'Viagens', 'wiki': 'Wikis'}
for n, s in sorted(m['sites'].items(), key=lambda x: x[1].get('alexaRank') or 9e9):
    if len(sm) - n_sherlock >= 450:
        break
    s = {**(m['engines'].get(s.get('engine'), {}).get('site') or {}), **s}
    tags = set(s.get('tags') or [])
    if s.get('disabled') or s.get('type', 'username') != 'username' or s.get('activation') or s.get('source') or s.get('requestMethod', 'GET') != 'GET' or tags & PRIVATE or PRIVATE_RE.search(n + ' ' + s.get('url', '')):
        continue
    f = lambda u: u.replace('{urlMain}', s.get('urlMain', '').rstrip('/')).replace('{urlSubpath}', s.get('urlSubpath', '')).replace('{username}', '{account}')
    url, probe = f(s['url']), f(s.get('urlProbe') or s['url'])
    d = reg(url)
    kind = {'status_code': 'codigo', 'message': 'texto', 'response_url': 'destino'}.get(s.get('checkType'))
    if not kind or d in seen or '{account}' not in probe or re.search(r'\{(?!account)', probe) or not probe.startswith('http') or (kind == 'texto' and not s.get('absenceStrs')):
        continue
    seen.add(d)
    sm.append({k: v for k, v in {'n': n.split(' (')[0], 'u': probe, 'p': url if probe != url else None, 'c': next((TAG[t] for t in (s.get('tags') or []) if t in TAG), 'Outros'), 'k': kind, 'es': s.get('presenseStrs') if kind == 'texto' else None, 'ms': s.get('absenceStrs') if kind == 'texto' else None, 'r': s.get('regexCheck'), 'h': {k: v for k, v in (s.get('headers') or {}).items() if k.lower() not in ('user-agent', 'authorization', 'cookie')} or None, 's': 'Maigret'}.items() if v})
# O PHP não conhece \uXXXX nas expressões: passa a ser o próprio carácter.
for s in sm:
    if 'r' in s:
        s['r'] = re.sub(r'\\u([0-9a-f]{4})', lambda m: chr(int(m[1], 16)), s['r']).replace('\\Z', '$')
save('nomes-sherlock-maigret.json', sm)
print('  Sherlock', n_sherlock, 'Maigret', len(sm) - n_sherlock)

# ---------------------------------------------------------------- tecnologias (wappalyzergo)
CATS = {1: 'Gestão de conteúdos', 2: 'Fóruns', 6: 'Comércio eletrónico', 10: 'Análise de audiências', 11: 'Blogues', 12: 'Biblioteca JavaScript', 18: 'Framework web', 19: 'Diversos', 21: 'Ensino', 22: 'Servidor web', 23: 'Cache', 27: 'Linguagem', 28: 'Sistema operativo', 31: 'CDN', 32: 'Marketing', 34: 'Base de dados', 36: 'Publicidade', 41: 'Pagamentos', 42: 'Gestor de etiquetas', 52: 'Conversação ao vivo', 53: 'CRM', 57: 'Gerador de sites', 59: 'Biblioteca JavaScript', 62: 'Plataforma', 64: 'Proxy inverso', 66: 'Framework visual', 67: 'Consentimento de cookies', 75: 'Correio', 16: 'Segurança', 69: 'Autenticação', 87: 'Extensão WordPress', 80: 'Tema WordPress', 88: 'Alojamento', 51: 'Construtor de páginas', 17: 'Tipos de letra', 26: 'Framework móvel', 35: 'Mapas', 14: 'Leitor de vídeo', 29: 'Motor de pesquisa', 78: 'Monitorização', 13: 'Registo de erros'}
apps = {}
for n, a in load(f'{R}/projectdiscovery/wappalyzergo/fingerprints_data.json')['apps'].items():
    e = {}
    for src, dst in (('headers', 'h'), ('cookies', 'k'), ('meta', 'm')):
        if a.get(src):
            e[dst] = {k.lower(): (v if isinstance(v, str) else (v[0] if v else '')) for k, v in a[src].items()}
    for src, dst in (('html', 't'), ('scriptSrc', 's')):
        if a.get(src):
            e[dst] = a[src] if isinstance(a[src], list) else [a[src]]
    if e:
        e['c'] = next((CATS[c] for c in a.get('cats', []) if c in CATS), 'Diversos')
        if a.get('implies'):
            e['i'] = [i.split('\\;')[0] for i in (a['implies'] if isinstance(a['implies'], list) else [a['implies']])]
        apps[n] = e
save('tecnologias.json', apps)

# ---------------------------------------------------------------- bibliotecas vulneráveis (Retire.js)
ver = r'[0-9][0-9.a-z_\\-]+'
libs = {}
for n, l in load(f'{R}/retirejs/retire.js/repository/jsrepository.json').items():
    x = l.get('extractors', {})
    f = lambda k: [p.replace('§§version§§', ver) for p in x.get(k, [])]
    v = [{'a': i.get('atOrAbove'), 'b': i.get('below'), 'g': i.get('severity', 'medium'), 'c': i.get('identifiers', {}).get('CVE', []), 'l': next((u for u in i.get('info', []) if 'nvd.nist' in u or 'github.com' in u), (i.get('info') or [None])[0])} for i in l.get('vulnerabilities', []) if i.get('below')]
    if v and any(f(k) for k in ('uri', 'filename', 'filecontent')):
        libs[n] = {'u': f('uri'), 'f': f('filename'), 't': f('filecontent'), 'v': v}
save('bibliotecas.json', libs)

# ---------------------------------------------------------------- firewalls (wafw00f): só assinaturas passivas
waf = {}
for f in sorted(glob.glob(f'{P}/wafw00f-*/wafw00f/plugins/*.py')):
    t = open(f, encoding='utf-8').read()
    name = re.search(r"^NAME = '(.+?)'", t, re.M)
    # Assinaturas combinadas (várias condições em simultâneo) ou que exijam enviar um ataque ficam de fora.
    if not name or 'def check_schema' in t:
        continue
    e = {'h': [], 'k': [], 't': []}
    q = r"r?(?P<q>'|\")(?P<v>.*?)(?<!\\)(?P=q)"
    for l in t.splitlines():
        if 'attack=True' in l or 'if not' in l:
            continue
        if x := re.search(r"matchHeader\(\(\s*r?['\"]([^'\"]+)['\"]\s*,\s*" + q, l):
            e['h'].append([x[1].lower(), x['v']])
        elif x := re.search(r'matchCookie\(\s*' + q, l):
            e['k'].append(x['v'])
        elif x := re.search(r'matchContent\(\s*' + q, l):
            e['t'].append(x['v'])
    if any(e.values()):
        waf[name[1]] = {k: v for k, v in e.items() if v}
save('firewalls.json', waf)

# ---------------------------------------------------------------- subdomínios abandonados (can-i-take-over-xyz)
save('subdominios-abandonados.json', [{'s': i['service'], 'c': i['cname'], 'f': i['fingerprint'], 'n': i['nxdomain']} for i in load(f'{R}/edoverflow/can-i-take-over-xyz/fingerprints.json') if i['vulnerable'] and i['cname']])

# ---------------------------------------------------------------- segredos publicados (Gitleaks)
rules = []
for r in tomllib.load(open(f'{R}/gitleaks/gitleaks/config/gitleaks.toml', 'rb'))['rules']:
    if r.get('regex') and not r.get('path') and r['id'] not in ('generic-api-key', 'sourcegraph-access-token'):
        rules.append({'i': r['id'], 'r': re.sub(r'\(\?P<', '(?<', r['regex']).replace(r'\z', '$'), 'e': r.get('entropy', 0), 'k': [k.lower() for k in r.get('keywords', [])], 'g': r.get('secretGroup', 0)})
save('segredos.json', rules)

# ---------------------------------------------------------------- listas de contexto (MISP warninglists)
L = {'cloudflare': 'Rede da Cloudflare', 'amazon-aws': 'Nuvem Amazon AWS', 'microsoft-azure': 'Nuvem Microsoft Azure', 'google-gcp': 'Nuvem Google Cloud', 'oracle-oci': 'Nuvem Oracle', 'digitalocean': 'Nuvem DigitalOcean', 'ovh-cluster': 'Alojamento OVH', 'fastly': 'CDN Fastly', 'akamai': 'CDN Akamai', 'googlebot': 'Robô de indexação da Google', 'vpn-ipv4': 'Serviço de VPN comercial', 'tor-exit-nodes': 'Saída da rede Tor', 'sinkholes': 'Sinkhole (servidor de contenção de malware)',
     'url-shortener': 'Encurtador de endereços', 'dynamic-dns': 'DNS dinâmico', 'parking-domain': 'Servidor de domínios estacionados', 'link-in-bio': 'Página de ligações (link in bio)', 'lots-project': 'Plataforma legítima muito usada para alojar phishing', 'bank-website': 'Site de banco', 'university_domains': 'Universidade', 'crl-hostname': 'Infraestrutura de certificados', 'phone_numbers': 'Número reservado para ficção ou exemplos'}
lists = {}
for d, label in L.items():
    x = load(f'{R}/misp/misp-warninglists/lists/{d}/list.json')
    lists[d] = {'n': label, 't': x['type'], 'l': sorted(set(str(i).strip().lower().lstrip('.') if x['type'] != 'regex' else i for i in x['list']))}
scan = {}
for f in glob.glob(f'{R}/misp/misp-warninglists/lists/*scann*/list.json'):
    x = load(f)
    if x['type'] == 'cidr':
        who = re.sub(r'-(nt-)?scann(ing|er)$', '', f.split('/')[-2])
        scan.setdefault(who, []).extend(x['list'])
lists['scanners'] = {'n': 'Serviço que varre a Internet', 't': 'cidr', 'l': sorted({i for v in scan.values() for i in v})}
print('  varredores:', len(scan))
save('listas-misp.json', lists)

d = set(open(f'{R}/disposable-email-domains/disposable-email-domains/disposable_email_blocklist.conf').read().split())
open(f'{OUT}/emails-descartaveis.txt', 'w').write('\n'.join(sorted(d)) + '\n')
print('emails-descartaveis.txt:', len(d))

# ---------------------------------------------------------------- diretório (OSINT Framework)
# Só as pastas com tradução entram. Ficam de fora a procura de pessoas e os registos civis, que expõem particulares.
TOP = {'Username': 'Nomes de utilizador', 'Email Address': 'Email', 'Domain Name': 'Domínios', 'Cloud Infrastructure': 'Nuvem', 'IP & MAC Address': 'Endereços IP e MAC', 'Images / Videos / Docs': 'Imagens, vídeos e documentos', 'Social Networks': 'Redes sociais', 'Instant Messaging': 'Mensagens instantâneas', 'Telephone Numbers': 'Telefones', 'Compliance & Risk Intelligence': 'Sanções e risco', 'Business Records': 'Empresas', 'Transportation': 'Transportes', 'Geolocation Tools / Maps': 'Mapas e geolocalização', 'Search Engines': 'Motores de pesquisa', 'Online Communities': 'Fóruns e comunidades', 'Archives': 'Arquivos da Internet', 'Language Translation': 'Tradução', 'Mobile OSINT': 'Telemóveis e aplicações', 'Dark Web': 'Rede Tor', 'Disinformation & Media Verification': 'Verificação de factos', 'Blockchain & Cryptocurrency': 'Criptomoedas', 'Classifieds': 'Classificados', 'Encoding / Decoding': 'Codificação', 'Malicious File Analysis': 'Análise de ficheiros maliciosos', 'Cyber Threat Intelligence': 'Ameaças informáticas', 'OpSec': 'Proteção do investigador', 'Documentation / Evidence Capture': 'Recolha de provas', 'Training': 'Formação'}
tree, total = {}, 0
def walk(x, path):
    global total
    for c in x.get('children', []):
        p = path + [c['name']]
        if c.get('children') is not None:
            walk(c, p)
        elif path[0] in TOP and c.get('url', '').startswith('http') and not c.get('deprecated') and c.get('status', 'live') == 'live' and not PRIVATE_RE.search(' '.join(p) + c['url']):
            tree.setdefault(TOP[path[0]], []).append([re.sub(r'\s*\([TDRM]\)$', '', c['name']), c['url'], (1 if c.get('pricing') == 'free' else 0) | (2 if c.get('registration') else 0) | (4 if c.get('localInstall') else 0)])
            total += 1
walk(load(f'{R}/lockfale/osint-framework/public/arf.json'), [])
save('diretorio.json', tree)
print('  ligações:', total)
