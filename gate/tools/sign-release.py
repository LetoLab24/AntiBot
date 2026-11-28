"""Описание релиза привратника для обновления по кнопке (с 0.4.0): gate/LATEST.json и подпись gate/LATEST.sig.

    python gate/tools/sign-release.py ЗАКРЫТЫЙ_КЛЮЧ.pem [ДАТА]

Версия — из gate.php (const VERSION), метка — gate-vВЕРСИЯ, «что нового» — раздел этой версии из CHANGELOG.md (простым
текстом), хэши SHA-256 файлов gate.php, mark.js, sync.php, data.htaccess — как они лежат в папке (переводы строк LF).
Подпись — openssl dgst -sha256 -sign (RSA), в LATEST.sig — base64. Закрытый ключ в репозиторий не кладётся; открытый
встроен в gate.php (RELEASE_PUB). LATEST.json и LATEST.sig коммитятся в main вместе с релизом: привратники раз в сутки
читают их оттуда и ставят файлы по метке релиза, только если подпись и хэши сошлись.
"""
import base64, datetime, hashlib, json, os, re, subprocess, sys, tempfile

GATE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ['gate.php', 'mark.js', 'sync.php', 'data.htaccess']


def notes(version):
    cl = open(os.path.join(GATE, 'CHANGELOG.md'), encoding='utf-8').read()
    m = re.search(r'^## ' + re.escape(version) + r'\b[^\n]*\n(.*?)(?=^## |\Z)', cl, re.S | re.M)
    if not m:
        sys.exit('в CHANGELOG.md нет раздела ## %s' % version)
    t = m.group(1).strip()
    t = re.sub(r'\*\*([^*]+)\*\*', r'\1', t)
    t = t.replace('`', '')
    return t[:2000]


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    key = sys.argv[1]
    src = open(os.path.join(GATE, 'gate.php'), encoding='utf-8').read()
    version = re.search(r"const VERSION = '([0-9.]+)';", src).group(1)
    files = {}
    for f in FILES:
        raw = open(os.path.join(GATE, f), 'rb').read()
        if b'\r' in raw:
            sys.exit('%s: переводы строк не LF — хэш не сойдётся с GitHub' % f)
        files[f] = hashlib.sha256(raw).hexdigest()
    date = sys.argv[2] if len(sys.argv) > 2 else datetime.date.today().strftime('%d.%m.%Y')
    man = {'version': version, 'tag': 'gate-v' + version, 'date': date, 'notes': notes(version), 'files': files}
    body = json.dumps(man, ensure_ascii=False, indent=1, sort_keys=True).encode('utf-8') + b'\n'
    with tempfile.TemporaryDirectory() as d:
        mf = os.path.join(d, 'm.json')
        sf = os.path.join(d, 'm.sig')
        open(mf, 'wb').write(body)
        subprocess.run(['openssl', 'dgst', '-sha256', '-sign', key, '-out', sf, mf], check=True)
        sig = base64.b64encode(open(sf, 'rb').read()) + b'\n'
    open(os.path.join(GATE, 'LATEST.json'), 'wb').write(body)
    open(os.path.join(GATE, 'LATEST.sig'), 'wb').write(sig)
    print('LATEST.json: %s, %s, %d файла; LATEST.sig — %d байт' % (version, date, len(files), len(sig)))


if __name__ == '__main__':
    main()
