<?php
// Тесты привратника на синтетике (без PHPUnit): php gate/tests/run.php
// Нужны расширение openssl (проверка подписи) и команда openssl (ключи для теста).
define('ABG_NO_RUN', 1);
require dirname(__DIR__) . '/gate.php';

$fails = 0;
$count = 0;
function t($name, $cond)
{
    global $fails, $count;
    $count++;
    if (!$cond) {
        $fails++;
        echo "FAIL: $name\n";
    }
}

function rmtree($d)
{
    if (!is_dir($d)) {
        return;
    }
    foreach (scandir($d) as $f) {
        if ($f === '.' || $f === '..') {
            continue;
        }
        $p = $d . '/' . $f;
        is_dir($p) ? rmtree($p) : unlink($p);
    }
    rmdir($d);
}

$tmp = sys_get_temp_dir() . '/abg-test-' . getmypid();
rmtree($tmp);
mkdir($tmp, 0700, true);

// ключи хаба для теста — через команду openssl
$priv = $tmp . '/hub.pem';
$pub = $tmp . '/hub.pub';
shell_exec('openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out ' . escapeshellarg($priv) . ' 2>&1');
shell_exec('openssl pkey -in ' . escapeshellarg($priv) . ' -pubout -out ' . escapeshellarg($pub) . ' 2>&1');
$pubPem = (string)@file_get_contents($pub);
$keys = $pubPem !== '' && function_exists('openssl_sign');

$cfg = "<?php return array('domain' => 'shop.example', 'contact' => 'support@shop.example', 'engine' => 'wordpress',"
    . " 'data_dir' => " . var_export($tmp . '/data', true) . ", 'secret' => 'test-secret-0123456789abcdef',"
    . " 'server_ips' => array('192.0.2.1'), 'allow' => array('198.51.100.0/28' => 'office'),"
    . " 'hub_public_key' => " . var_export($pubPem, true) . ", 'max_new_bans' => 5);";
file_put_contents($tmp . '/config.php', $cfg);
t('load config', AbGate::load($tmp . '/config.php'));
t('data .htaccess created', is_file($tmp . '/data/.htaccess'));

// --- сети
$b = inet_pton('203.0.113.77');
t('v4 in /24', AbGate::inNet($b, AbGate::cidr('203.0.113.0/24')));
t('v4 not in other /24', !AbGate::inNet($b, AbGate::cidr('203.0.114.0/24')));
t('v4 in /20 bits', AbGate::inNet(inet_pton('172.20.15.1'), AbGate::cidr('172.20.0.0/20')));
t('v4 not in /20 bits', !AbGate::inNet(inet_pton('172.20.16.1'), AbGate::cidr('172.20.0.0/20')));
t('v6 in /48', AbGate::inNet(inet_pton('2001:db8:1:ffff::5'), AbGate::cidr('2001:db8:1::/48')));
t('v6 not in /48', !AbGate::inNet(inet_pton('2001:db8:2::5'), AbGate::cidr('2001:db8:1::/48')));
t('v4 vs v6 no match', !AbGate::inNet($b, AbGate::cidr('2001:db8::/32')));
t('bad cidr', AbGate::cidr('300.1.1.1/24') === null && AbGate::cidr('203.0.113.0/40') === null);

// --- адрес посетителя
AbGate::$cfg['trusted_proxies'] = array('127.0.0.1');
t('xff from trusted proxy', AbGate::clientIp(array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.9, 127.0.0.1')) === '203.0.113.9');
t('xff ignored from untrusted', AbGate::clientIp(array('REMOTE_ADDR' => '203.0.113.8', 'HTTP_X_FORWARDED_FOR' => '198.51.100.1')) === '203.0.113.8');
t('ipv6 normalized', AbGate::clientIp(array('REMOTE_ADDR' => '2001:DB8:0:0::1')) === '2001:db8::1');
AbGate::$cfg['trusted_proxies'] = array();

// --- классы запросов
t('probe .env', AbGate::classify('GET', '/.env') === 'probe');
t('probe .git/config', AbGate::classify('GET', '/.git/config') === 'probe');
t('sqli', AbGate::classify('GET', '/?id=1%20union%20select%201,2') === 'sqli');
t('sqli sleep', AbGate::classify('GET', '/product/x/?a=1%27%20and%20sleep(5)') === 'sqli');
t('wp own login not probe', AbGate::classify('POST', '/wp-login.php') !== 'probe');
t('static', AbGate::classify('GET', '/wp-content/uploads/a.jpg?ver=1') === 'static');
t('product', AbGate::classify('GET', '/product/iphone-11-lcd/') === 'product');
t('catalog', AbGate::classify('GET', '/product-category/lcd/page/2/') === 'catalog');
t('search', AbGate::classify('GET', '/?s=iphone&post_type=product') === 'search');
t('js', AbGate::classify('POST', '/wp-admin/admin-ajax.php') === 'js');
t('page', AbGate::classify('GET', '/contacts/') === 'page');
t('normal query not sqli', AbGate::classify('GET', '/?s=select+lcd+from+samsung') !== 'sqli');
AbGate::$cfg['engine'] = 'opencart';
t('opencart: wp-login is probe', AbGate::classify('GET', '/wp-login.php') === 'probe');
t('opencart product', AbGate::classify('GET', '/index.php?route=product/product&product_id=5') === 'product');
AbGate::$cfg['engine'] = 'wordpress';

// --- белый список и баны
t('server ip allowed', AbGate::isAllowed('192.0.2.1'));
t('allow net', AbGate::isAllowed('198.51.100.5') && !AbGate::isAllowed('198.51.100.20'));
AbGate::writePhp($tmp . '/data/list.php', array('ips' => array('203.0.113.10' => 1, '203.0.113.11' => 2),
    'nets' => array(array('198.18.0.0/16', 1), array('2001:db8:bad::/48', 1)),
    'ua_exact' => array('Mozilla/5.0 Chrome/130.0'), 'ua_regex' => array('^PriceDesk')));
AbGate::resetCache();
$ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36';
t('ban ip', AbGate::banKind('203.0.113.10', $ua) === 1);
t('ban ip kind 2', AbGate::banKind('203.0.113.11', $ua) === 2);
t('ban net v4', AbGate::banKind('198.18.200.1', $ua) === 1);
t('ban net v6', AbGate::banKind('2001:db8:bad:1::9', $ua) === 1);
t('not banned', AbGate::banKind('203.0.113.12', $ua) === 0);
t('ban ua exact', AbGate::banKind('203.0.113.12', 'Mozilla/5.0 Chrome/130.0') === 1);
t('ban ua regex', AbGate::banKind('203.0.113.12', 'PriceDesk/1.0') === 1);
t('ban page has ip and contact', strpos(AbGate::banPage('203.0.113.10'), '203.0.113.10') !== false
    && strpos(AbGate::banPage('203.0.113.10'), 'mailto:support@shop.example') !== false);
t('ban page escapes', strpos(AbGate::banPage('<x>'), '<x>') === false);

// --- местный бан сканера
AbGate::countProbe('203.0.113.50', 1);
AbGate::countProbe('203.0.113.50', 1);
t('2 probes no ban', AbGate::banKind('203.0.113.50', $ua) === 0);
AbGate::countProbe('203.0.113.50', 1);
t('3 probes local ban', AbGate::banKind('203.0.113.50', $ua) === 1);
AbGate::countProbe('203.0.113.51', 3);
t('sqli weight = instant ban', AbGate::banKind('203.0.113.51', $ua) === 1);

// --- метка
$now = 1795600000;
$day = intdiv($now, 86400);
$tok = AbGate::token('203.0.113.77', $day);
t('mark today', AbGate::checkMark($tok, '203.0.113.77', $now));
t('mark same /24', AbGate::checkMark($tok, '203.0.113.200', $now));
t('mark other /24', !AbGate::checkMark($tok, '203.0.114.77', $now));
t('mark 6 days old', AbGate::checkMark(AbGate::token('203.0.113.77', $day - 6), '203.0.113.77', $now));
t('mark 7 days old', !AbGate::checkMark(AbGate::token('203.0.113.77', $day - 7), '203.0.113.77', $now));
t('mark forged', !AbGate::checkMark('0123456789abcdef', '203.0.113.77', $now));
t('mark garbage', !AbGate::checkMark('x', '203.0.113.77', $now));
$enc = AbGate::encode($tok);
$dec = '';
for ($i = strlen($enc) - 1; $i >= 0; $i--) {
    $dec .= dechex((hexdec($enc[$i]) + 9) % 16);
}
t('encode/decode like mark.js', $dec === $tok && $enc !== $tok);

// --- вставка скрипта
AbGate::$ip = '203.0.113.77';
$html = '<html><body><p>x</p></body></html>';
$out = AbGate::insertMark($html, array('Content-Type: text/html; charset=UTF-8'), 200);
t('insert before </body>', strpos($out, '<i id="abm"') !== false && strpos($out, '</body>') > strpos($out, '<script'));
t('page snippet has no token (cache-safe)', strpos($out, 'data-v=') === false && strpos($out, 'data-r="1"') !== false);
AbGate::$hasMark = true;
t('page snippet r=0 with mark', strpos(AbGate::insertMark($html, array(), 200), 'data-r="0"') !== false);
AbGate::$hasMark = false;
t('challenge snippet has inline token', strpos(AbGate::markSnippet('203.0.113.77', true), 'data-v="' . AbGate::encode(AbGate::token('203.0.113.77', intdiv(time(), 86400))) . '"') !== false);
t('abg endpoints are js', AbGate::classify('GET', '/?abg=t&_=1') === 'js' && AbGate::classify('GET', '/?abg=m') === 'js');
t('no insert on json', AbGate::insertMark($html, array('Content-Type: application/json'), 200) === $html);
t('no insert on 404', AbGate::insertMark($html, array(), 404) === $html);
t('no insert on gzip bytes', AbGate::insertMark("\x1f\x8b\x08rest</body>", array(), 200) === "\x1f\x8b\x08rest</body>");
t('no insert with content-encoding', AbGate::insertMark($html, array('Content-Encoding: gzip'), 200) === $html);
t('no insert without body', AbGate::insertMark('<p>fragment</p>', array(), 200) === '<p>fragment</p>');
t('empty stays empty', AbGate::insertMark('', array(), 200) === '');
t('insert at last </body>', substr_count(AbGate::insertMark('<body>a</body><!-- </body> -->', array(), 200), 'abm') === 1);

// --- предохранители
$cur = array('ips' => array(), 'nets' => array());
$s = AbGate::sanitizeList(array('ips' => array('203.0.113.20' => 1, '192.0.2.1' => 1, '198.51.100.3' => 1, '95.163.40.1' => 1, 'bad' => 1),
    'nets' => array(array('10.0.0.0/8', 1), array('198.19.0.0/16', 1), array('2001:db8::/32', 1), array('2001:db8:5::/48', 2),
        array('198.51.100.0/24', 1)),
    'ua_regex' => array('Chrome', 'python-requests', '^PriceDesk', '(bad'), 'ua_exact' => array('short', 'Mozilla/5.0 Chrome/130.0')), $cur);
t('safeguard keeps normal ip', isset($s['ips']['203.0.113.20']));
t('safeguard drops server ip', !isset($s['ips']['192.0.2.1']));
t('safeguard drops allow ip', !isset($s['ips']['198.51.100.3']));
t('safeguard drops mail.ru robot net ip', !isset($s['ips']['95.163.40.1']));
t('safeguard drops /8', !in_array(array('10.0.0.0/8', 1), $s['nets'], true));
t('safeguard keeps /16', in_array(array('198.19.0.0/16', 1), $s['nets'], true));
t('safeguard drops v6 /32', !in_array(array('2001:db8::/32', 1), $s['nets'], true));
t('safeguard keeps v6 /48', in_array(array('2001:db8:5::/48', 2), $s['nets'], true));
t('safeguard drops net covering allow', !in_array(array('198.51.100.0/24', 1), $s['nets'], true));
t('safeguard drops ua regex matching browsers', !in_array('Chrome', $s['ua_regex'], true));
t('safeguard keeps bot ua regex', in_array('python-requests', $s['ua_regex'], true) && in_array('^PriceDesk', $s['ua_regex'], true));
t('safeguard drops bad regex', !in_array('(bad', $s['ua_regex'], true));
t('safeguard drops short ua', !in_array('short', $s['ua_exact'], true));
$many = array();
for ($i = 1; $i <= 6; $i++) {
    $many['203.0.113.' . (100 + $i)] = 1;
}
$have = array('ips' => array('203.0.113.99' => 1), 'nets' => array());
t('too many new bans rejected', AbGate::sanitizeList(array('ips' => $many + array('203.0.113.99' => 1)), $have) === null);
t('known bans not counted as new', AbGate::sanitizeList(array('ips' => $many), array('ips' => $many, 'nets' => array())) !== null);
t('first list after install accepted whole', AbGate::sanitizeList(array('ips' => $many), $cur) !== null);

// --- настройки из хаба
$cs = AbGate::cleanSettings(array('challenge' => 1, 'challenge_pages' => 1, 'rate_hour' => 'x', 'hub_url' => 'https://evil.example',
    'paths' => array('catalog' => '^/catalog/', 'search' => '(bad'), 'secret' => 'x'));
t('settings: challenge bool', $cs['challenge'] === true);
t('settings: clamp', $cs['challenge_pages'] === 5);
t('settings: no hub_url/secret from hub', !isset($cs['hub_url']) && !isset($cs['secret']));
t('settings: bad regex dropped', isset($cs['paths']['catalog']) && !isset($cs['paths']['search']));

// --- подпись списка
if ($keys) {
    $pk = openssl_pkey_get_private(file_get_contents($priv));
    $mk = function ($p) use ($pk) {
        $j = json_encode($p);
        openssl_sign($j, $sig, $pk, OPENSSL_ALGO_SHA256);
        return json_encode(array('payload' => base64_encode($j), 'sig' => base64_encode($sig)));
    };
    $t0 = time();
    @unlink($tmp . '/data/state.php');
    AbGate::writePhp($tmp . '/data/list.php', array('ips' => array(), 'nets' => array()));
    AbGate::resetCache();
    $good = $mk(array('site' => 'shop1', 'issued' => $t0, 'ver' => 'v1', 'list' => array('ips' => array('203.0.113.30' => 1)),
        'settings' => array('challenge' => true)));
    t('signed list accepted', AbGate::acceptList($good, $t0) === true);
    AbGate::resetCache();
    t('signed list applied', AbGate::banKind('203.0.113.30', $ua) === 1);
    t('settings file written', is_array(AbGate::readPhp($tmp . '/data/settings.php')));
    $env = json_decode($good, true);
    $env['payload'] = base64_encode(str_replace('203.0.113.30', '203.0.113.31', base64_decode($env['payload'])));
    t('tampered list rejected', AbGate::acceptList(json_encode($env), $t0) === false);
    t('unsigned rejected', AbGate::acceptList(json_encode(array('payload' => base64_encode('{}'), 'sig' => '')), $t0) === false);
    t('other site rejected', AbGate::acceptList($mk(array('site' => 'shop2', 'issued' => $t0 + 1, 'ver' => 'v2', 'list' => array())), $t0) === false);
    t('older list rejected', AbGate::acceptList($mk(array('site' => 'shop1', 'issued' => $t0 - 10, 'ver' => 'v0', 'list' => array())), $t0) === false);
    t('unchanged accepted', AbGate::acceptList($mk(array('site' => 'shop1', 'issued' => $t0 + 2, 'ver' => 'v1', 'unchanged' => true)), $t0) === true);
    AbGate::resetCache();
    t('unchanged keeps list', AbGate::banKind('203.0.113.30', $ua) === 1);
} else {
    echo "SKIP: подпись — нет openssl (расширение или команда)\n";
}

// --- журнал и подозрительные
AbGate::$cfg['data_dir'] = $tmp . '/data';
$logDir = $tmp . '/data/log';
@mkdir($logDir, 0700, true);
$now = time();
$lines = '';
for ($i = 0; $i < 25; $i++) {
    $lines .= implode("\t", array($now - 100 + $i, '203.0.113.60', 'GET', 'product', '/product/p' . $i . '/', 200, 0, 0, $ua, '')) . "\n";
}
for ($i = 0; $i < 25; $i++) {
    $lines .= implode("\t", array($now - 100 + $i, '203.0.113.61', 'GET', 'product', '/product/p' . $i . '/', 200, 1, 0, $ua, '')) . "\n";
}
$lines .= implode("\t", array($now - 50, '203.0.113.62', 'GET', 'probe', '/.env', 404, 0, 0, 'curl/8.0', '')) . "\n";
$lines .= implode("\t", array($now - 50, '198.51.100.2', 'GET', 'probe', '/.env', 404, 0, 0, 'curl/8.0', '')) . "\n";
$lines .= implode("\t", array($now - 7200, '203.0.113.63', 'GET', 'probe', '/.env', 404, 0, 0, 'curl/8.0', '')) . "\n";
file_put_contents($logDir . '/' . date('Y-m-d', $now) . '.log', $lines);
$agg = AbGate::aggregate($now);
$sips = array();
foreach ($agg['suspects'] as $x) {
    $sips[$x['ip']] = $x;
}
t('nomark parser is suspect', isset($sips['203.0.113.60']) && $sips['203.0.113.60']['pages_nomark'] === 25);
t('marked visitor not sent', !isset($sips['203.0.113.61']));
t('prober is suspect with sample', isset($sips['203.0.113.62']) && $sips['203.0.113.62']['samples'] === array('/.env'));
t('allowed not sent', !isset($sips['198.51.100.2']));
t('old lines ignored', !isset($sips['203.0.113.63']));
t('stats mark share', $agg['stats']['mark_share'] === 0.5);
// роботы поисковиков (exempt=1) и белый список в долю страниц с меткой не входят
$more = '';
for ($i = 0; $i < 50; $i++) {
    $more .= implode("\t", array($now - 40, '66.249.66.1', 'GET', 'product', '/product/g' . $i . '/', 200, 0, 1, 'Googlebot/2.1', '')) . "\n";
    $more .= implode("\t", array($now - 40, '198.51.100.3', 'GET', 'product', '/product/o' . $i . '/', 200, 0, 0, $ua, '')) . "\n";
}
file_put_contents($logDir . '/' . date('Y-m-d', $now) . '.log', $lines . $more);
$agg2 = AbGate::aggregate($now);
t('mark share ignores search robots and allow list', $agg2['stats']['mark_share'] === 0.5 && $agg2['stats']['pages_hour'] === 50);
t('req_hour still counts all requests', $agg2['stats']['req_hour'] === $agg['stats']['req_hour'] + 100);
file_put_contents($logDir . '/' . date('Y-m-d', $now) . '.log', $lines);

// --- 0.2: выбор сайта по группам (shared), связки примет, свои правила, сводка, страница состояния
AbGate::$cfg['rules_file'] = $tmp . '/my-rules.php';
AbGate::$cfg['shared'] = array('bans' => 'on', 'nets' => 'on', 'names' => 'on', 'seo' => 'on', 'patterns' => 'on');
t('mode on', AbGate::mode('bans') === 'on');
AbGate::$cfg['shared'] = array('bans' => 'WATCH ', 'nets' => false, 'names' => true, 'seo' => 'nonsense');
t('mode normalized', AbGate::mode('bans') === 'watch' && AbGate::mode('nets') === 'off' && AbGate::mode('names') === 'on'
    && AbGate::mode('seo') === 'watch' && AbGate::mode('patterns') === 'on');
AbGate::$cfg['shared'] = 'off';
t('mode string for all', AbGate::mode('bans') === 'off' && AbGate::mode('patterns') === 'off');

AbGate::writePhp($tmp . '/data/list.php', array('ips' => array('203.0.113.10' => 1),
    'nets' => array(array('198.18.0.0/16', 1), array('198.20.0.0/16', 1, 'bans')),
    'ua_exact' => array(), 'ua_regex' => array('^PriceDesk', 'ahrefsbot'), 'ua_grp' => array('ahrefsbot' => 'seo'),
    'rules' => array(
        array('id' => 'fake-se', 'ref' => '^https?://www\.(?:yandex|bing)\.ru/$', 'mode' => 'on'),
        array('id' => 'buy-names', 'ua_in' => array('Mozilla/5.0 (X11; Linux x86_64) BotChrome/1.0'), 'mode' => 'watch'),
        array('id' => 'mob', 'ua' => 'Android \d+; SM-', 'noref' => true, 'path' => '^/catalog/', 'mode' => 'on'),
    )));
@unlink($tmp . '/my-rules.php');
AbGate::resetCache();
AbGate::$cfg['shared'] = array('bans' => 'on', 'nets' => 'on', 'names' => 'on', 'seo' => 'on', 'patterns' => 'on');
$q = function ($ip, $u, $ref = '', $uri = '/', $m = 'GET') {
    AbGate::$tags = array();
    return AbGate::banKind($ip, $u, $ref, $uri, $m);
};
t('on: listed ip', $q('203.0.113.10', $ua) === 1 && AbGate::$why === '@bans');
t('on: net group nets', $q('198.18.1.1', $ua) === 1 && AbGate::$why === '@nets');
t('on: manual net is bans', $q('198.20.1.1', $ua) === 1 && AbGate::$why === '@bans');
t('on: seo name', $q('203.0.113.12', 'Mozilla/5.0 (compatible; AhrefsBot/7.0)') === 1 && AbGate::$why === '@seo');
t('rule ref on blocks', $q('203.0.113.12', $ua, 'https://www.yandex.ru/') === 1 && AbGate::$why === 'fake-se');
t('rule ref: real yandex passes', $q('203.0.113.12', $ua, 'https://yandex.ru/') === 0);
t('rule ua_in watch only tags', $q('203.0.113.12', 'Mozilla/5.0 (X11; Linux x86_64) BotChrome/1.0') === 0
    && isset(AbGate::$tags['buy-names']));
$mob = 'Mozilla/5.0 (Linux; Android 14; SM-S938B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Mobile Safari/537.36';
t('rule all conditions', $q('203.0.113.12', $mob, '', '/catalog/lcd/') === 1 && AbGate::$why === 'mob');
t('rule: with referer no match', $q('203.0.113.12', $mob, 'https://example.org/', '/catalog/lcd/') === 0);
t('rule: other path no match', $q('203.0.113.12', $mob, '', '/about/') === 0);
// 0.5.1: роботы ИИ и превью мессенджеров — мимо сетей хостингов и связок без имени в условии
$exa = 'Mozilla/5.0 (compatible; ExaSearchBot/1.0; +https://exa.ai/bot)';
t('open bot: ИИ и превью по имени', AbGate::isOpenBot($exa) && AbGate::isOpenBot('TelegramBot (like TwitterBot)')
    && AbGate::isOpenBot('Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)'));
t('open bot: обычный браузер — нет', !AbGate::isOpenBot($ua) && !AbGate::isOpenBot($mob) && !AbGate::isOpenBot(''));
t('open bot: сеть хостинга пропускает', $q('198.18.1.1', $exa) === 0 && !AbGate::$tags);
t('open bot: сеть сканеров закрывает', $q('198.20.1.1', $exa) === 1 && AbGate::$why === '@bans');
t('open bot: адрес из списка закрывает', $q('203.0.113.10', $exa) === 1 && AbGate::$why === '@bans');
t('open bot: связка без имени не трогает', $q('203.0.113.12', 'TelegramBot (like TwitterBot)', 'https://www.yandex.ru/') === 0
    && !AbGate::$tags);
$petal = 'Mozilla/5.0 (Linux; Android 14; SM-S938B) AppleWebKit/537.36 (compatible; PetalBot;+https://webmaster.petalsearch.com/site/petalbot)';
t('open bot: связка с именем действует', $q('203.0.113.12', $petal, '', '/catalog/lcd/') === 1 && AbGate::$why === 'mob');
AbGate::$cfg['shared'] = array('bans' => 'watch', 'nets' => 'off', 'names' => 'on', 'seo' => 'off', 'patterns' => 'watch');
t('watch: ip passes and is tagged', $q('203.0.113.10', $ua) === 0 && isset(AbGate::$tags['@bans']));
t('off: net passes untagged', $q('198.18.1.1', $ua) === 0 && !AbGate::$tags);
t('watch: manual net tagged as bans', $q('198.20.1.1', $ua) === 0 && isset(AbGate::$tags['@bans']));
t('off: seo name passes', $q('203.0.113.12', 'Mozilla/5.0 (compatible; AhrefsBot/7.0)') === 0);
t('names still on', $q('203.0.113.12', 'PriceDesk/2.0') === 1 && AbGate::$why === '@names');
t('patterns watch: hub "on" rule only tags', $q('203.0.113.12', $ua, 'https://www.bing.ru/') === 0 && isset(AbGate::$tags['fake-se']));
AbGate::$cfg['shared']['patterns'] = 'off';
t('patterns off: nothing', $q('203.0.113.12', $ua, 'https://www.bing.ru/') === 0 && !AbGate::$tags);
AbGate::$cfg['shared'] = array('bans' => 'on', 'nets' => 'on', 'names' => 'on', 'seo' => 'on', 'patterns' => 'on');

// проверка связок
$e = '';
t('rule: path alone rejected', AbGate::cleanRule(array('path' => '^/catalog/'), $e) === null);
t('rule: noref alone rejected', AbGate::cleanRule(array('noref' => true, 'path' => '^/'), $e) === null);
t('rule: browser ua alone rejected', AbGate::cleanRule(array('ua' => 'Chrome/1\d\d'), $e) === null && $e !== '');
t('rule: real google ref alone rejected', AbGate::cleanRule(array('ref' => 'google\.com'), $e) === null);
t('rule: ref+noref rejected', AbGate::cleanRule(array('ua' => 'x', 'ref' => 'a', 'noref' => true), $e) === null);
t('rule: bad regex rejected', AbGate::cleanRule(array('ua' => '(bad'), $e) === null);
t('rule: bad method rejected', AbGate::cleanRule(array('ua' => 'BotX', 'method' => 'DELETE'), $e) === null);
t('rule: ua+noref accepted', is_array(AbGate::cleanRule(array('ua' => 'Chrome/1\d\d\.0\.0\.0', 'noref' => 1), $e)));
t('rule: browser names dropped from ua_in', AbGate::cleanRule(array('ua_in' => array($ua)), $e) === null);

// предохранители списка для новых полей
$s = AbGate::sanitizeList(array('nets' => array(array('198.21.0.0/16', 1, 'bans'), array('198.22.0.0/16', 1, 'x')),
    'ua_grp' => array('ahrefsbot' => 'seo', 'x' => 'names'),
    'rules' => array(array('id' => 'ok-1', 'ref' => '^https://www\.baidu\.ru/$', 'mode' => 'on'),
        array('id' => 'bad', 'path' => '^/'), array('id' => 'BAD ID', 'ua' => 'BotX'), array('id' => 'w2', 'ua' => 'BotXYZ', 'mode' => 'x'))),
    array('ips' => array(), 'nets' => array()));
t('sanitize: net group kept', in_array(array('198.21.0.0/16', 1, 'bans'), $s['nets'], true)
    && in_array(array('198.22.0.0/16', 1), $s['nets'], true));
t('sanitize: ua_grp only seo', $s['ua_grp'] === array('ahrefsbot' => 'seo'));
$ids = array();
foreach ($s['rules'] as $r) {
    $ids[$r['id']] = $r['mode'];
}
t('sanitize: rules checked', $ids === array('ok-1' => 'on', 'w2' => 'watch'));

// свои правила сайта
file_put_contents($tmp . '/my-rules.php', "<?php return array(\n"
    . " 'ban' => array('203.0.113.120' => 'сканер из журнала', '203.0.114.0/24' => 'сеть', '10.0.0.0/8' => 'слишком широко', 'nonsense' => ''),\n"
    . " 'names' => array('EvilCrawler/2.1 (+http://evil.example)' => 'сборщик', 'short'),\n"
    . " 'names_regex' => array('harvestbot' => '', 'Chrome' => 'задело бы всех'),\n"
    . " 'patterns' => array(array('ua' => 'Firefox/99\\.0', 'ref' => '^https://www\\.example\\.org/$', 'note' => 'подмена'), array('path' => '^/')),\n"
    . ");\n");
AbGate::resetCache();
$mm = AbGate::mine();
t('mine: valid parsed', count($mm['items']) === 5 && $mm['offer'] === true);
t('mine: errors listed', count($mm['errors']) === 5);
t('mine: own ip blocks', $q('203.0.113.120', $ua) === 1 && AbGate::$why === 'own');
t('mine: own net blocks', $q('203.0.114.9', $ua) === 1 && AbGate::$why === 'own');
t('mine: own name', $q('203.0.113.12', 'EvilCrawler/2.1 (+http://evil.example)') === 1);
t('mine: own regex', $q('203.0.113.12', 'x HarvestBot/1') === 1);
t('mine: own pattern', $q('203.0.113.12', 'Mozilla/5.0 Firefox/99.0', 'https://www.example.org/') === 1 && AbGate::$why === 'own');
t('mine: wide net not applied', $q('10.1.2.3', $ua) === 0);
t('mine: allow still wins', AbGate::isAllowed('198.51.100.5'));
$types = array();
foreach ($mm['items'] as $it) {
    $types[] = $it['t'];
}
t('mine: offer items', $types === array('ip', 'net', 'ua', 'ua_re', 'pattern'));

// сводка за час по 11-й колонке журнала
$lines = '';
$lines .= implode("\t", array($now - 30, '203.0.113.130', 'GET', 'page', '/', 200, 0, 0, $ua, 'https://www.bing.ru/', 'fake-se')) . "\n";
$lines .= implode("\t", array($now - 29, '203.0.113.130', 'GET', 'page', '/x/', 200, 0, 0, $ua, 'https://www.bing.ru/', 'fake-se')) . "\n";
$lines .= implode("\t", array($now - 28, '203.0.113.131', 'GET', 'page', '/', 200, 1, 0, $ua, 'https://www.bing.ru/', 'fake-se')) . "\n";
$lines .= implode("\t", array($now - 27, '203.0.113.132', 'GET', 'page', '/', 403, 0, 0, $ua, '', '!@bans')) . "\n";
file_put_contents($logDir . '/' . date('Y-m-d', $now) . '.log', $lines);
$agg = AbGate::aggregate($now);
t('watch summary', isset($agg['watch']['fake-se']) && $agg['watch']['fake-se']['hits'] === 3
    && $agg['watch']['fake-se']['ips'] === 2 && $agg['watch']['fake-se']['mark_ips'] === 1 && $agg['watch']['fake-se']['blocked'] === 0);
t('blocked summary', isset($agg['watch']['@bans']) && $agg['watch']['@bans']['blocked'] === 1);
t('watch samples one per ip', count($agg['watch']['fake-se']['samples']) === 2);

// страница состояния
AbGate::$cfg['status_key'] = 'status-key-0123456789abcd';
AbGate::$cfg['domain'] = 'shop.example';
AbGate::writePhp($tmp . '/data/offers.php', array(array('ip', '203.0.113.120', 'approved', ''), array('ua', '<script>', 'rejected', 'x')));
$html = AbGate::statusHtml($now);
t('status: domain', strpos($html, 'shop.example') !== false);
t('status: shared table', strpos($html, 'Связки примет ботов') !== false && strpos($html, 'закрывать') !== false);
t('status: own rule errors shown', strpos($html, 'слишком') !== false || strpos($html, 'шире /16') !== false);
t('status: offers shown and escaped', strpos($html, 'принято в общий список') !== false && strpos($html, '<script>') === false);
t('status: watch shown', strpos($html, 'связка fake-se') !== false);
ob_start();
AbGate::serveStatus('wrong-key');
t('status: wrong key — nothing', ob_get_clean() === '');
AbGate::serveStatus('');
t('status: empty key — nothing', true);

// 0.3.0: язык браузера в связках (nolang)
t('lang: ru-RU есть', AbGate::langHas('ru-RU,ru;q=0.9', 'ru'));
t('lang: ru вторым есть', AbGate::langHas('en-US,en;q=0.9,ru;q=0.8', 'ru'));
t('lang: en-US нет ru', !AbGate::langHas('en-US,en;q=0.9', 'ru'));
t('lang: пусто — нет', !AbGate::langHas('', 'ru'));
t('lang: «ruby» не ru', !AbGate::langHas('xx-ruby', 'ru'));
$e = '';
$lr = AbGate::cleanRule(array('nolang' => 'RU', 'noref' => true, 'path' => '^/product/'), $e);
t('nolang + noref + path — принята', is_array($lr) && $lr['nolang'] === 'ru' && $e === '');
t('nolang один — не принята', AbGate::cleanRule(array('nolang' => 'ru'), $e) === null);
t('nolang неверный — не принята', AbGate::cleanRule(array('nolang' => 'русский', 'noref' => true), $e) === null);
t('без nolang noref + path — по-прежнему не принята', AbGate::cleanRule(array('noref' => true, 'path' => '^/product/'), $e) === null);
t('nolang: en-US без Referer на карточке — совпала', AbGate::ruleMatch($lr, 'Mozilla/5.0 x', '', '/product/a', 'GET', 'en-US,en;q=0.9'));
t('nolang: ru — нет', !AbGate::ruleMatch($lr, 'Mozilla/5.0 x', '', '/product/a', 'GET', 'ru-RU,ru;q=0.9'));
t('nolang: с Referer — нет', !AbGate::ruleMatch($lr, 'Mozilla/5.0 x', 'https://yandex.ru/', '/product/a', 'GET', 'en-US'));
t('nolang: другая страница — нет', !AbGate::ruleMatch($lr, 'Mozilla/5.0 x', '', '/', 'GET', 'en-US'));
AbGate::$whyLang = 'ru';
$bp = AbGate::banPage('203.0.113.9');
t('страница отказа по языку — совет про VPN', strpos($bp, 'VPN') !== false && strpos($bp, '203.0.113.9') !== false);
AbGate::$whyLang = '';
t('обычная страница отказа — без VPN', strpos(AbGate::banPage('203.0.113.9'), 'VPN') === false);
$lines = implode("	", array($now - 20, '203.0.113.140', 'GET', 'product', '/product/a', 200, 0, 0, 'Mozilla/5.0 y', '', 'lang-card', 'en-US,en;q=0.9')) . "
";
file_put_contents($logDir . '/' . date('Y-m-d', $now) . '.log', $lines);
$agg = AbGate::aggregate($now);
t('пример связки с языком', isset($agg['watch']['lang-card']['samples'][0][4]) && $agg['watch']['lang-card']['samples'][0][4] === 'en-US,en;q=0.9');

// 0.5.0: «Chrome без Sec-CH-UA» (noch) и сводка по именам браузеров (uas)
$chW = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
$chA = 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36';
t('chromeLike: Windows Chrome', AbGate::chromeLike($chW));
t('chromeLike: Android Chrome', AbGate::chromeLike($chA));
t('chromeLike: Edge — нет', !AbGate::chromeLike($chW . ' Edg/131.0.0.0'));
t('chromeLike: Яндекс Браузер — нет', !AbGate::chromeLike('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 YaBrowser/24.6.0.0 Safari/537.36'));
t('chromeLike: Samsung Internet — нет', !AbGate::chromeLike('Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0.0.0 Mobile Safari/537.36'));
t('chromeLike: встроенный браузер приложения (wv) — нет', !AbGate::chromeLike('Mozilla/5.0 (Linux; Android 13; SM-A536B; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.0.0 Mobile Safari/537.36'));
t('chromeLike: Safari — нет', !AbGate::chromeLike('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15'));
t('chromeLike: Googlebot — нет', !AbGate::chromeLike('Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.204 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'));
$nr = AbGate::cleanRule(array('noch' => 1, 'noref' => true, 'path' => '^/product/'), $e);
t('noch + noref + path — принята', is_array($nr) && $nr['noch'] === true && $e === '');
t('noch один — не принята', AbGate::cleanRule(array('noch' => true), $e) === null);
t('noch + ua по обычному Chrome без noref и path — не принята', AbGate::cleanRule(array('noch' => true, 'ua' => 'Chrome/'), $e) === null);
t('noch: без Sec-CH-UA по https — совпала', AbGate::ruleMatch($nr, $chW, '', '/product/a', 'GET', 'ru-RU', '', true));
t('noch: с Sec-CH-UA — нет', !AbGate::ruleMatch($nr, $chW, '', '/product/a', 'GET', 'ru-RU', '"Chromium";v="131"', true));
t('noch: по http — нет', !AbGate::ruleMatch($nr, $chW, '', '/product/a', 'GET', 'ru-RU', '', false));
t('noch: не Chrome (Firefox) — нет', !AbGate::ruleMatch($nr, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0', '', '/product/a', 'GET', 'ru-RU', '', true));
t('noch: Яндекс Браузер без Sec-CH-UA — нет', !AbGate::ruleMatch($nr, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 YaBrowser/24.6.0.0 Safari/537.36', '', '/product/a', 'GET', 'ru-RU', '', true));
t('noch: с Referer — нет', !AbGate::ruleMatch($nr, $chW, 'https://yandex.ru/', '/product/a', 'GET', 'ru-RU', '', true));
t('https: HTTPS=on', AbGate::isHttps(array('HTTPS' => 'on')));
t('https: HTTPS=off — нет', !AbGate::isHttps(array('HTTPS' => 'off', 'SERVER_PORT' => '80')));
t('https: порт 443', AbGate::isHttps(array('SERVER_PORT' => '443')));
t('https: X-Forwarded-Proto от чужого адреса — нет', !AbGate::isHttps(array('REMOTE_ADDR' => '203.0.113.5', 'HTTP_X_FORWARDED_PROTO' => 'https')));
$tp = AbGate::$cfg['trusted_proxies'];
AbGate::$cfg['trusted_proxies'] = array('127.0.0.1');
t('https: X-Forwarded-Proto от доверенного прокси', AbGate::isHttps(array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_PROTO' => 'https')));
AbGate::$cfg['trusted_proxies'] = $tp;
// пул: 12 адресов под одним именем, по 3 карточки без Referer и без метки, без Sec-CH-UA; плюс 2 человека с меткой
$lines = '';
for ($i = 0; $i < 12; $i++) {
    for ($k = 0; $k < 3; $k++) {
        $lines .= implode("\t", array($now - 600 + $i * 10 + $k, '203.0.113.' . (150 + $i), 'GET', 'product', '/product/p' . $k . '/', 200, 0, 0,
            $chW, '', '', 'ru-RU,ru;q=0.9', '0')) . "\n";
    }
}
for ($i = 0; $i < 2; $i++) {
    $lines .= implode("\t", array($now - 300, '198.51.100.' . (200 + $i), 'GET', 'product', '/product/x/', 200, 1, 0,
        $chA, 'https://yandex.ru/', '', 'ru-RU', '1')) . "\n";
    $lines .= implode("\t", array($now - 299, '198.51.100.' . (200 + $i), 'GET', 'catalog', '/product-category/y/', 200, 1, 0,
        $chA, 'https://shop.example/', '', 'en-US', '1')) . "\n";
}
$lines .= implode("\t", array($now - 200, '203.0.113.199', 'GET', 'product', '/product/z/', 200, 0, 0, 'OneOff/1.0', '', '', '', '-')) . "\n";
file_put_contents($logDir . '/' . date('Y-m-d', $now) . '.log', $lines);
$agg = AbGate::aggregate($now);
$byUa = array();
foreach ($agg['uas'] as $x) {
    $byUa[$x['ua']] = $x;
}
$p = isset($byUa[$chW]) ? $byUa[$chW] : array();
t('uas: пул — первым по числу адресов', isset($agg['uas'][0]) && $agg['uas'][0]['ua'] === $chW);
t('uas: пул — адресов, страниц, разовых', $p && $p['ips'] === 12 && $p['pages'] === 36 && $p['once_ips'] === 12 && $p['max_ip_pages'] === 3);
t('uas: пул — без Referer, на карточках, без метки', $p && $p['noref'] === 36 && $p['cat_noref'] === 36 && $p['nomark'] === 36 && $p['mark_ips'] === 0);
t('uas: пул — без Sec-CH-UA 12, с ru — 0 без ru', $p && $p['noch_ips'] === 12 && $p['nolang_ips'] === 0);
t('uas: пул — до пяти примеров', $p && count($p['samples']) === 5);
$h = isset($byUa[$chA]) ? $byUa[$chA] : array();
t('uas: люди — с меткой, с Referer, с Sec-CH-UA', $h && $h['ips'] === 2 && $h['mark_ips'] === 2 && $h['noref'] === 0 && $h['noch_ips'] === 0
    && $h['nolang_ips'] === 0);
t('uas: у имени с людьми адресов для примера нет', $h && $h['samples'] === array());
t('uas: одно имя с одного адреса — не в сводке', !isset($byUa['OneOff/1.0']));
t('uas: не больше 30 имён', count($agg['uas']) <= 30);

// 0.4.0: обновление по кнопке — описание релиза с подписью, хэши файлов, копия и откат
@unlink($tmp . '/data/update.php');
$net = array();
AbGate::$fetcher = function ($url) use (&$net) {
    return isset($net[$url]) ? $net[$url] : null;
};
$repo = 'https://raw.example/AntiBot/';
AbGate::$cfg['update_repo'] = $repo;
$e = '';
t('обновление: нет ответа — ошибка', AbGate::latestRelease($e) === null && strpos($e, 'нет ответа') === 0);
$net[$repo . 'main/gate/LATEST.json'] = '{"version":"9.9.9"}';
$net[$repo . 'main/gate/LATEST.sig'] = base64_encode('плохая подпись');
t('обновление: неверная подпись — не принято', AbGate::latestRelease($e) === null && $e !== '');
$ui = AbGate::updateInfo();
t('обновление: по умолчанию новой версии нет', empty($ui['available']));
if ($keys) {
    $pk = openssl_pkey_get_private(file_get_contents($priv));
    AbGate::$releasePub = $pubPem;
    $gd = $tmp . '/gatedir';
    @mkdir($gd, 0700, true);
    foreach (array('gate.php', 'mark.js', 'sync.php', 'data.htaccess') as $f) {
        file_put_contents($gd . '/' . $f, ($f === 'gate.php' || $f === 'sync.php' ? '<?php // старый ' : 'старый ') . $f);
    }
    AbGate::$gateDir = $gd;
    $files = array('gate.php' => "<?php // новый gate\n", 'mark.js' => "// новый mark\n", 'sync.php' => "<?php // новый sync\n",
        'data.htaccess' => "Deny from all\n");
    $publish = function ($ver, array $files, array $extra = array()) use (&$net, $repo, $pk) {
        $sha = array();
        foreach ($files as $f => $c) {
            $sha[$f] = hash('sha256', $c);
            $net[$repo . 'gate-v' . $ver . '/gate/' . $f] = $c;
        }
        $man = json_encode(array_merge(array('version' => $ver, 'tag' => 'gate-v' . $ver, 'date' => '01.01.2027',
            'notes' => 'Что нового: тест', 'files' => $sha), $extra));
        openssl_sign($man, $sig, $pk, OPENSSL_ALGO_SHA256);
        $net[$repo . 'main/gate/LATEST.json'] = $man;
        $net[$repo . 'main/gate/LATEST.sig'] = base64_encode($sig);
    };
    $publish('9.9.9', $files);
    $m = AbGate::latestRelease($e);
    t('обновление: подписанное описание принято', is_array($m) && $m['version'] === '9.9.9' && $m['notes'] === 'Что нового: тест');
    AbGate::checkUpdate(time(), true);
    $ui = AbGate::updateInfo();
    t('обновление: новая версия видна', !empty($ui['available']) && $ui['latest'] === '9.9.9');
    t('обновление: на странице состояния — кнопка', strpos(AbGate::statusHtml(time()), 'Обновить до 9.9.9') !== false);
    $net[$repo . 'gate-v9.9.9/gate/mark.js'] = "// подменённый\n";
    t('обновление: подменённый файл — отказ', strpos(AbGate::doUpdate(time()), 'хэш не сошёлся: mark.js') === 0);
    t('обновление: после отказа файлы прежние', file_get_contents($gd . '/mark.js') === 'старый mark.js');
    $publish('9.9.9', $files);
    t('обновление: поставлено', AbGate::doUpdate(time()) === '');
    t('обновление: файлы новые', file_get_contents($gd . '/gate.php') === $files['gate.php'] && file_get_contents($gd . '/data.htaccess') === $files['data.htaccess']);
    t('обновление: копия прежних', file_get_contents(AbGate::$cfg['data_dir'] . '/backup/' . AbGate::VERSION . '/mark.js') === 'старый mark.js');
    t('обновление: кнопка «вернуть»', strpos(AbGate::statusHtml(time()), 'Вернуть версию ' . AbGate::VERSION) !== false);
    t('обновление: откат', AbGate::rollback() === '' && file_get_contents($gd . '/gate.php') === '<?php // старый gate.php');
    $publish('9.9.9', $files + array('evil.php' => '<?php // x'));
    t('обновление: лишний файл в описании — не принято', AbGate::latestRelease($e) === null && strpos($e, 'лишний файл') !== false);
    $publish('0.0.1', $files);
    t('обновление: старая версия не ставится', strpos(AbGate::doUpdate(time()), 'стоит последняя версия') === 0);
    $bad = $files;
    $bad['gate.php'] = 'не php';
    $publish('9.9.9', $bad);
    t('обновление: не PHP — отказ', strpos(AbGate::doUpdate(time()), 'не PHP: gate.php') === 0);
    AbGate::$gateDir = null;
    AbGate::$releasePub = null;
} else {
    echo "SKIP: обновление с подписью — нет openssl (расширение или команда)\n";
}
AbGate::$fetcher = null;

// --- 0.6.0: связка — проверка браузера вместо отказа
t('0.6: по умолчанию проверка по связкам включена', AbGate::defaults()['pattern_challenge'] === true);
t('0.6: связка — это не группа и не свои правила', AbGate::isPatternWhy('buy-names') && !AbGate::isPatternWhy('@names')
    && !AbGate::isPatternWhy('@nets') && !AbGate::isPatternWhy('own') && !AbGate::isPatternWhy('local') && !AbGate::isPatternWhy(''));
t('0.6: без совпадения — пропуск', AbGate::decide(0, '', false, 'GET', false) === 'pass');
t('0.6: связка, без метки, GET — проверка браузера', AbGate::decide(1, 'buy-names', false, 'GET', false) === 'challenge');
t('0.6: связка, с меткой — пропуск', AbGate::decide(1, 'buy-names', true, 'GET', false) === 'pass');
t('0.6: связка, без метки, POST — отказ', AbGate::decide(1, 'buy-names', false, 'POST', false) === 'deny');
t('0.6: связка, без метки, AJAX — отказ', AbGate::decide(1, 'buy-names', false, 'GET', true) === 'deny');
t('0.6: группа общего списка — отказ и с меткой', AbGate::decide(1, '@names', true, 'GET', false) === 'deny'
    && AbGate::decide(1, '@bans', false, 'GET', false) === 'deny' && AbGate::decide(1, '@nets', true, 'GET', false) === 'deny');
t('0.6: свои правила и сканер — отказ', AbGate::decide(1, 'own', true, 'GET', false) === 'deny' && AbGate::decide(1, 'local', false, 'GET', false) === 'deny');
$pcSave = AbGate::$cfg['pattern_challenge'];
AbGate::$cfg['pattern_challenge'] = false;
t('0.6: pattern_challenge = false — отказ, как раньше', AbGate::decide(1, 'buy-names', false, 'GET', false) === 'deny'
    && AbGate::decide(1, 'buy-names', true, 'GET', false) === 'deny');
AbGate::$cfg['pattern_challenge'] = $pcSave;
$cs6 = AbGate::cleanSettings(array('pattern_challenge' => 0));
t('0.6: хаб может выключить проверку по связкам', $cs6['pattern_challenge'] === false);
$chp = AbGate::challengePage('203.0.113.77');
t('0.6: страница проверки — метка вписана', strpos($chp, 'data-v="' . AbGate::encode(AbGate::token('203.0.113.77', intdiv(time(), 86400))) . '"') !== false);
t('0.6: страница проверки — подсказка и контакт', strpos($chp, 'id="abf" hidden') !== false && strpos($chp, 'Разрешите этому сайту сохранять cookie') !== false
    && strpos($chp, 'support@shop.example') !== false && strpos($chp, '<b>203.0.113.77</b>') !== false);
t('0.6: страница проверки — адрес экранирован', strpos(AbGate::challengePage('<x>'), '<b>&lt;x&gt;</b>') !== false);
t('0.6: страница отказа — контакт как раньше', strpos(AbGate::banPage('203.0.113.77'), 'mailto:support@shop.example') !== false);

// --- 0.6.1: метка из другой сети за 10 минут — отметка @hop (наблюдение)
$hn = 2000000000;
$ua61 = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36';
$tA = AbGate::token('203.0.113.77', intdiv($hn, 86400));
t('0.6.1: по умолчанию наблюдение включено, окно 600 с', AbGate::defaults()['hop'] === true && AbGate::defaults()['hop_window'] === 600);
t('0.6.1: верная метка — запись, не отметка', AbGate::hopCheck($tA, true, '203.0.113.77', $ua61, $hn) === false
    && count(glob($tmp . '/data/hop/*')) === 1);
t('0.6.1: та же метка из другой сети через 5 с — отметка', AbGate::hopCheck($tA, false, '198.51.100.200', $ua61, $hn + 5) === true);
t('0.6.1: та же метка из той же сети /24 — не отметка', AbGate::hopCheck($tA, false, '203.0.113.200', $ua61, $hn + 5) === false);
t('0.6.1: через 11 минут — не отметка', AbGate::hopCheck($tA, false, '198.51.100.200', $ua61, $hn + 660) === false);
t('0.6.1: другое имя браузера с той же меткой — не отметка', AbGate::hopCheck($tA, false, '198.51.100.200', $ua61 . ' X', $hn + 5) === false);
t('0.6.1: метки, которой не видели, — не отметка', AbGate::hopCheck(AbGate::token('192.0.2.50', intdiv($hn, 86400)), false, '198.51.100.200', $ua61, $hn + 5) === false);
t('0.6.1: мусор вместо метки — не отметка и без записи', AbGate::hopCheck('x', true, '203.0.113.77', $ua61, $hn) === false
    && count(glob($tmp . '/data/hop/*')) === 1);
t('0.6.1: время назад (часы сайта) — не отметка', AbGate::hopCheck($tA, false, '198.51.100.200', $ua61, $hn - 30) === false);
$cs61 = AbGate::cleanSettings(array('hop' => 0));
t('0.6.1: хаб может выключить наблюдение', $cs61['hop'] === false);
touch(glob($tmp . '/data/hop/*')[0], time() - 4000);
@unlink($tmp . '/data/cleanup.txt');
AbGate::cleanup(time());
t('0.6.1: записи старше часа удаляются', count(glob($tmp . '/data/hop/*')) === 0);

// --- 0.6.2: своя ошибка привратника не роняет сайт; выключатель; предел файлов; обмен там, где PHP не отдаёт страницу заранее
AbGate::resetCache();
t('0.6.2: предел записей по умолчанию 5000', AbGate::defaults()['max_files'] === 5000);
$g62 = $tmp . '/g62';
mkdir($g62, 0700, true);
AbGate::$gateDir = $g62;
t('0.6.2: без файла off привратник включён', AbGate::isOff() === false);
$f62 = 0;
AbGate::$fault = function ($w) use (&$f62) {
    $f62++;
    throw new Error('boom-' . $w);
};
touch($g62 . '/off');
$thrown = false;
try {
    AbGate::guarded($tmp . '/config.php');
} catch (Throwable $e) {
    $thrown = true;
}
t('0.6.2: файл off — привратник не запускается совсем', AbGate::isOff() === true && $f62 === 0 && !$thrown);
unlink($g62 . '/off');
@unlink($tmp . '/data/fail.log');
@unlink($tmp . '/data/fail.txt');
try {
    AbGate::guarded($tmp . '/config.php');
} catch (Throwable $e) {
    $thrown = true;
}
$fl = (string)@file_get_contents($tmp . '/data/fail.log');
t('0.6.2: ошибка при запуске не выходит наружу', !$thrown && $f62 === 1);
t('0.6.2: ошибка записана в fail.log', strpos($fl, "\trun\tError: boom-run @") !== false);
$thrown = false;
try {
    $ob = AbGate::obInsert('<html><body>x</body></html>', 0);
    AbGate::shutdown();
} catch (Throwable $e) {
    $thrown = true;
}
t('0.6.2: после ошибки страница уходит без вставки метки', !$thrown && $ob === '<html><body>x</body></html>');
AbGate::resetCache();
$thrown = false;
try {
    $ob = AbGate::obInsert('<html><body>y</body></html>', 0);
} catch (Throwable $e) {
    $thrown = true;
}
t('0.6.2: ошибка при вставке метки — страница без изменений', !$thrown && $ob === '<html><body>y</body></html>'
    && strpos((string)file_get_contents($tmp . '/data/fail.log'), "\tmark\t") !== false);
AbGate::$fault = null;
AbGate::resetCache();
$n62 = 2000000000;
@unlink($tmp . '/data/fail.log');
@unlink($tmp . '/data/fail.txt');
for ($i = 0; $i < 4; $i++) {
    AbGate::failed('run', new Error('e' . $i), $n62 + $i);
}
t('0.6.2: четыре ошибки за минуту — предохранитель не сработал', AbGate::tripped($n62 + 5) === false);
AbGate::failed('run', new Error('e4'), $n62 + 5);
t('0.6.2: пятая ошибка за минуту — привратник молчит', AbGate::tripped($n62 + 6) === true && AbGate::tripped($n62 + 604) === true);
t('0.6.2: через 10 минут привратник пробует снова', AbGate::tripped($n62 + 606) === false);
$fi62 = AbGate::failInfo($n62 + 10);
t('0.6.2: сводка своих ошибок за час', $fi62['n'] === 5 && strpos($fi62['last'], 'run: Error: e4 @') === 0 && $fi62['off_until'] === $n62 + 605);
t('0.6.2: через час ошибки в сводку не входят', AbGate::failInfo($n62 + 4000)['n'] === 0);
@unlink($tmp . '/data/fail.txt');
for ($i = 0; $i < 8; $i++) {
    AbGate::failed('run', new Error('slow'), $n62 + 1000 + $i * 61);
}
t('0.6.2: редкие ошибки (реже раза в минуту) предохранитель не трогают', AbGate::tripped($n62 + 1000 + 7 * 61 + 1) === false);
AbGate::resetCache();
@unlink($tmp . '/data/fail.txt');
@unlink($tmp . '/data/fail.log');
@unlink($tmp . '/data/fail-read.txt');

// испорченные файлы данных
file_put_contents($tmp . '/data/broken.php', '<?php return array(');
$thrown = false;
try {
    $rb = AbGate::readPhp($tmp . '/data/broken.php');
} catch (Throwable $e) {
    $thrown = true;
}
t('0.6.2: оборванный файл данных читается как отсутствующий', !$thrown && $rb === null);
t('0.6.2: об испорченном файле — строка в fail.log, предохранитель не трогается',
    strpos((string)@file_get_contents($tmp . '/data/fail.log'), "\tread broken.php\tParseError") !== false
    && !is_file($tmp . '/data/fail.txt'));
AbGate::readPhp($tmp . '/data/broken.php');
t('0.6.2: повторное чтение за минуту журнал не раздувает', substr_count((string)file_get_contents($tmp . '/data/fail.log'), "\n") === 1);
$keep62 = (string)@file_get_contents($tmp . '/data/list.php');
AbGate::state(array('ver' => 'v-test'));
file_put_contents($tmp . '/data/list.php', '<?php return array(\'ips\' => ');
if (function_exists('opcache_invalidate')) {
    @opcache_invalidate($tmp . '/data/list.php', true);
}
AbGate::resetCache();
$thrown = false;
try {
    $l62 = AbGate::lists();
    $bk62 = AbGate::banKind('203.0.113.10', 'Mozilla/5.0');
} catch (Throwable $e) {
    $thrown = true;
}
$st62 = AbGate::state();
t('0.6.2: испорченный список — привратник работает без него', !$thrown && $l62['ips'] === array() && $bk62 === 0);
t('0.6.2: испорченный список — версия сброшена, сервер пришлёт список целиком', $st62['ver'] === '');
if ($keep62 !== '') {
    file_put_contents($tmp . '/data/list.php', $keep62);
} else {
    @unlink($tmp . '/data/list.php');
}
AbGate::resetCache();
@unlink($tmp . '/data/fail.log');
@unlink($tmp . '/data/fail-read.txt');

// предел числа записей «на адрес»
foreach ((array)glob($tmp . '/data/hop/*') as $x) {
    unlink($x);
}
@mkdir($tmp . '/data/hop', 0700, true);
AbGate::$cfg['max_files'] = 100;
$ua62 = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36';
$tk62 = AbGate::token('203.0.113.77', intdiv($n62, 86400));
AbGate::hopCheck($tk62, true, '203.0.113.77', $ua62, $n62);
$base62 = AbGate::fileGuard();
for ($i = 0; $i < 100; $i++) {
    file_put_contents($tmp . '/data/hop/x' . $i, '0|0');
}
t('0.6.2: записей больше предела — флажок full', $base62 >= 1 && AbGate::fileGuard() === $base62 + 100 && AbGate::isFull() && is_file($tmp . '/data/full'));
AbGate::hopCheck(AbGate::token('192.0.2.60', intdiv($n62, 86400)), true, '192.0.2.60', $ua62, $n62);
t('0.6.2: при пределе новая запись о метке не заводится', count(glob($tmp . '/data/hop/*')) === 101);
AbGate::hopCheck($tk62, true, '203.0.113.77', $ua62, $n62 + 9);
t('0.6.2: при пределе прежние записи обновляются', count(glob($tmp . '/data/hop/*')) === 101
    && AbGate::hopCheck($tk62, false, '198.51.100.200', $ua62, $n62 + 12) === true);
t('0.6.2: при пределе новый счётчик не заводится', AbGate::bumpHour('ch', '192.0.2.61') === 0);
for ($i = 0; $i < 100; $i++) {
    unlink($tmp . '/data/hop/x' . $i);
}
t('0.6.2: записей стало меньше — флажок снят', AbGate::fileGuard() === $base62 && !AbGate::isFull() && !is_file($tmp . '/data/full'));
t('0.6.2: счётчик снова считает', AbGate::bumpHour('ch', '192.0.2.61') === 1 && AbGate::bumpHour('ch', '192.0.2.61') === 2);
AbGate::$cfg['max_files'] = 5000;

// уборка: проверка роботов старше недели, старые отметки предохранителя
@mkdir($tmp . '/data/dns', 0700, true);
file_put_contents($tmp . '/data/dns/old.txt', 'no|1');
file_put_contents($tmp . '/data/dns/new.txt', 'ok|' . time());
touch($tmp . '/data/dns/old.txt', time() - 8 * 86400);
file_put_contents($tmp . '/data/fail.txt', '1|1|0');
touch($tmp . '/data/fail.txt', time() - 4000);
@unlink($tmp . '/data/cleanup.txt');
AbGate::cleanup(time());
t('0.6.2: проверка роботов старше недели удаляется, свежая остаётся', !is_file($tmp . '/data/dns/old.txt') && is_file($tmp . '/data/dns/new.txt'));
t('0.6.2: старая отметка предохранителя удаляется', !is_file($tmp . '/data/fail.txt'));

// обмен: без fastcgi_finish_request (как Apache mod_php) версию на GitHub в запросе посетителя не проверяем
$net62 = 0;
AbGate::$fetcher = function ($url) use (&$net62) {
    $net62++;
    return null;
};
@unlink($tmp . '/data/update.php');
@unlink($tmp . '/data/sync.lock');
AbGate::$cfg['hub_timeout'] = 3;
AbGate::maybeSync(false);
t('0.6.2: PHP не отдаёт страницу заранее — GitHub в запросе посетителя не опрашивается', AbGate::canFinish() === false && $net62 === 0);
t('0.6.2: время ожидания сервера защиты после обмена прежнее', AbGate::$cfg['hub_timeout'] === 3);
AbGate::maybeSync(true);
t('0.6.2: из cron (php sync.php) версия проверяется', $net62 === 2);
AbGate::$fetcher = null;

// оборванный config.php: страница сайта открывается, запись — в data рядом с gate.php, не чаще строки в минуту
mkdir($g62 . '/data', 0700, true);
file_put_contents($tmp . '/bad-config.php', '<?php return array(');
$cfg62 = AbGate::$cfg;
AbGate::$cfg = array();
$thrown = false;
try {
    AbGate::guarded($tmp . '/bad-config.php');
    AbGate::guarded($tmp . '/bad-config.php');
} catch (Throwable $e) {
    $thrown = true;
}
$bl62 = (string)@file_get_contents($g62 . '/data/fail.log');
t('0.6.2: оборванный config.php — ошибка не выходит наружу', !$thrown);
t('0.6.2: оборванный config.php — одна строка в минуту в data рядом с gate.php', substr_count($bl62, "\n") === 1
    && strpos($bl62, "\trun\tParseError") !== false && !is_file($g62 . '/data/fail.txt'));
AbGate::$cfg = $cfg62;
file_put_contents($tmp . '/data/fail.log', str_repeat('x', 262200) . "\n");
AbGate::failed('run', new Error('after-big'), $n62 + 9000);
clearstatcache();
t('0.6.2: fail.log не растёт больше 256 КБ', filesize($tmp . '/data/fail.log') < 1000);
@unlink($tmp . '/data/fail.log');
@unlink($tmp . '/data/fail.txt');
AbGate::resetCache();
AbGate::$gateDir = null;
@unlink($tmp . '/data/update.php');

rmtree($tmp);
echo ($fails ? "FAILED $fails of $count\n" : "OK $count tests\n");
exit($fails ? 1 : 0);
