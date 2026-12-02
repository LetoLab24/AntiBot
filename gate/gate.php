<?php
// AntiBot gate — привратник для сайтов на обычном хостинге (PHP 7.0+, без зависимостей).
// Выполняется перед сайтом: auto_prepend_file, mu-plugin WordPress или строкой require. Описание — README-gate.md.
// Из хаба приходят только данные (списки банов, связки примет и настройки), код сторож не получает и не выполняет.
// Что брать из общего списка, решает сайт сам ('shared' в config.php): хаб это переопределить не может.
// Свои правила сайта (my-rules.php) действуют здесь сразу; в общий список они уходят только предложением.

if (!class_exists('AbGate', false)) {

final class AbGate
{
    const VERSION = '0.6.2';
    // Открытый ключ подписи релизов (с 0.4.0). Закрытый — только у авторов AntiBot, не у сервера защиты: обновление
    // приходит с GitHub, а не от сервера, и ставится, только если подпись и хэши файлов сошлись.
    const RELEASE_PUB = "-----BEGIN PUBLIC KEY-----\nMIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA7S3++kD6odv9rgjA/lgw\n/Z0rDOqcRxmuy1d7DVwOCnwVT150bDZJTrxCZFxJ2QyVHsGGxcRKhNuAAfzqTSm2\nHnjD0j63M5/YSLIBNuxi192oIWxiOZz1o6RfzqtqMIbcGMBc7CoHrdZT0Xo45QE6\ne6qFLV70MOza3wYebVC3x2PZ2kPDvVkvoysAnX/EjJo3AC0AePpoD6rLgN6zTxRB\nuYT0V4ndyMImn3kFkzfHqx2iF/UyKAhzz2XlSAgi7Ng9QsuxSfv9BJ5gSf7F/6Lt\nvYTy1ClLmhtXVMgdSBSlTnhBmaLBR6bGR3JKVhjU3RKP3z0VV+QLnoHKroiQcvNL\nWcuA2oxWz38bjBEyEG6O7+74mi46r3y5RVGWshxufyvSMhYYz7qXsponeihpLz65\nW07Z12arXr7pKNzWz4Ky1mZD3w0xgVk7yLyI3G7gmoCIzbxDauPx5tS9P1+BrFFz\nVLibqUcpk+XVHFsJELsFAS9y/JPh3ZlkZii9G8ccI/KVAgMBAAE=\n-----END PUBLIC KEY-----\n";
    const GROUPS = array('bans', 'nets', 'names', 'seo', 'patterns');

    public static $cfg = array();
    public static $ip = '';
    public static $ua = '';
    public static $ref = '';
    public static $al = '';         // Accept-Language (с 0.3.0)
    public static $ch = '';         // Sec-CH-UA (с 0.5.0): Chrome по https присылает его всегда
    public static $https = false;   // запрос пришёл по https (с 0.5.0): по http Chrome Sec-CH-UA не шлёт
    public static $whyLang = '';    // запрос закрыла связка по языку — на странице отказа совет про VPN
    public static $fetcher = null;  // тесты: function ($url) → строка или null вместо сети
    public static $releasePub = null;  // тесты: другой открытый ключ релизов
    public static $gateDir = null;  // тесты: папка, в которую ставится обновление (по умолчанию — папка gate.php)
    public static $why = '';
    public static $tags = array();
    public static $uri = '/';
    public static $method = 'GET';
    public static $kind = 'other';
    public static $hasMark = false;
    public static $exempt = false;
    public static $started = 0.0;
    public static $logged = false;
    private static $done = false;
    private static $list = null;
    private static $mine = null;
    private static $postError = '';
    private static $obDone = false;
    private static $broken = false;
    private static $full = null;
    private static $files = null;
    public static $fault = null;    // тесты: function ($where) — бросить ошибку в названном месте

    public static function defaults()
    {
        return array(
            'domain' => '',
            'contact' => '',
            'engine' => 'wordpress',
            'data_dir' => __DIR__ . '/data',
            'secret' => '',
            'hub_url' => '',
            'site_token' => '',
            'hub_public_key' => '',
            'sync_interval' => 60,
            'hub_timeout' => 3,
            'trusted_proxies' => array(),
            'server_ips' => array(),
            'allow' => array(),
            'mark' => true,
            'mark_url' => '/?abg=m',
            'challenge' => false,
            'challenge_pages' => 30,
            // с 0.6.0: связка примет вместо отказа показывает проверку браузера (false — отказ 403, как до 0.6.0)
            'pattern_challenge' => true,
            // с 0.6.1: метка из другой сети /24 меньше чем через hop_window секунд — отметка @hop (только наблюдение)
            'hop' => true,
            'hop_window' => 600,
            'suspect_pages' => 20,
            'rate_hour' => 600,
            'head_hits' => 20,
            'scan_hits' => 3,
            'local_scan_ban' => true,
            'local_scan_hours' => 720,
            'max_new_bans' => 10000,
            'log_days' => 14,
            // с 0.6.2: записей «на адрес» (счётчики, метки, проверка роботов) не больше max_files; сверх — новые не заводим
            'max_files' => 5000,
            'paths' => array(),
            // что брать из общего списка: on — закрывать, watch — только отмечать, off — не брать
            'shared' => array('bans' => 'on', 'nets' => 'on', 'names' => 'on', 'seo' => 'on', 'patterns' => 'on'),
            'rules_file' => '',
            'status_key' => '',
            // обновление (с 0.4.0): раз в сутки проверять новую версию; ставится только по кнопке или sync.php update
            'update_check' => true,
            'update_repo' => 'https://raw.githubusercontent.com/LetoLab24/AntiBot/',
        );
    }

    // ------------------------------------------------------------------ запуск

    public static function load($cfgFile)
    {
        $cfg = is_file($cfgFile) ? include $cfgFile : null;
        if (!is_array($cfg)) {
            return false;
        }
        self::$cfg = array_merge(self::defaults(), $cfg);
        if (self::$cfg['secret'] === '' || strlen(self::$cfg['secret']) < 16) {
            return false;
        }
        $dir = self::$cfg['data_dir'];
        if (!is_dir($dir) && !@mkdir($dir, 0750, true)) {
            return false;
        }
        if (!is_file($dir . '/.htaccess') && is_file(__DIR__ . '/data.htaccess')) {
            @copy(__DIR__ . '/data.htaccess', $dir . '/.htaccess');
        }
        $over = self::readPhp($dir . '/settings.php');
        if (is_array($over)) {
            self::$cfg = array_merge(self::$cfg, self::cleanSettings($over));
        }
        return true;
    }

    public static function run($cfgFile)
    {
        if (self::$done) {
            return;
        }
        self::$done = true;
        if (PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg') {
            return;
        }
        self::guarded($cfgFile);
    }

    // С 0.6.2: своя ошибка привратника не должна стать ошибкой сайта. Любая ошибка здесь — запрос идёт дальше без
    // проверки, запись в data/fail.log и в отчёт серверу защиты. Файл off рядом с gate.php выключает привратник совсем.
    public static function guarded($cfgFile)
    {
        try {
            if (self::isOff() || !self::load($cfgFile) || self::tripped(time())) {
                return;
            }
            self::serve();
        } catch (\Throwable $e) {
            // настройки не прочитались (оборванный config.php): папка data неизвестна — пишем в data рядом с gate.php,
            // не чаще строки в минуту; предохранитель здесь ни при чём — привратник и так не запустился
            self::failed('run', $e, null, !self::$cfg);
        }
    }

    public static function isOff()
    {
        return is_file(self::gateDir() . '/off');
    }

    // Предохранитель: пять своих ошибок за минуту — привратник молчит 10 минут, потом пробует снова
    public static function tripped($now)
    {
        $f = self::$cfg['data_dir'] . '/fail.txt';
        if (!is_file($f)) {
            return false;
        }
        $p = array_pad(explode('|', (string)@file_get_contents($f)), 3, '0');
        return (int)$p[2] > (int)$now;
    }

    public static function failed($where, $e, $now = null, $soft = false)
    {
        if (!$soft) {
            self::$broken = true;
        }
        try {
            $now = $now === null ? time() : (int)$now;
            $dir = isset(self::$cfg['data_dir']) ? (string)self::$cfg['data_dir'] : self::gateDir() . '/data';
            if ($dir === '' || !is_dir($dir)) {
                return;
            }
            $lf = $dir . '/fail.log';
            clearstatcache(true, $lf);
            $flags = (is_file($lf) && @filesize($lf) > 262144) ? LOCK_EX : (FILE_APPEND | LOCK_EX);
            if ($soft) {
                // испорченный файл данных: привратник работает без него; в журнал — не чаще строки в минуту
                $m = $dir . '/fail-read.txt';
                if (is_file($m) && @filemtime($m) > $now - 60) {
                    return;
                }
                @file_put_contents($m, (string)$now);
            }
            $msg = self::clean(get_class($e) . ': ' . $e->getMessage(), 300) . ' @' . basename($e->getFile()) . ':' . $e->getLine();
            @file_put_contents($lf, $now . "\t" . self::clean($where, 40) . "\t" . $msg . "\n", $flags);
            if ($soft) {
                return;
            }
            $p = array_pad(explode('|', (string)@file_get_contents($dir . '/fail.txt')), 3, '0');
            $from = (int)$p[0];
            $n = (int)$p[1];
            if ($now - $from >= 60 || $now < $from) {
                $from = $now;
                $n = 0;
            }
            $n++;
            @file_put_contents($dir . '/fail.txt', $from . '|' . $n . '|' . ($n >= 5 ? $now + 600 : 0), LOCK_EX);
        } catch (\Throwable $x) {
        }
    }

    // Свои ошибки за последний час — для страницы состояния и сервера защиты
    public static function failInfo($now)
    {
        $out = array('n' => 0, 'last' => '', 'ts' => 0, 'off_until' => 0);
        $dir = self::$cfg['data_dir'];
        if (is_file($dir . '/fail.txt')) {
            $p = array_pad(explode('|', (string)@file_get_contents($dir . '/fail.txt')), 3, '0');
            $out['off_until'] = (int)$p[2] > $now ? (int)$p[2] : 0;
        }
        $f = $dir . '/fail.log';
        if (!is_file($f)) {
            return $out;
        }
        $size = (int)@filesize($f);
        $raw = (string)@file_get_contents($f, false, null, max(0, $size - 65536));
        foreach (explode("\n", $raw) as $l) {
            $c = explode("\t", $l, 3);
            if (count($c) === 3 && (int)$c[0] >= $now - 3600 && (int)$c[0] <= $now + 60) {
                $out['n']++;
                $out['last'] = $c[1] . ': ' . $c[2];
                $out['ts'] = (int)$c[0];
            }
        }
        return $out;
    }

    // Умеет ли PHP отдать страницу посетителю до обмена с сервером защиты (PHP-FPM, LiteSpeed)
    public static function canFinish()
    {
        return function_exists('fastcgi_finish_request') || function_exists('litespeed_finish_request');
    }

    private static function serve()
    {
        if (self::$fault !== null) {
            call_user_func(self::$fault, 'run');
        }
        self::$started = microtime(true);
        self::$uri = isset($_SERVER['REQUEST_URI']) ? (string)$_SERVER['REQUEST_URI'] : '/';
        self::$method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string)$_SERVER['REQUEST_METHOD']) : 'GET';
        self::$ua = isset($_SERVER['HTTP_USER_AGENT']) ? (string)$_SERVER['HTTP_USER_AGENT'] : '';
        self::$ref = isset($_SERVER['HTTP_REFERER']) ? (string)$_SERVER['HTTP_REFERER'] : '';
        self::$al = isset($_SERVER['HTTP_ACCEPT_LANGUAGE']) ? substr((string)$_SERVER['HTTP_ACCEPT_LANGUAGE'], 0, 200) : '';
        self::$ch = isset($_SERVER['HTTP_SEC_CH_UA']) ? substr((string)$_SERVER['HTTP_SEC_CH_UA'], 0, 200) : '';
        self::$https = self::isHttps($_SERVER);
        $path = self::path(self::$uri);
        if ($path === '/wp-cron.php') {
            return;
        }
        self::$ip = self::clientIp($_SERVER);
        if ($path === '/' && isset($_GET['abg']) && $_GET['abg'] === 'm') {
            self::serveMarkJs();
        }
        if ($path === '/' && isset($_GET['abg']) && $_GET['abg'] === 's') {
            self::serveStatus(isset($_GET['k']) ? (string)$_GET['k'] : '');
        }
        self::$hasMark = self::checkMark(isset($_COOKIE['abm']) ? (string)$_COOKIE['abm'] : '', self::$ip, time());
        self::$kind = self::classify(self::$method, self::$uri);
        register_shutdown_function(array('AbGate', 'shutdown'));

        self::$exempt = self::isAllowed(self::$ip) || self::isSearchEngine(self::$ip, self::$ua);
        if (!self::$exempt && self::$cfg['hop'] && in_array(self::$kind, array('page', 'catalog', 'product', 'search'), true)
            && self::hopCheck(isset($_COOKIE['abm']) ? (string)$_COOKIE['abm'] : '', self::$hasMark, self::$ip, self::$ua, time())) {
            self::$tags['@hop'] = 1;
        }
        if (!self::$exempt) {
            $ban = self::banKind(self::$ip, self::$ua);
            $act = self::decide($ban, self::$why, self::$hasMark, self::$method, self::isAjax());
            if ($act === 'deny') {
                self::deny($ban);
            }
            if ($act === 'challenge') {
                self::serveChallenge();
            }
            if ($ban) {
                // связка, а у браузера есть метка: пропускаем, в журнал — только отметка (хаб видит «с меткой»)
                self::$tags[self::$why] = 1;
                self::$why = '';
                self::$whyLang = '';
            }
            if (self::$kind === 'probe' || self::$kind === 'sqli') {
                self::countProbe(self::$ip, self::$kind === 'sqli' ? (int)self::$cfg['scan_hits'] : 1);
            }
        }
        if ($path === '/' && isset($_GET['abg']) && $_GET['abg'] === 't') {
            self::serveToken();
        }
        if (!self::$exempt) {
            if (self::$cfg['challenge'] && !self::$hasMark && self::$method === 'GET'
                && in_array(self::$kind, array('page', 'catalog', 'product', 'search'), true) && !self::isAjax()) {
                $n = self::bumpHour('ch', self::$ip);
                if ($n > (int)self::$cfg['challenge_pages']) {
                    self::serveChallenge();
                }
            }
        }
        if (self::$cfg['mark'] && self::$method === 'GET' && !self::isAjax()
            && !in_array(self::$kind, array('static', 'js', 'probe', 'sqli'), true)) {
            ob_start(array('AbGate', 'obInsert'));
        }
    }

    // ------------------------------------------------------------------ адрес и классы запроса

    public static function clientIp(array $srv)
    {
        $ip = self::rawClientIp($srv);
        $bin = @inet_pton($ip);
        return $bin === false ? $ip : inet_ntop($bin);
    }

    private static function rawClientIp(array $srv)
    {
        $remote = isset($srv['REMOTE_ADDR']) ? trim((string)$srv['REMOTE_ADDR']) : '';
        if ($remote !== '' && self::$cfg['trusted_proxies'] && self::inList($remote, self::$cfg['trusted_proxies'])) {
            foreach (array('HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR') as $h) {
                if (!empty($srv[$h])) {
                    $parts = array_map('trim', explode(',', (string)$srv[$h]));
                    for ($i = count($parts) - 1; $i >= 0; $i--) {
                        $p = $parts[$i];
                        if (filter_var($p, FILTER_VALIDATE_IP) && !self::inList($p, self::$cfg['trusted_proxies'])) {
                            return $p;
                        }
                    }
                }
            }
        }
        return $remote;
    }

    // https ли запрос (с 0.5.0): сервер говорит сам (HTTPS, порт 443, REQUEST_SCHEME) или доверенный прокси — заголовком.
    // Не понять — считаем, что нет: тогда связки с noch не срабатывают никогда (по http Chrome Sec-CH-UA не шлёт).
    public static function isHttps(array $srv)
    {
        if (!empty($srv['HTTPS']) && strtolower((string)$srv['HTTPS']) !== 'off') {
            return true;
        }
        if ((isset($srv['SERVER_PORT']) && (int)$srv['SERVER_PORT'] === 443)
            || (isset($srv['REQUEST_SCHEME']) && strtolower((string)$srv['REQUEST_SCHEME']) === 'https')) {
            return true;
        }
        $remote = isset($srv['REMOTE_ADDR']) ? trim((string)$srv['REMOTE_ADDR']) : '';
        if ($remote !== '' && self::$cfg['trusted_proxies'] && self::inList($remote, self::$cfg['trusted_proxies'])) {
            foreach (array('HTTP_X_FORWARDED_PROTO', 'HTTP_X_FORWARDED_SCHEME') as $h) {
                if (isset($srv[$h])) {
                    $p = explode(',', (string)$srv[$h]);
                    if (strtolower(trim($p[0])) === 'https') {
                        return true;
                    }
                }
            }
            if (isset($srv['HTTP_X_FORWARDED_SSL']) && strtolower((string)$srv['HTTP_X_FORWARDED_SSL']) === 'on') {
                return true;
            }
        }
        return false;
    }

    // Имя — обычного Chrome (Windows, Mac, Linux, Android): «Chrome/NNN.0.0.0 Safari/537.36» в конце. Edge, Opera,
    // Яндекс Браузер, Samsung Internet, Chrome на iPhone, встроенный браузер приложений (wv, Version/) — нет: они шлют
    // Sec-CH-UA по-своему или не шлют вовсе (с 0.5.0).
    public static function chromeLike($ua)
    {
        $ua = (string)$ua;
        return (bool)preg_match('~Chrome/\d+\.0\.0\.0 (?:Mobile )?Safari/537\.36$~', $ua)
            && !preg_match('~Edg/|EdgA/|OPR/|YaBrowser/|YaSearchBrowser/|SamsungBrowser/|CriOS/|; wv\)|Version/\d~', $ua);
    }

    public static function path($uri)
    {
        $p = strtok($uri, '?');
        return ($p === false || $p === '') ? '/' : $p;
    }

    public static function patterns()
    {
        $engines = array(
            'wordpress' => array(
                'product' => '^/product/[^/?]+/?$',
                'catalog' => '^/product-(?:category|tag)/|^/shop/?$|^/category/',
                'search' => '[?&]s=',
                'js' => '[?&]wc-ajax=|^/wp-admin/admin-ajax\.php|^/wp-json/',
                'own' => '^/wp-(?:admin|content|includes|json)/|^/wp-(?:login|cron)\.php|[?&]rest_route=',
            ),
            'opencart' => array(
                'product' => '[?&]route=product/product\b',
                'catalog' => '[?&]route=product/(?:category|manufacturer)\b',
                'search' => '[?&]route=product/search\b',
                'js' => '[?&]route=(?:common/cart/info|checkout/cart/add|extension/)',
                'own' => '^/(?:admin|image|catalog/view)/',
            ),
            'bitrix' => array(
                'product' => '',
                'catalog' => '^/catalog/',
                'search' => '^/(?:search|catalog)/?(?:index\.php)?\?(?:.*&)?q=',
                'js' => '[?&](?:bxajaxid|ajax_call|ajax_mode)=|^/bitrix/(?:services|tools|components)/',
                'own' => '^/(?:bitrix|local|upload)/',
            ),
            'custom' => array(
                'product' => '', 'catalog' => '', 'search' => '[?&](?:q|s|search)=',
                'js' => '[?&](?:ajax)=|/ajax(?:/|\.php)', 'own' => '',
            ),
        );
        $e = isset($engines[self::$cfg['engine']]) ? $engines[self::$cfg['engine']] : $engines['custom'];
        if (is_array(self::$cfg['paths'])) {
            foreach (self::$cfg['paths'] as $k => $v) {
                if (isset($e[$k]) && is_string($v)) {
                    $e[$k] = $v;
                }
            }
        }
        return $e;
    }

    public static function rx($re, $s)
    {
        return $re !== '' && @preg_match('~' . str_replace('~', '\~', $re) . '~i', $s) === 1;
    }

    public static function classify($method, $uri)
    {
        $path = self::path($uri);
        $q = strpos($uri, '?') !== false ? substr($uri, strpos($uri, '?') + 1) : '';
        $dq = strtolower(rawurldecode(str_replace('+', ' ', $q)));
        if (self::rx('\.(?:css|js|mjs|png|jpe?g|gif|svg|webp|avif|woff2?|ttf|otf|eot|ico|mp4|webm)$', $path)) {
            return 'static';
        }
        if ($dq !== '' && self::isSqli($dq)) {
            return 'sqli';
        }
        if ($path === '/' && preg_match('~(?:^|&)abg=[mts](?:&|$)~', $q)) {
            return 'js';
        }
        $e = self::patterns();
        $own = self::rx($e['own'], $uri);
        if (self::isProbe($path, $uri, $own)) {
            return 'probe';
        }
        if (self::rx($e['js'], $uri)) {
            return 'js';
        }
        if (self::rx($e['search'], $uri)) {
            return 'search';
        }
        if (self::rx($e['product'], $uri)) {
            return 'product';
        }
        if (self::rx($e['catalog'], $uri)) {
            return 'catalog';
        }
        if ($own) {
            return 'other';
        }
        if (preg_match('~^/$|^/[^.?]*$|\.html?$|\.php$~', $path)) {
            return 'page';
        }
        return 'other';
    }

    public static function isProbe($path, $uri, $own)
    {
        $paths = array(
            '/\.(?:env|git|svn|hg|aws|ssh|ds_store|htpasswd)',
            '(?:^|/)(?:backup|backups|dump|db|database|site|www|public_html)\.(?:zip|tar|tgz|tar\.gz|rar|7z|sql|sql\.gz)$',
            '\.(?:sql|sql\.gz|bak|old|swp|save)$',
            '/vendor/phpunit', 'eval-stdin', 'phpinfo\.php', '^/(?:cgi-bin/|actuator|server-status)',
            '(?:^|/)(?:aws[_-]?(?:credentials|config)|azure(?:ad)?\.json|boto\.cfg|gcloud/|(?:service[_-]?account|credentials)\.json|secrets?\.(?:json|ya?ml))',
            '\.\./|%2e%2e|/etc/passwd',
        );
        foreach ($paths as $re) {
            if (self::rx($re, $uri)) {
                return true;
            }
        }
        if ($own) {
            return false;
        }
        $cms = array(
            '^/(?:wp-login\.php|xmlrpc\.php|wp-admin/|wp-content/(?:plugins|themes)/|wp-includes/|phpmyadmin|pma/|adminer)',
            '^/(?:[^/]+/)*(?:xmlrpc\.php|wp-login\.php|wp-config\.php)',
            '^/(?:[^/]+/)*\.(?!well-known/)[\w-]',
        );
        foreach ($cms as $re) {
            if (self::rx($re, $path)) {
                return true;
            }
        }
        return false;
    }

    public static function isSqli($dq)
    {
        $re = array(
            '\bunion\b[\s(/*+]+(?:all[\s(/*+]+|distinct[\s(/*+]+)?select\b',
            '\b(?:extractvalue|updatexml)\s*\(', '\b(?:sleep|pg_sleep)\s*\(\s*\d', '\bbenchmark\s*\(\s*\d',
            '\bwaitfor\s+delay\b', '\border\s+by\s+\d+\s*(?:--|#|/\*)',
            '[\'"]\s*\)*\s*(?:and|or)\s+\(*\s*[\'"]?\w+[\'"]?\s*(?:=|<|>|like\b)',
            '\binformation_schema\b', '\bconcat(?:_ws)?\s*\(\s*0x', '@@version\b',
            '\bselect\b[^&]{0,60}\bfrom\b[^&]{0,60}\b(?:where|dual|limit)\b',
            ';\s*(?:drop|truncate|alter)\s+table\b', '\bload_file\s*\(', '\binto\s+(?:out|dump)file\b',
        );
        foreach ($re as $r) {
            if (self::rx($r, $dq)) {
                return true;
            }
        }
        return false;
    }

    public static function isAjax()
    {
        if (!empty($_SERVER['HTTP_X_REQUESTED_WITH'])) {
            return true;
        }
        $acc = isset($_SERVER['HTTP_ACCEPT']) ? (string)$_SERVER['HTTP_ACCEPT'] : '';
        return $acc !== '' && stripos($acc, 'text/html') === false && stripos($acc, '*/*') === false;
    }

    // ------------------------------------------------------------------ сети

    public static function cidr($net)
    {
        $net = trim((string)$net);
        if (strpos($net, '/') === false) {
            $bin = @inet_pton($net);
            return $bin === false ? null : array($bin, strlen($bin) * 8);
        }
        list($a, $len) = explode('/', $net, 2);
        $bin = @inet_pton(trim($a));
        if ($bin === false || !ctype_digit(trim($len))) {
            return null;
        }
        $len = (int)$len;
        if ($len > strlen($bin) * 8) {
            return null;
        }
        return array($bin, $len);
    }

    public static function inNet($ipBin, $net)
    {
        if ($net === null || strlen($ipBin) !== strlen($net[0])) {
            return false;
        }
        $bytes = intdiv($net[1], 8);
        $bits = $net[1] % 8;
        if ($bytes && substr($ipBin, 0, $bytes) !== substr($net[0], 0, $bytes)) {
            return false;
        }
        if ($bits) {
            $mask = (0xFF << (8 - $bits)) & 0xFF;
            return (ord($ipBin[$bytes]) & $mask) === (ord($net[0][$bytes]) & $mask);
        }
        return true;
    }

    public static function inList($ip, array $nets)
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return false;
        }
        foreach ($nets as $k => $v) {
            $n = is_string($k) ? $k : $v;
            if (self::inNet($bin, self::cidr($n))) {
                return true;
            }
        }
        return false;
    }

    public static function isAllowed($ip)
    {
        return $ip === '' || self::inList($ip, (array)self::$cfg['server_ips']) || self::inList($ip, (array)self::$cfg['allow']);
    }

    public static function seNets()
    {
        return array('95.163.32.0/19', '90.156.232.0/21', '217.174.190.0/23');
    }

    public static function isSearchEngine($ip, $ua)
    {
        $se = array(
            'google' => array('googlebot|google-inspectiontool|googleother|adsbot-google|storebot-google|mediapartners-google|google-read-aloud|apis-google|feedfetcher-google', array('.googlebot.com', '.google.com')),
            'yandex' => array('compatible; ?ya|yandex\.com/bots|yandex\w*bot', array('.yandex.ru', '.yandex.net', '.yandex.com')),
            'bing' => array('bingbot|msnbot|bingpreview|adidxbot', array('.search.msn.com')),
            'mailru' => array('mail\.ru_bot', array()),
        );
        foreach ($se as $name => $d) {
            if (!self::rx($d[0], $ua)) {
                continue;
            }
            if ($name === 'mailru') {
                return self::inList($ip, self::seNets());
            }
            return self::rdnsOk($ip, $d[1]);
        }
        return false;
    }

    // Роботы ИИ-поиска и превью ссылок в мессенджерах — по имени (с 0.5.1). ИИ-поиск ходит с облачных адресов, превью
    // приходит без Referer и без русского языка браузера, поэтому сети хостингов и связки без имени в условии их не
    // закрывают. Баны адресов, имена из общего списка, свои правила сайта и связки с ua/ua_in действуют и на них.
    public static function isOpenBot($ua)
    {
        return self::rx('gptbot|oai-searchbot|chatgpt-user|claudebot|claude-user|claude-searchbot|anthropic-ai|'
            . 'perplexitybot|perplexity-user|amazonbot|amzn-searchbot|applebot|meta-externalagent|meta-externalfetcher|'
            . 'facebookbot|petalbot|duckassistbot|duckduckbot|bytespider|ccbot|cohere-ai|mistralai-user|deepseek|youbot|'
            . 'timpibot|exasearchbot|shapbot|keenablebot|riverbot|cogbot|generalretrievalbot|lanumbot|floxisbot|pipericbot|'
            . 'facebookexternalhit|telegrambot|whatsapp|vkshare|viber|slackbot|discordbot|twitterbot|linkedinbot|'
            . 'skypeuripreview|odklbot|pinterestbot', (string)$ua);
    }

    public static function rdnsOk($ip, array $suffixes)
    {
        $f = self::$cfg['data_dir'] . '/dns/' . sha1($ip . '|' . implode(',', $suffixes)) . '.txt';
        $c = @file_get_contents($f);
        if ($c !== false) {
            list($st, $ts) = array_pad(explode('|', $c, 2), 2, '0');
            $ttl = $st === 'err' ? 3600 : 7 * 86400;
            if (time() - (int)$ts < $ttl) {
                return $st === 'ok';
            }
        }
        $host = @gethostbyaddr($ip);
        $st = 'err';
        if ($host !== false && $host !== $ip) {
            $st = 'no';
            foreach ($suffixes as $s) {
                if (substr(strtolower($host), -strlen($s)) === $s) {
                    $back = strpos($ip, ':') !== false ? self::aaaa($host) : (array)@gethostbynamel($host);
                    $st = in_array($ip, $back, true) ? 'ok' : 'no';
                    break;
                }
            }
        }
        if ($c === false && self::isFull()) {
            return $st === 'ok';
        }
        @mkdir(dirname($f), 0750, true);
        @file_put_contents($f, $st . '|' . time(), LOCK_EX);
        return $st === 'ok';
    }

    private static function aaaa($host)
    {
        $out = array();
        $r = @dns_get_record($host, DNS_AAAA);
        if (is_array($r)) {
            foreach ($r as $x) {
                if (isset($x['ipv6'])) {
                    $out[] = inet_ntop(inet_pton($x['ipv6']));
                }
            }
        }
        return $out;
    }

    // ------------------------------------------------------------------ баны

    public static function readPhp($file)
    {
        if (!is_file($file)) {
            return null;
        }
        try {
            $v = @include $file;
        } catch (\Throwable $e) {
            // файл испорчен (оборванная запись, опечатка в my-rules.php): считаем, что его нет
            self::failed('read ' . basename($file), $e, null, true);
            return null;
        }
        return is_array($v) ? $v : null;
    }

    public static function lists()
    {
        if (self::$list === null) {
            $lf = self::$cfg['data_dir'] . '/list.php';
            $l = self::readPhp($lf);
            if ($l === null && is_file($lf)) {
                // список испорчен: сбросить его версию — при следующем обмене сервер защиты пришлёт список целиком
                $st = self::state();
                if (!isset($st['ver']) || $st['ver'] !== '') {
                    self::state(array('ver' => ''));
                }
            }
            $loc = self::readPhp(self::$cfg['data_dir'] . '/local.php');
            self::$list = array(
                'ips' => isset($l['ips']) ? (array)$l['ips'] : array(),
                'nets' => isset($l['nets']) ? (array)$l['nets'] : array(),
                'ua_exact' => isset($l['ua_exact']) ? (array)$l['ua_exact'] : array(),
                'ua_regex' => isset($l['ua_regex']) ? (array)$l['ua_regex'] : array(),
                'ua_grp' => isset($l['ua_grp']) ? (array)$l['ua_grp'] : array(),
                'rules' => self::prepRules(isset($l['rules']) ? (array)$l['rules'] : array()),
                'local' => is_array($loc) ? $loc : array(),
            );
        }
        return self::$list;
    }

    public static function prepRules(array $rules)
    {
        foreach ($rules as $i => $r) {
            if (!empty($r['ua_in']) && is_array($r['ua_in'])) {
                $rules[$i]['ua_set'] = array_fill_keys($r['ua_in'], 1);
            }
        }
        return $rules;
    }

    public static function resetCache()
    {
        self::$list = null;
        self::$mine = null;
        self::$full = null;
        self::$files = null;
        self::$broken = false;
    }

    // Выбор сайта для группы общего списка: on, watch (только отметить в журнале и сводке) или off.
    public static function mode($group)
    {
        $s = self::$cfg['shared'];
        if (!is_array($s)) {
            $s = array_fill_keys(self::GROUPS, $s);
        }
        if (!array_key_exists($group, $s)) {
            return 'on';
        }
        $v = $s[$group];
        if ($v === true || $v === 1) {
            return 'on';
        }
        if ($v === false || $v === 0 || $v === null) {
            return 'off';
        }
        $v = strtolower(trim((string)$v));
        return in_array($v, array('on', 'watch', 'off'), true) ? $v : 'watch';
    }

    public static function sharedModes()
    {
        $out = array();
        foreach (self::GROUPS as $g) {
            $out[$g] = self::mode($g);
        }
        return $out;
    }

    private static function verdict($tag, $mode, $kind)
    {
        if ($mode === 'on') {
            self::$why = $tag;
            return $kind;
        }
        if ($mode === 'watch') {
            self::$tags[$tag] = 1;
        }
        return 0;
    }

    // Связка примет: все указанные условия сразу. ua, ref, path — регулярные выражения без учёта регистра,
    // ua_in — имена целиком, noref — без Referer, method — GET/POST/HEAD, nolang — среди языков браузера нет такого
    // (например ru: у покупателей из России он есть почти всегда, у сборщиков с зарубежных адресов — en-US),
    // noch — имя обычного Chrome, а заголовка Sec-CH-UA нет (с 0.5.0; Chrome по https шлёт его всегда, программы
    // под именем Chrome — обычно нет). Только по https: по http не срабатывает никогда.
    public static function ruleMatch(array $r, $ua, $ref, $uri, $method, $al = null, $ch = null, $https = null)
    {
        if (!empty($r['noch'])) {
            $chv = $ch === null ? self::$ch : (string)$ch;
            $hs = $https === null ? self::$https : (bool)$https;
            if (!$hs || $chv !== '' || !self::chromeLike($ua)) {
                return false;
            }
        }
        if (!empty($r['nolang']) && self::langHas($al === null ? self::$al : (string)$al, $r['nolang'])) {
            return false;
        }
        if (!empty($r['method']) && $method !== $r['method']) {
            return false;
        }
        if (!empty($r['noref']) && $ref !== '') {
            return false;
        }
        if (isset($r['ref']) && $r['ref'] !== '' && ($ref === '' || !self::rx($r['ref'], $ref))) {
            return false;
        }
        if (isset($r['ua_set']) && !isset($r['ua_set'][$ua])) {
            return false;
        }
        if (isset($r['ua']) && $r['ua'] !== '' && !self::rx($r['ua'], $ua)) {
            return false;
        }
        if (isset($r['path']) && $r['path'] !== '' && !self::rx($r['path'], $uri)) {
            return false;
        }
        return true;
    }

    // Есть ли язык среди языков браузера: «ru-RU,ru;q=0.9» и «en-US,en;q=0.9,ru;q=0.8» — да, «en-US,en;q=0.9» и пусто — нет.
    public static function langHas($al, $lang)
    {
        return (bool)preg_match('~(?:^|[^a-z])' . preg_quote((string)$lang, '~') . '(?:[^a-z]|$)~i', (string)$al);
    }

    // Порядок: свои правила сайта, сканер на месте, затем общий список по выбору сайта (shared).
    // Белый список и поисковики сюда не доходят (exempt раньше).
    public static function banKind($ip, $ua, $ref = null, $uri = null, $method = null)
    {
        $ref = $ref === null ? self::$ref : (string)$ref;
        $uri = $uri === null ? self::$uri : (string)$uri;
        $method = $method === null ? self::$method : strtoupper((string)$method);
        self::$why = '';
        $l = self::lists();
        if (self::matchMine(self::mine(), $ip, $ua, $ref, $uri, $method)) {
            self::$why = 'own';
            return 1;
        }
        if (isset($l['local'][$ip]) && (int)$l['local'][$ip] > time()) {
            self::$why = 'local';
            return 1;
        }
        if (isset($l['ips'][$ip])) {
            $r = self::verdict('@bans', self::mode('bans'), (int)$l['ips'][$ip] === 2 ? 2 : 1);
            if ($r) {
                return $r;
            }
        }
        $open = $ua !== '' && self::isOpenBot($ua);
        $bin = @inet_pton($ip);
        if ($bin !== false) {
            foreach ($l['nets'] as $n) {
                if (!self::inNet($bin, self::cidr(is_array($n) ? $n[0] : $n))) {
                    continue;
                }
                $g = (is_array($n) && isset($n[2]) && $n[2] === 'bans') ? 'bans' : 'nets';
                if ($open && $g === 'nets') {
                    continue;
                }
                $r = self::verdict('@' . $g, self::mode($g), (is_array($n) && isset($n[1]) && (int)$n[1] === 2) ? 2 : 1);
                if ($r) {
                    return $r;
                }
            }
        }
        if ($ua !== '') {
            if (in_array($ua, $l['ua_exact'], true)) {
                $g = (isset($l['ua_grp'][$ua]) && $l['ua_grp'][$ua] === 'seo') ? 'seo' : 'names';
                $r = self::verdict('@' . $g, self::mode($g), 1);
                if ($r) {
                    return $r;
                }
            }
            foreach ($l['ua_regex'] as $re) {
                if (self::rx($re, $ua)) {
                    $g = (isset($l['ua_grp'][$re]) && $l['ua_grp'][$re] === 'seo') ? 'seo' : 'names';
                    $r = self::verdict('@' . $g, self::mode($g), 1);
                    if ($r) {
                        return $r;
                    }
                }
            }
        }
        $pm = self::mode('patterns');
        if ($pm !== 'off') {
            foreach ($l['rules'] as $rule) {
                if ($open && empty($rule['ua']) && empty($rule['ua_set'])) {
                    continue;
                }
                if (self::ruleMatch($rule, $ua, $ref, $uri, $method)) {
                    $r = self::verdict((string)$rule['id'], ($pm === 'on' && $rule['mode'] === 'on') ? 'on' : 'watch', 1);
                    if ($r) {
                        self::$whyLang = !empty($rule['nolang']) ? (string)$rule['nolang'] : '';
                        return $r;
                    }
                }
            }
        }
        return 0;
    }

    // Связка из хаба (а не группа общего списка, свои правила или сканер на месте).
    public static function isPatternWhy($why)
    {
        $why = (string)$why;
        return $why !== '' && $why[0] !== '@' && $why !== 'own' && $why !== 'local';
    }

    // Что делать с запросом после banKind (с 0.6.0): 'pass', 'challenge' или 'deny'.
    // Связка — приметы, а не доказательство: под ней бывает и человек (например, с давно не обновлённым браузером).
    // Поэтому браузер без метки получает страницу проверки: скрипт ставит метку, и страница открывается сама.
    // Программа без JavaScript дальше не проходит. Браузер с меткой проходит, связка пишется только отметкой.
    // Отказ 403 — по группам общего списка, своим правилам, сканеру на месте; по связке — запросам, которые
    // проверку пройти не могут (не GET, AJAX), и если на сайте 'pattern_challenge' => false.
    public static function decide($ban, $why, $hasMark, $method, $ajax)
    {
        if (!$ban) {
            return 'pass';
        }
        if (!self::isPatternWhy($why) || empty(self::$cfg['pattern_challenge'])) {
            return 'deny';
        }
        if ($hasMark) {
            return 'pass';
        }
        return ($method === 'GET' && !$ajax) ? 'challenge' : 'deny';
    }

    // ------------------------------------------------------------------ свои правила сайта (my-rules.php)

    public static function realRefs()
    {
        return array('https://www.google.com/', 'https://yandex.ru/', 'https://ya.ru/', 'https://yandex.com/',
            'https://www.bing.com/', 'https://duckduckgo.com/', 'https://go.mail.ru/');
    }

    // Проверка связки (своей или из хаба): одно условие по адресу страницы или «без Referer» задело бы людей.
    public static function cleanRule($r, &$err)
    {
        $err = '';
        if (!is_array($r)) {
            $err = 'связка — не массив';
            return null;
        }
        $out = array();
        foreach (array('ua', 'ref', 'path') as $k) {
            if (!isset($r[$k]) || $r[$k] === '') {
                continue;
            }
            if (!is_string($r[$k]) || strlen($r[$k]) > 1000
                || @preg_match('~' . str_replace('~', '\~', $r[$k]) . '~i', '') === false) {
                $err = $k . ': неверное регулярное выражение';
                return null;
            }
            $out[$k] = $r[$k];
        }
        if (!empty($r['ua_in']) && is_array($r['ua_in'])) {
            $samples = self::browserSamples();
            $names = array();
            foreach ($r['ua_in'] as $u) {
                if (is_string($u) && strlen($u) >= 8 && strlen($u) <= 512 && !in_array($u, $samples, true)) {
                    $names[$u] = 1;
                }
            }
            if ($names) {
                $out['ua_in'] = array_keys($names);
            }
        }
        if (!empty($r['noref'])) {
            $out['noref'] = true;
        }
        if (isset($r['nolang']) && $r['nolang'] !== '' && $r['nolang'] !== false) {
            $l = strtolower((string)$r['nolang']);
            if (!preg_match('~^[a-z]{2,3}$~', $l)) {
                $err = 'nolang: код языка из 2–3 латинских букв, например ru';
                return null;
            }
            $out['nolang'] = $l;
        }
        if (!empty($r['noch'])) {
            $out['noch'] = true;
        }
        if (!empty($r['method'])) {
            $m = strtoupper((string)$r['method']);
            if (!in_array($m, array('GET', 'POST', 'HEAD'), true)) {
                $err = 'method: GET, POST или HEAD';
                return null;
            }
            $out['method'] = $m;
        }
        // язык браузера (nolang) или «Chrome без Sec-CH-UA» (noch) вместе с «без Referer» или адресом страницы — достаточно:
        // у людей нужный язык есть почти всегда, а Chrome по https шлёт Sec-CH-UA всегда
        $weak = !empty($out['nolang']) || !empty($out['noch']);
        if (empty($out['ua']) && empty($out['ua_in']) && empty($out['ref'])
            && !($weak && (!empty($out['noref']) || !empty($out['path'])))) {
            $err = 'нужно ua, ua_in, ref или nolang/noch вместе с noref или path: по одному адресу страницы или «без Referer» ходят и люди';
            return null;
        }
        if (!empty($out['ref']) && !empty($out['noref'])) {
            $err = 'ref и noref вместе никогда не сработают';
            return null;
        }
        if (!empty($out['ua']) && empty($out['ref']) && empty($out['noref']) && empty($out['path']) && empty($out['ua_in'])) {
            foreach (self::browserSamples() as $s) {
                if (self::rx($out['ua'], $s)) {
                    $err = 'ua задевает обычные браузеры';
                    return null;
                }
            }
        }
        if (!empty($out['ref']) && empty($out['ua']) && empty($out['ua_in'])) {
            foreach (self::realRefs() as $s) {
                if (self::rx($out['ref'], $s)) {
                    $err = 'ref задевает обычные переходы из поиска';
                    return null;
                }
            }
        }
        return $out;
    }

    public static function rulesFile()
    {
        $f = (string)self::$cfg['rules_file'];
        return $f !== '' ? $f : __DIR__ . '/my-rules.php';
    }

    // Свои правила: действуют на сайте сразу и всегда (кроме белого списка); с 'offer' => true — ещё и предложением в хаб.
    public static function mine()
    {
        if (self::$mine !== null) {
            return self::$mine;
        }
        $m = array('ips' => array(), 'nets' => array(), 'names' => array(), 'regex' => array(), 'rules' => array(),
            'offer' => false, 'errors' => array(), 'items' => array());
        $raw = self::readPhp(self::rulesFile());
        if (!is_array($raw)) {
            return self::$mine = $m;
        }
        $m['offer'] = !isset($raw['offer']) || (bool)$raw['offer'];
        $pairs = function ($v) {
            $out = array();
            foreach (is_array($v) ? $v : array() as $k => $x) {
                $out[] = is_string($k) ? array(trim($k), (string)$x) : array(trim((string)$x), '');
            }
            return $out;
        };
        $samples = self::browserSamples();
        foreach ($pairs(isset($raw['ban']) ? $raw['ban'] : null) as $p) {
            $c = self::cidr($p[0]);
            if ($c === null) {
                $m['errors'][] = 'ban: «' . $p[0] . '» — не адрес и не сеть';
                continue;
            }
            $isNet = strpos($p[0], '/') !== false && $c[1] < strlen($c[0]) * 8;
            if ($isNet && $c[1] < (strlen($c[0]) === 4 ? 16 : 48)) {
                $m['errors'][] = 'ban: «' . $p[0] . '» — сеть шире /16 (IPv6 /48)';
                continue;
            }
            if ($isNet) {
                $m['nets'][] = $c;
                $m['items'][] = array('t' => 'net', 'v' => $p[0], 'note' => substr($p[1], 0, 200));
            } else {
                $ip = inet_ntop($c[0]);
                $m['ips'][$ip] = 1;
                $m['items'][] = array('t' => 'ip', 'v' => $ip, 'note' => substr($p[1], 0, 200));
            }
        }
        foreach ($pairs(isset($raw['names']) ? $raw['names'] : null) as $p) {
            if (strlen($p[0]) < 8 || in_array($p[0], $samples, true)) {
                $m['errors'][] = 'names: «' . substr($p[0], 0, 80) . '» — короче 8 знаков или обычный браузер';
                continue;
            }
            $m['names'][$p[0]] = 1;
            $m['items'][] = array('t' => 'ua', 'v' => $p[0], 'note' => substr($p[1], 0, 200));
        }
        foreach ($pairs(isset($raw['names_regex']) ? $raw['names_regex'] : null) as $p) {
            $bad = strlen($p[0]) < 4 || @preg_match('~' . str_replace('~', '\~', $p[0]) . '~i', '') === false;
            foreach ($bad ? array() : $samples as $s) {
                if (self::rx($p[0], $s)) {
                    $bad = true;
                    break;
                }
            }
            if ($bad) {
                $m['errors'][] = 'names_regex: «' . substr($p[0], 0, 80) . '» — неверное, короче 4 знаков или задевает обычные браузеры';
                continue;
            }
            $m['regex'][] = $p[0];
            $m['items'][] = array('t' => 'ua_re', 'v' => $p[0], 'note' => substr($p[1], 0, 200));
        }
        foreach (isset($raw['patterns']) && is_array($raw['patterns']) ? $raw['patterns'] : array() as $i => $r) {
            $err = '';
            $c = self::cleanRule($r, $err);
            if ($c === null) {
                $m['errors'][] = 'patterns[' . $i . ']: ' . $err;
                continue;
            }
            $m['items'][] = array('t' => 'pattern', 'v' => $c,
                'note' => is_array($r) && isset($r['note']) ? substr((string)$r['note'], 0, 200) : '');
            $m['rules'][] = $c;
        }
        $m['rules'] = self::prepRules($m['rules']);
        return self::$mine = $m;
    }

    public static function matchMine(array $m, $ip, $ua, $ref, $uri, $method)
    {
        if (isset($m['ips'][$ip])) {
            return true;
        }
        if ($m['nets']) {
            $bin = @inet_pton($ip);
            if ($bin !== false) {
                foreach ($m['nets'] as $c) {
                    if (self::inNet($bin, $c)) {
                        return true;
                    }
                }
            }
        }
        if ($ua !== '') {
            if (isset($m['names'][$ua])) {
                return true;
            }
            foreach ($m['regex'] as $re) {
                if (self::rx($re, $ua)) {
                    return true;
                }
            }
        }
        foreach ($m['rules'] as $r) {
            if (self::ruleMatch($r, $ua, $ref, $uri, $method)) {
                self::$whyLang = !empty($r['nolang']) ? (string)$r['nolang'] : '';
                return true;
            }
        }
        return false;
    }

    // «напишите …» для страниц отказа и проверки: почта, ссылка или текст из 'contact'
    public static function contactHow()
    {
        $c = (string)self::$cfg['contact'];
        $h = htmlspecialchars($c, ENT_QUOTES, 'UTF-8');
        if ($c === '') {
            return 'напишите владельцу сайта';
        }
        if (strpos($c, '@') !== false && strpos($c, '/') === false) {
            return 'напишите на <a href="mailto:' . $h . '">' . $h . '</a>';
        }
        if (preg_match('~^https?://~', $c)) {
            return 'напишите нам: <a href="' . $h . '">' . $h . '</a>';
        }
        return 'напишите нам: ' . $h;
    }

    public static function banPage($ip)
    {
        $how = self::contactHow();
        $ipH = htmlspecialchars($ip, ENT_QUOTES, 'UTF-8');
        $dom = htmlspecialchars((string)self::$cfg['domain'], ENT_QUOTES, 'UTF-8');
        if (self::$whyLang !== '') {
            return '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,'
                . 'initial-scale=1"><meta name="robots" content="noindex"><title>Страница не открылась' . ($dom ? ' — ' . $dom : '')
                . '</title></head><body style="margin:0;background:#f5f6f8;color:#222;font:16px/1.55 Arial,Helvetica,sans-serif">'
                . '<div style="max-width:560px;margin:48px auto;padding:28px 24px;background:#fff;border-radius:10px;'
                . 'box-shadow:0 1px 4px rgba(0,0,0,.08)"><h1 style="margin:0 0 14px;font-size:22px">Страница не открылась</h1>'
                . '<p>Похоже, вы заходите через VPN или браузер настроен не на русский язык — так к сайту часто приходят '
                . 'программы-сборщики. Отключите VPN или добавьте русский язык в настройках браузера и откройте страницу заново.</p>'
                . '<p>Если не помогло, ' . $how . ' и укажите ваш адрес: <b>' . $ipH . '</b>.</p></div></body></html>';
        }
        return '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,'
            . 'initial-scale=1"><meta name="robots" content="noindex"><title>Доступ временно ограничен' . ($dom ? ' — ' . $dom : '')
            . '</title></head><body style="margin:0;background:#f5f6f8;color:#222;font:16px/1.55 Arial,Helvetica,sans-serif">'
            . '<div style="max-width:560px;margin:48px auto;padding:28px 24px;background:#fff;border-radius:10px;'
            . 'box-shadow:0 1px 4px rgba(0,0,0,.08)"><h1 style="margin:0 0 14px;font-size:22px">Доступ временно ограничен</h1>'
            . '<p>С вашего адреса <b>' . $ipH . '</b> на сайт приходило очень много автоматических запросов, поэтому доступ '
            . 'к сайту с него на время закрыт.</p><p>Если вы видите эту страницу по ошибке, ' . $how
            . ' и укажите ваш адрес: <b>' . $ipH . '</b>.</p></div></body></html>';
    }

    public static function deny($kind)
    {
        while (ob_get_level() > 0) {
            @ob_end_clean();
        }
        if (!headers_sent()) {
            http_response_code(403);
            header('Content-Type: text/html; charset=utf-8');
            header('Cache-Control: no-store');
            header('X-Robots-Tag: noindex');
        }
        if ($kind !== 2) {
            echo self::banPage(self::$ip);
        }
        exit;
    }

    // ------------------------------------------------------------------ счётчики

    public static function bumpHour($what, $ip)
    {
        $dir = self::$cfg['data_dir'] . '/cnt/' . date('YmdH');
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        $f = $dir . '/' . $what . '-' . sha1($ip) . '.txt';
        if (!is_file($f) && self::isFull()) {
            return 0;
        }
        $h = @fopen($f, 'c+');
        if (!$h) {
            return 0;
        }
        flock($h, LOCK_EX);
        $n = (int)stream_get_contents($h) + 1;
        ftruncate($h, 0);
        rewind($h);
        fwrite($h, (string)$n);
        flock($h, LOCK_UN);
        fclose($h);
        return $n;
    }

    public static function countProbe($ip, $weight)
    {
        $n = 0;
        for ($i = 0; $i < $weight; $i++) {
            $n = self::bumpHour('pr', $ip);
        }
        if (self::$cfg['local_scan_ban'] && $n >= (int)self::$cfg['scan_hits']) {
            self::localBan($ip, time() + 3600 * (int)self::$cfg['local_scan_hours']);
        }
        return $n;
    }

    public static function localBan($ip, $until)
    {
        $f = self::$cfg['data_dir'] . '/local.php';
        $h = @fopen($f . '.lock', 'c');
        if (!$h) {
            return;
        }
        flock($h, LOCK_EX);
        $cur = self::readPhp($f);
        $cur = is_array($cur) ? $cur : array();
        $now = time();
        foreach ($cur as $k => $u) {
            if ((int)$u <= $now) {
                unset($cur[$k]);
            }
        }
        $cur[$ip] = $until;
        self::writePhp($f, $cur);
        flock($h, LOCK_UN);
        fclose($h);
        self::$list = null;
    }

    public static function writePhp($file, array $data)
    {
        $tmp = $file . '.tmp' . getmypid();
        $body = '<?php return ' . var_export($data, true) . ";\n";
        if (@file_put_contents($tmp, $body, LOCK_EX) !== strlen($body)) {
            // диск полон или квота: оборванный файл на место рабочего не ставим
            @unlink($tmp);
            return false;
        }
        $ok = @rename($tmp, $file);
        if (!$ok) {
            @unlink($file);
            $ok = @rename($tmp, $file);
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($file, true);
        }
        return $ok;
    }

    // ------------------------------------------------------------------ метка JS

    public static function netKey($ip)
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return $ip;
        }
        return strlen($bin) === 4 ? bin2hex(substr($bin, 0, 3)) : bin2hex(substr($bin, 0, 6));
    }

    public static function token($ip, $day)
    {
        return substr(hash_hmac('sha256', self::netKey($ip) . '|' . $day, (string)self::$cfg['secret']), 0, 16);
    }

    public static function encode($tok)
    {
        $out = '';
        for ($i = strlen($tok) - 1; $i >= 0; $i--) {
            $out .= dechex((hexdec($tok[$i]) + 7) % 16);
        }
        return $out;
    }

    public static function checkMark($cookie, $ip, $now)
    {
        if (!preg_match('~^[0-9a-f]{16}$~', $cookie)) {
            return false;
        }
        $day = intdiv($now, 86400);
        for ($k = 0; $k < 7; $k++) {
            if (hash_equals(self::token($ip, $day - $k), $cookie)) {
                return true;
            }
        }
        return false;
    }

    // Метка из другой сети (с 0.6.1, только наблюдение). Метка — подпись сети /24 и дня, браузер, сменивший сеть,
    // приносит метку прежней сети. Если ту же метку у того же имени браузера не больше hop_window секунд назад видели
    // верной в другой сети, — отметка @hop: один браузер ходит через сменяющиеся адреса (пул прокси: адрес меняется
    // каждые 1–2 страницы). У людей так бывает при смене Wi-Fi и мобильной сети, поэтому это не отказ: сервер защиты
    // считает такие отметки, решение — после наблюдения. Запись — data/hop/<ключ>: «сеть|время», живёт час.
    public static function hopCheck($cookie, $valid, $ip, $ua, $now)
    {
        if (!preg_match('~^[0-9a-f]{16}$~', (string)$cookie)) {
            return false;
        }
        $dir = self::$cfg['data_dir'] . '/hop';
        $f = $dir . '/' . substr(sha1($cookie . '|' . $ua), 0, 20);
        $net = self::netKey($ip);
        if ($valid) {
            if (!is_file($f) && self::isFull()) {
                return false;
            }
            if (!is_dir($dir)) {
                @mkdir($dir, 0750, true);
            }
            @file_put_contents($f, $net . '|' . (int)$now, LOCK_EX);
            return false;
        }
        $v = @file_get_contents($f);
        if (!is_string($v) || strpos($v, '|') === false) {
            return false;
        }
        list($wasNet, $t) = explode('|', $v, 2);
        $age = (int)$now - (int)$t;
        return $wasNet !== $net && $age >= 0 && $age <= (int)self::$cfg['hop_window'];
    }

    // В страницы сайта — одинаковая для всех строка (её можно кэшировать): метку скрипт берёт отдельным запросом
    // /?abg=t (без кэша). data-r="1" — у этого запроса метки не было, взять заново. На странице проверки браузера
    // (она не кэшируется) метка вписана сразу: data-v.
    public static function markSnippet($ip, $inline)
    {
        $src = htmlspecialchars((string)self::$cfg['mark_url'], ENT_QUOTES, 'UTF-8');
        if ($inline) {
            $v = self::encode(self::token($ip, intdiv(time(), 86400)));
            return '<i id="abm" data-v="' . $v . '" hidden></i><script src="' . $src . '"></script>';
        }
        return '<i id="abm" data-r="' . (self::$hasMark ? '0' : '1') . '" hidden></i><script src="' . $src . '" async></script>';
    }

    public static function serveToken()
    {
        while (ob_get_level() > 0) {
            @ob_end_clean();
        }
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store, private');
        header('X-Robots-Tag: noindex');
        echo '{"v":"' . self::encode(self::token(self::$ip, intdiv(time(), 86400))) . '"}';
        exit;
    }

    public static function insertMark($html, array $headers, $code)
    {
        if ($html === '' || $code !== 200) {
            return $html;
        }
        if (substr($html, 0, 2) === "\x1f\x8b") {
            return $html;
        }
        foreach ($headers as $hd) {
            $l = strtolower($hd);
            if (strpos($l, 'content-type:') === 0 && strpos($l, 'text/html') === false) {
                return $html;
            }
            if (strpos($l, 'content-encoding:') === 0) {
                return $html;
            }
        }
        $pos = strripos($html, '</body>');
        if ($pos === false) {
            return $html;
        }
        return substr($html, 0, $pos) . self::markSnippet(self::$ip, false) . substr($html, $pos);
    }

    // Вывод может уходить кусками (flush() темы, implicit_flush): скрипт вставляется один раз — в тот кусок,
    // где первым встретился </body>. Сжатый вывод (gzip внутри PHP) не трогаем.
    public static function obInsert($buf, $phase)
    {
        if (self::$obDone || self::$broken || $buf === '') {
            return $buf;
        }
        if (substr($buf, 0, 2) === "\x1f\x8b") {
            self::$obDone = true;
            return $buf;
        }
        try {
            if (self::$fault !== null) {
                call_user_func(self::$fault, 'mark');
            }
            $code = http_response_code();
            $out = self::insertMark($buf, headers_list(), $code === false ? 200 : (int)$code);
        } catch (\Throwable $e) {
            self::failed('mark', $e);
            return $buf;
        }
        if ($out !== $buf) {
            self::$obDone = true;
        }
        return $out;
    }

    public static function serveMarkJs()
    {
        while (ob_get_level() > 0) {
            @ob_end_clean();
        }
        header('Content-Type: application/javascript; charset=utf-8');
        header('Cache-Control: public, max-age=86400');
        $f = __DIR__ . '/mark.js';
        echo is_file($f) ? file_get_contents($f) : '';
        exit;
    }

    public static function serveChallenge()
    {
        while (ob_get_level() > 0) {
            @ob_end_clean();
        }
        if (!headers_sent()) {
            http_response_code(429);
            header('Content-Type: text/html; charset=utf-8');
            header('Cache-Control: no-store');
            header('X-Robots-Tag: noindex');
            header('Retry-After: 1');
        }
        echo self::challengePage(self::$ip);
        exit;
    }

    // Страница проверки браузера: метка вписана сразу (mark.js ставит cookie), затем страница открывается заново.
    // Не открылась за три попытки в течение минуты или cookie не сохранилась — подсказка и контакт (с 0.6.0).
    public static function challengePage($ip)
    {
        $ipH = htmlspecialchars($ip, ENT_QUOTES, 'UTF-8');
        return '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,'
            . 'initial-scale=1"><meta name="robots" content="noindex"><title>Проверка браузера</title></head>'
            . '<body style="margin:0;background:#f5f6f8;color:#222;font:16px/1.55 Arial,Helvetica,sans-serif">'
            . '<div style="max-width:560px;margin:48px auto;padding:28px 24px;background:#fff;border-radius:10px">'
            . '<p id="abw">Проверяем браузер, страница сейчас откроется…</p>'
            . '<div id="abf" hidden><p>Страница не открылась сама. Разрешите этому сайту сохранять cookie и обновите страницу.</p>'
            . '<p>Если не помогло, ' . self::contactHow() . ' и укажите ваш адрес: <b>' . $ipH . '</b>.</p></div>'
            . '<noscript><p>Включите JavaScript, чтобы открыть сайт.</p></noscript></div>'
            . self::markSnippet($ip, true)
            . '<script>(function(){function f(){var a=document.getElementById("abw"),b=document.getElementById("abf");'
            . 'if(a)a.hidden=true;if(b)b.hidden=false;}var n=0,t=Date.now();try{var v=(sessionStorage.getItem("abr")||"").split("|");'
            . 'if(v.length===2&&t-(+v[1])<60000)n=+v[0];if(n>2){f();return;}sessionStorage.setItem("abr",(n+1)+"|"+t);}catch(e){}'
            . 'if(document.cookie.indexOf("abm=")>=0){location.reload();}else{f();}})();</script></body></html>';
    }

    // ------------------------------------------------------------------ журнал и синхронизация

    public static function shutdown()
    {
        try {
            if (self::$fault !== null) {
                call_user_func(self::$fault, 'shutdown');
            }
            self::writeLog();
            self::maybeSync(false);
        } catch (\Throwable $e) {
            self::failed('shutdown', $e);
        }
    }

    public static function isFull()
    {
        if (self::$full === null) {
            self::$full = is_file(self::$cfg['data_dir'] . '/full');
        }
        return self::$full;
    }

    // Раз в минуту: сколько записей «на адрес» лежит в data. Больше max_files — флажок data/full, новые не заводятся,
    // пока старые не уйдут по сроку (счётчики и метки — час, проверка роботов — неделя).
    public static function fileGuard()
    {
        $d = self::$cfg['data_dir'];
        $n = 0;
        foreach (array($d . '/hop', $d . '/cnt/' . date('YmdH'), $d . '/dns') as $p) {
            if (is_dir($p)) {
                $n += max(0, count((array)@scandir($p)) - 2);
            }
        }
        self::$files = $n;
        $full = $n > max(100, (int)self::$cfg['max_files']);
        if ($full && !is_file($d . '/full')) {
            @file_put_contents($d . '/full', (string)time());
        } elseif (!$full && is_file($d . '/full')) {
            @unlink($d . '/full');
        }
        self::$full = $full;
        return $n;
    }

    public static function clean($s, $max)
    {
        return substr(str_replace(array("\t", "\r", "\n"), ' ', (string)$s), 0, $max);
    }

    public static function writeLog()
    {
        if (self::$logged) {
            return;
        }
        self::$logged = true;
        $code = http_response_code();
        $uri = self::$kind === 'static' ? self::path(self::$uri) : self::$uri;
        if (strpos($uri, 'abg=s') !== false) {
            $uri = preg_replace('~([?&]k=)[^&]*~', '$1*', $uri);
        }
        $ref = isset($_SERVER['HTTP_REFERER']) ? (string)$_SERVER['HTTP_REFERER'] : '';
        // 11-я колонка: что сработало — «!причина» закрыло запрос, без «!» — только отметка (watch); 12-я — язык браузера (с 0.3.0);
        // 13-я — Sec-CH-UA (с 0.5.0): 1 — есть, 0 — нет (запрос по https), «-» — не https, не применимо
        $tags = array_keys(self::$tags);
        if (self::$why !== '') {
            $tags[] = '!' . self::$why;
        }
        $line = implode("\t", array(
            time(), self::$ip, self::$method, self::$kind, self::clean($uri, 400), $code === false ? 200 : (int)$code,
            self::$hasMark ? 1 : 0, self::$exempt ? 1 : 0, self::clean(self::$ua, 300), self::clean($ref, 200),
            self::clean(implode(',', $tags), 300), self::clean(self::$al, 80),
            self::$ch !== '' ? '1' : (self::$https ? '0' : '-'),
        )) . "\n";
        $dir = self::$cfg['data_dir'] . '/log';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        @file_put_contents($dir . '/' . date('Y-m-d') . '.log', $line, FILE_APPEND | LOCK_EX);
    }

    public static function maybeSync($force)
    {
        $dir = self::$cfg['data_dir'];
        $h = @fopen($dir . '/sync.lock', 'c+');
        if (!$h) {
            return false;
        }
        if (!flock($h, LOCK_EX | LOCK_NB)) {
            fclose($h);
            return false;
        }
        $last = (int)stream_get_contents($h);
        $now = time();
        if (!$force && $now - $last < (int)self::$cfg['sync_interval']) {
            flock($h, LOCK_UN);
            fclose($h);
            return false;
        }
        ftruncate($h, 0);
        rewind($h);
        fwrite($h, (string)$now);
        fflush($h);
        if (!$force && function_exists('fastcgi_finish_request')) {
            @fastcgi_finish_request();
        } elseif (!$force && function_exists('litespeed_finish_request')) {
            @litespeed_finish_request();
        }
        // с 0.6.2: там, где PHP не умеет отдать страницу до обмена (Apache mod_php, CGI), посетитель ждёт обмен —
        // поэтому ответ сервера защиты ждём не дольше 2 с, а новую версию на GitHub здесь не проверяем
        // (она проверяется при открытии страницы состояния и командой php sync.php)
        $bg = $force || self::canFinish();
        $t0 = self::$cfg['hub_timeout'];
        if (!$bg) {
            self::$cfg['hub_timeout'] = min(2, max(1, (int)$t0));
        }
        $res = false;
        try {
            self::cleanup($now);
            self::fileGuard();
            if (self::$cfg['hub_url'] !== '') {
                $res = self::sync($now);
            }
            if ($bg) {
                self::checkUpdate($now, false);
            }
        } catch (\Throwable $e) {
            try {
                self::state(array('error' => 'sync: ' . substr($e->getMessage(), 0, 200)));
            } catch (\Throwable $x) {
            }
        }
        self::$cfg['hub_timeout'] = $t0;
        flock($h, LOCK_UN);
        fclose($h);
        return $res;
    }

    public static function cleanup($now)
    {
        $f = self::$cfg['data_dir'] . '/cleanup.txt';
        if ((int)@file_get_contents($f) > $now - 3600) {
            return;
        }
        @file_put_contents($f, (string)$now);
        $keep = (int)self::$cfg['log_days'] * 86400;
        foreach ((array)glob(self::$cfg['data_dir'] . '/log/*.log') as $p) {
            if (@filemtime($p) < $now - $keep) {
                @unlink($p);
            }
        }
        foreach ((array)glob(self::$cfg['data_dir'] . '/hop/*') as $p) {
            if (@filemtime($p) < $now - 3600) {
                @unlink($p);
            }
        }
        foreach ((array)glob(self::$cfg['data_dir'] . '/dns/*') as $p) {
            if (@filemtime($p) < $now - 7 * 86400) {
                @unlink($p);
            }
        }
        foreach (array('fail.txt', 'fail-read.txt') as $n) {
            $p = self::$cfg['data_dir'] . '/' . $n;
            if (is_file($p) && @filemtime($p) < $now - 3600) {
                @unlink($p);
            }
        }
        $p = self::$cfg['data_dir'] . '/fail.log';
        if (is_file($p) && (@filesize($p) > 262144 || @filemtime($p) < $now - $keep)) {
            @unlink($p);
        }
        $cur = date('YmdH', $now);
        $prev = date('YmdH', $now - 3600);
        foreach ((array)glob(self::$cfg['data_dir'] . '/cnt/*', GLOB_ONLYDIR) as $d) {
            $b = basename($d);
            if ($b !== $cur && $b !== $prev) {
                foreach ((array)glob($d . '/*') as $x) {
                    @unlink($x);
                }
                @rmdir($d);
            }
        }
    }

    public static function readRecent($now, $window)
    {
        $out = array();
        $files = array(date('Y-m-d', $now - $window), date('Y-m-d', $now));
        $files = array_unique($files);
        foreach ($files as $d) {
            $p = self::$cfg['data_dir'] . '/log/' . $d . '.log';
            if (!is_file($p)) {
                continue;
            }
            $size = filesize($p);
            $fh = @fopen($p, 'rb');
            if (!$fh) {
                continue;
            }
            $start = max(0, $size - 8 * 1048576);
            fseek($fh, $start);
            if ($start > 0) {
                fgets($fh);
            }
            while (($l = fgets($fh)) !== false) {
                $c = explode("\t", rtrim($l, "\n"));
                if (count($c) < 10 || (int)$c[0] < $now - $window) {
                    continue;
                }
                $out[] = $c;
            }
            fclose($fh);
        }
        return $out;
    }

    public static function aggregate($now)
    {
        $rows = self::readRecent($now, 3600);
        $ips = array();
        $w = array();
        $total = 0;
        $pages = 0;
        $pagesMark = 0;
        $u = array();
        foreach ($rows as $c) {
            list($ts, $ip, $meth, $kind, $uri, $code, $mark, $exempt, $ua, $ref) = $c;
            $total++;
            $isPage = in_array($kind, array('page', 'catalog', 'product', 'search'), true);
            // доля страниц с меткой — только по обычным посетителям: роботы поисковиков и белый список скрипт
            // не выполняют, на маленьком сайте они занижали бы долю почти до нуля (с 0.2.1)
            if ((int)$exempt || self::isAllowed($ip)) {
                continue;
            }
            // с 0.5.0: сводка по именам браузеров — пул «по 1–30 страниц с адреса» до порога подозрительных не доходит
            if ($isPage || $kind === 'static' || $kind === 'js') {
                $uk = substr($ua, 0, 160);
                if (!isset($u[$uk]) && count($u) < 3000) {
                    $u[$uk] = array('ips' => array(), 'pages' => 0, 'noref' => 0, 'cat_noref' => 0, 'nomark' => 0, 'refused' => 0);
                }
                if (isset($u[$uk]) && (isset($u[$uk]['ips'][$ip]) || count($u[$uk]['ips']) < 5000)) {
                    $x =& $u[$uk];
                    if (!isset($x['ips'][$ip])) {
                        $x['ips'][$ip] = array(0, 0, 0, 0, 0);   // страниц, метка, картинки, без ru, без Sec-CH-UA
                    }
                    $v =& $x['ips'][$ip];
                    if ($isPage) {
                        $v[0]++;
                        $x['pages']++;
                        if ($ref === '') {
                            $x['noref']++;
                            if ($kind !== 'page') {
                                $x['cat_noref']++;
                            }
                        }
                        if (!(int)$mark) {
                            $x['nomark']++;
                        }
                        if (in_array((int)$code, array(403, 429), true)) {
                            $x['refused']++;
                        }
                        if (isset($c[11])) {
                            // без ru — адрес, у которого ни на одной странице русского языка не было (2 — был)
                            $v[3] = self::langHas($c[11], 'ru') ? 2 : ($v[3] === 2 ? 2 : 1);
                        }
                        if (isset($c[12]) && $c[12] === '0' && self::chromeLike($ua)) {
                            $v[4] = 1;
                        }
                    }
                    if ((int)$mark) {
                        $v[1] = 1;
                    }
                    if ($kind === 'static') {
                        $v[2] = 1;
                    }
                    unset($v, $x);
                }
            }
            if ($isPage) {
                $pages++;
                $pagesMark += (int)$mark;
            }
            if (!isset($ips[$ip])) {
                $ips[$ip] = array('ip' => $ip, 'first' => (int)$ts, 'last' => (int)$ts, 'req' => 0, 'pages' => 0,
                    'pages_nomark' => 0, 'catalog' => 0, 'product' => 0, 'search' => 0, 'static' => 0, 'js' => 0,
                    'probe' => 0, 'sqli' => 0, 'head' => 0, 'post' => 0, 'refused' => 0, 'mark' => 0,
                    'se_ref' => 0, 'uas' => array(), 'samples' => array());
            }
            $a =& $ips[$ip];
            $a['last'] = (int)$ts;
            $a['req']++;
            if (isset($a[$kind]) && is_int($a[$kind])) {
                $a[$kind]++;
            }
            if ($isPage) {
                $a['pages']++;
                if (!(int)$mark) {
                    $a['pages_nomark']++;
                }
            }
            if ((int)$mark) {
                $a['mark'] = 1;
            }
            if ($meth === 'HEAD') {
                $a['head']++;
            } elseif ($meth === 'POST') {
                $a['post']++;
            }
            if (in_array((int)$code, array(403, 429), true)) {
                $a['refused']++;
            }
            if ($ref !== '' && self::rx('^https?://(?:www\.)?(?:yandex\.[a-z.]+|ya\.ru|google\.[a-z.]+|bing\.com|go\.mail\.ru|duckduckgo\.com)(?:/|$)', $ref)) {
                $a['se_ref'] = 1;
            }
            if (count($a['uas']) < 3 && !in_array($ua, $a['uas'], true)) {
                $a['uas'][] = $ua;
            }
            if (($kind === 'probe' || $kind === 'sqli') && count($a['samples']) < 5) {
                $a['samples'][] = substr($uri, 0, 200);
            }
            unset($a);
            if (isset($c[10]) && $c[10] !== '') {
                foreach (explode(',', $c[10]) as $t) {
                    if ($t === '') {
                        continue;
                    }
                    $blocked = $t[0] === '!';
                    $id = $blocked ? substr($t, 1) : $t;
                    if (!isset($w[$id])) {
                        if (count($w) >= 100) {
                            continue;
                        }
                        $w[$id] = array('hits' => 0, 'blocked' => 0, 'ips' => array(), 'samples' => array());
                    }
                    $w[$id]['hits']++;
                    if ($blocked) {
                        $w[$id]['blocked']++;
                    }
                    if (!isset($w[$id]['ips'][$ip]) && count($w[$id]['samples']) < 5) {
                        $w[$id]['samples'][] = array($ip, substr($ua, 0, 160), substr($ref, 0, 120), substr($uri, 0, 120),
                            isset($c[11]) ? substr((string)$c[11], 0, 60) : '');
                    }
                    $w[$id]['ips'][$ip] = 1;
                }
            }
        }
        $sus = array();
        foreach ($ips as $a) {
            if ($a['probe'] + $a['sqli'] > 0 || $a['pages_nomark'] >= (int)self::$cfg['suspect_pages']
                || $a['req'] >= (int)self::$cfg['rate_hour'] || $a['head'] >= (int)self::$cfg['head_hits']) {
                $sus[] = $a;
            }
        }
        // по каждой связке и группе: у скольких адресов есть метка (скрипт выполнился) и картинки — признаки человека
        $watch = array();
        foreach ($w as $id => $x) {
            $mk = 0;
            $st = 0;
            foreach ($x['ips'] as $wip => $_) {
                if (!empty($ips[$wip]['mark'])) {
                    $mk++;
                }
                if (!empty($ips[$wip]['static'])) {
                    $st++;
                }
            }
            $watch[$id] = array('hits' => $x['hits'], 'blocked' => $x['blocked'], 'ips' => count($x['ips']),
                'mark_ips' => $mk, 'static_ips' => $st, 'samples' => $x['samples']);
        }
        return array('suspects' => $sus, 'watch' => $watch, 'uas' => self::uaSummary($u),
            'stats' => array('req_hour' => $total, 'ips_hour' => count($ips),
            'pages_hour' => $pages, 'mark_share' => $pages ? round($pagesMark / $pages, 3) : null));
    }

    // Сводка по именам браузеров за час (с 0.5.0): до 30 имён с наибольшим числом адресов (от двух). По каждому — адресов,
    // страниц, страниц без Referer (всего и на каталоге, карточках, поиске), без метки, отказов; адресов с меткой,
    // с картинками, без русского языка, «Chrome без Sec-CH-UA», «разовых» (1–30 страниц), больше всего страниц с одного
    // адреса и до пяти адресов для примера. Так сервер защиты видит пул, где с каждого адреса — всего несколько страниц.
    public static function uaSummary(array $u)
    {
        $out = array();
        foreach ($u as $name => $x) {
            $n = count($x['ips']);
            if ($n < 2 || $x['pages'] === 0) {
                continue;
            }
            $once = $mk = $st = $nl = $nc = $maxp = 0;
            $smp = array();
            foreach ($x['ips'] as $ip => $v) {
                if ($v[0] >= 1 && $v[0] <= 30) {
                    $once++;
                }
                $mk += $v[1];
                $st += $v[2];
                $nl += $v[3] === 1 ? 1 : 0;
                $nc += $v[4];
                $maxp = max($maxp, $v[0]);
                if ($v[0] > 0 && count($smp) < 5) {
                    $smp[] = (string)$ip;
                }
            }
            // адреса для примера — только у имени, похожего на пул (от 5 разовых адресов, большинство страниц без Referer
            // или без метки): адреса обычных посетителей в хаб не уходят
            if ($once < 5 || ($x['noref'] * 2 < $x['pages'] && $x['nomark'] * 5 < $x['pages'] * 4)) {
                $smp = array();
            }
            $out[] = array('ua' => (string)$name, 'ips' => $n, 'pages' => $x['pages'], 'noref' => $x['noref'],
                'cat_noref' => $x['cat_noref'], 'nomark' => $x['nomark'], 'refused' => $x['refused'], 'once_ips' => $once,
                'mark_ips' => $mk, 'static_ips' => $st, 'nolang_ips' => $nl, 'noch_ips' => $nc, 'max_ip_pages' => $maxp,
                'samples' => $smp);
        }
        usort($out, function ($a, $b) {
            return $b['ips'] === $a['ips'] ? $b['pages'] - $a['pages'] : $b['ips'] - $a['ips'];
        });
        return array_slice($out, 0, 30);
    }

    public static function state(array $set = array())
    {
        $f = self::$cfg['data_dir'] . '/state.php';
        $s = self::readPhp($f);
        $s = is_array($s) ? $s : array();
        if ($set) {
            $s = array_merge($s, $set);
            self::writePhp($f, $s);
        }
        return $s;
    }

    public static function post($url, $body)
    {
        $t = max(1, (int)self::$cfg['hub_timeout']);
        $hdr = array('Content-Type: application/json', 'Authorization: Bearer ' . self::$cfg['site_token']);
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, array(CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => $hdr,
                CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => $t, CURLOPT_CONNECTTIMEOUT => $t));
            $out = curl_exec($ch);
            $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $err = curl_error($ch);
            curl_close($ch);
            if ($out === false || $code !== 200) {
                self::$postError = $out === false ? 'curl: ' . $err : 'HTTP ' . $code;
                return null;
            }
            return $out;
        }
        $ctx = stream_context_create(array('http' => array('method' => 'POST', 'header' => implode("\r\n", $hdr),
            'content' => $body, 'timeout' => $t, 'ignore_errors' => true)));
        $out = @file_get_contents($url, false, $ctx);
        if ($out === false || !isset($http_response_header[0]) || strpos($http_response_header[0], ' 200') === false) {
            $e = error_get_last();
            self::$postError = isset($http_response_header[0]) ? $http_response_header[0]
                : ('нет ответа' . ($e && isset($e['message']) ? ': ' . $e['message'] : ''));
            return null;
        }
        return $out;
    }

    public static function sync($now)
    {
        $agg = self::aggregate($now);
        $st = self::state();
        $m = self::mine();
        $fi = self::failInfo($now);
        $agg['stats']['sapi'] = PHP_SAPI;
        $agg['stats']['bg'] = self::canFinish() ? 1 : 0;
        $agg['stats']['files'] = self::$files === null ? self::fileGuard() : self::$files;
        $agg['stats']['fails'] = $fi['n'];
        if ($fi['n']) {
            $st['error'] = 'gate: ' . substr($fi['last'], 0, 300) . ' (за час: ' . $fi['n'] . ')';
        }
        $body = json_encode(array(
            'gate' => self::VERSION, 'php' => PHP_VERSION, 'engine' => self::$cfg['engine'],
            'list_ver' => isset($st['ver']) ? $st['ver'] : '', 'list_issued' => isset($st['issued']) ? $st['issued'] : 0,
            'stats' => $agg['stats'], 'suspects' => $agg['suspects'], 'watch' => (object)$agg['watch'], 'uas' => $agg['uas'],
            'shared' => self::sharedModes(), 'mine' => array('rules' => count($m['items']), 'errors' => count($m['errors'])),
            'offers' => $m['offer'] ? array_slice($m['items'], 0, 500) : array(),
            'server_ips' => array_values((array)self::$cfg['server_ips']),
            'error' => isset($st['error']) ? $st['error'] : '', 'time' => $now,
            'update' => self::updateInfo(),
        ));
        $out = self::post(rtrim(self::$cfg['hub_url'], '/') . '/v1/checkin', $body);
        if ($out === null) {
            self::state(array('hub_fail' => $now, 'error' => 'hub: ' . substr(self::$postError, 0, 200)));
            return false;
        }
        $r = self::acceptList($out, $now);
        return $r;
    }

    public static function verify($payload, $sigB64)
    {
        if (!function_exists('openssl_verify') || self::$cfg['hub_public_key'] === '') {
            return false;
        }
        $sig = base64_decode((string)$sigB64, true);
        if ($sig === false) {
            return false;
        }
        return openssl_verify($payload, $sig, self::$cfg['hub_public_key'], OPENSSL_ALGO_SHA256) === 1;
    }

    public static function acceptList($raw, $now)
    {
        $env = json_decode($raw, true);
        if (!is_array($env) || !isset($env['payload'], $env['sig'])) {
            self::state(array('error' => 'hub: bad envelope'));
            return false;
        }
        $payload = base64_decode((string)$env['payload'], true);
        if ($payload === false || !self::verify($payload, $env['sig'])) {
            self::state(array('error' => 'hub: bad signature'));
            return false;
        }
        $p = json_decode($payload, true);
        $st = self::state();
        if (!is_array($p) || !isset($p['site'], $p['issued'], $p['ver'])) {
            self::state(array('error' => 'hub: bad payload'));
            return false;
        }
        if (isset($st['site']) && $st['site'] !== '' && $st['site'] !== $p['site']) {
            self::state(array('error' => 'hub: list for another site'));
            return false;
        }
        if ((int)$p['issued'] < (isset($st['issued']) ? (int)$st['issued'] : 0) || (int)$p['issued'] < $now - 86400) {
            self::state(array('error' => 'hub: stale list'));
            return false;
        }
        if (!empty($p['unchanged'])) {
            self::state(array('site' => $p['site'], 'issued' => (int)$p['issued'], 'hub_ok' => $now, 'error' => ''));
            return true;
        }
        $list = isset($p['list']) && is_array($p['list']) ? $p['list'] : array();
        $clean = self::sanitizeList($list, self::lists());
        if ($clean === null) {
            self::state(array('error' => 'hub: too many new bans, list rejected'));
            return false;
        }
        self::writePhp(self::$cfg['data_dir'] . '/list.php', $clean);
        if (isset($p['settings']) && is_array($p['settings'])) {
            self::writePhp(self::$cfg['data_dir'] . '/settings.php', self::cleanSettings($p['settings']));
        }
        if (isset($p['offers']) && is_array($p['offers'])) {
            $offs = array();
            foreach ($p['offers'] as $o) {
                if (is_array($o) && count($o) >= 3) {
                    $offs[] = array(substr((string)$o[0], 0, 10), substr((string)$o[1], 0, 600), substr((string)$o[2], 0, 12),
                        isset($o[3]) ? substr((string)$o[3], 0, 200) : '');
                }
                if (count($offs) >= 300) {
                    break;
                }
            }
            self::writePhp(self::$cfg['data_dir'] . '/offers.php', $offs);
        }
        self::$list = null;
        self::state(array('site' => $p['site'], 'issued' => (int)$p['issued'], 'ver' => (string)$p['ver'],
            'hub_ok' => $now, 'error' => '', 'bans' => count($clean['ips']) + count($clean['nets']),
            'rules' => count($clean['rules'])));
        return true;
    }

    public static function browserSamples()
    {
        return array(
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Linux; Android 14; SM-A556B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36',
            'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36',
            'Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 YaBrowser/25.10.0.0 Safari/537.36',
        );
    }

    // Предохранители: сеть не шире /16 (IPv6 /48), никогда — свой сервер, белый список, поисковики;
    // имя браузера, под которое попадает обычный браузер, — отбрасывается; слишком много новых банов — весь список отклоняется.
    public static function sanitizeList(array $list, array $cur)
    {
        $protect = array();
        foreach (array((array)self::$cfg['server_ips'], (array)self::$cfg['allow'], self::seNets()) as $grp) {
            foreach ($grp as $k => $v) {
                $protect[] = is_string($k) ? $k : (string)$v;
            }
        }
        $ips = array();
        foreach ((isset($list['ips']) && is_array($list['ips'])) ? $list['ips'] : array() as $ip => $kind) {
            $ip = (string)$ip;
            if (!filter_var($ip, FILTER_VALIDATE_IP) || self::inList($ip, $protect)) {
                continue;
            }
            $ips[inet_ntop(inet_pton($ip))] = (int)$kind === 2 ? 2 : 1;
        }
        $nets = array();
        foreach ((isset($list['nets']) && is_array($list['nets'])) ? $list['nets'] : array() as $n) {
            $cidr = is_array($n) ? (string)$n[0] : (string)$n;
            $kind = (is_array($n) && isset($n[1]) && (int)$n[1] === 2) ? 2 : 1;
            $c = self::cidr($cidr);
            if ($c === null || $c[1] < (strlen($c[0]) === 4 ? 16 : 48)) {
                continue;
            }
            $hit = false;
            foreach ($protect as $pr) {
                $pc = self::cidr($pr);
                if ($pc !== null && strlen($pc[0]) === strlen($c[0])
                    && (self::inNet($pc[0], $c) || self::inNet($c[0], $pc))) {
                    $hit = true;
                    break;
                }
            }
            if (!$hit) {
                $nets[] = (is_array($n) && isset($n[2]) && $n[2] === 'bans') ? array($cidr, $kind, 'bans') : array($cidr, $kind);
            }
        }
        $uaEx = array();
        $uaRe = array();
        $samples = self::browserSamples();
        foreach ((isset($list['ua_exact']) && is_array($list['ua_exact'])) ? $list['ua_exact'] : array() as $u) {
            if (is_string($u) && strlen($u) >= 8 && !in_array($u, $samples, true)) {
                $uaEx[] = $u;
            }
        }
        foreach ((isset($list['ua_regex']) && is_array($list['ua_regex'])) ? $list['ua_regex'] : array() as $re) {
            if (!is_string($re) || strlen($re) < 6 || @preg_match('~' . str_replace('~', '\~', $re) . '~i', '') === false) {
                continue;
            }
            $bad = false;
            foreach ($samples as $s) {
                if (self::rx($re, $s)) {
                    $bad = true;
                    break;
                }
            }
            if (!$bad) {
                $uaRe[] = $re;
            }
        }
        $new = 0;
        foreach ($ips as $ip => $k) {
            if (!isset($cur['ips'][$ip])) {
                $new++;
            }
        }
        $curNets = array();
        foreach ($cur['nets'] as $n) {
            $curNets[is_array($n) ? $n[0] : $n] = 1;
        }
        foreach ($nets as $n) {
            if (!isset($curNets[$n[0]])) {
                $new++;
            }
        }
        // стоп-кран — на прибавку к уже принятому списку; первый список после установки принимается целиком
        if ($new > (int)self::$cfg['max_new_bans'] && count($cur['ips']) + count($cur['nets']) > 0) {
            return null;
        }
        $grp = array();
        foreach ((isset($list['ua_grp']) && is_array($list['ua_grp'])) ? $list['ua_grp'] : array() as $k => $g) {
            if ($g === 'seo') {
                $grp[(string)$k] = 'seo';
            }
        }
        // связки: та же проверка, что у своих правил; режим из хаба — не строже, чем выбрал сайт (shared → patterns)
        $rules = array();
        foreach ((isset($list['rules']) && is_array($list['rules'])) ? $list['rules'] : array() as $r) {
            if (!is_array($r) || !isset($r['id']) || !preg_match('~^[a-z0-9][a-z0-9_.-]{1,40}$~', (string)$r['id'])) {
                continue;
            }
            $err = '';
            $c = self::cleanRule($r, $err);
            if ($c === null) {
                continue;
            }
            $c['id'] = (string)$r['id'];
            $c['mode'] = (isset($r['mode']) && $r['mode'] === 'on') ? 'on' : 'watch';
            $rules[] = $c;
            if (count($rules) >= 200) {
                break;
            }
        }
        return array('ips' => $ips, 'nets' => $nets, 'ua_exact' => $uaEx, 'ua_regex' => $uaRe, 'ua_grp' => $grp,
            'rules' => $rules);
    }

    public static function cleanSettings(array $s)
    {
        $out = array();
        foreach (array('challenge', 'mark', 'pattern_challenge', 'hop') as $k) {
            if (isset($s[$k])) {
                $out[$k] = (bool)$s[$k];
            }
        }
        foreach (array('challenge_pages' => array(5, 10000), 'suspect_pages' => array(5, 100000),
                     'rate_hour' => array(50, 1000000), 'head_hits' => array(5, 100000)) as $k => $r) {
            if (isset($s[$k]) && is_numeric($s[$k])) {
                $out[$k] = max($r[0], min($r[1], (int)$s[$k]));
            }
        }
        if (isset($s['paths']) && is_array($s['paths'])) {
            $p = array();
            foreach (array('product', 'catalog', 'search', 'js', 'own') as $k) {
                if (isset($s['paths'][$k]) && is_string($s['paths'][$k]) && strlen($s['paths'][$k]) < 500
                    && @preg_match('~' . str_replace('~', '\~', $s['paths'][$k]) . '~i', '') !== false) {
                    $p[$k] = $s['paths'][$k];
                }
            }
            if ($p) {
                $out['paths'] = $p;
            }
        }
        return $out;
    }

    // ------------------------------------------------------------------ страница состояния: /?abg=s&k=КЛЮЧ

    // ------------------------------------------------------------------ обновление (с 0.4.0)

    const UPDATE_FILES = 'gate.php,mark.js,sync.php,data.htaccess';

    public static function updateFiles()
    {
        return explode(',', self::UPDATE_FILES);
    }

    public static function gateDir()
    {
        return self::$gateDir !== null ? (string)self::$gateDir : __DIR__;
    }

    public static function updateFile()
    {
        return self::$cfg['data_dir'] . '/update.php';
    }

    // GET с GitHub: без переадресаций (адрес — только наш репозиторий), 15 с. → строка или null
    public static function fetch($url)
    {
        if (self::$fetcher !== null) {
            return call_user_func(self::$fetcher, $url);
        }
        $ua = 'AntiBot-gate/' . self::VERSION;
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15, CURLOPT_CONNECTTIMEOUT => 5,
                CURLOPT_FOLLOWLOCATION => false, CURLOPT_USERAGENT => $ua));
            $out = curl_exec($ch);
            $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);
            return ($out !== false && $code === 200) ? $out : null;
        }
        $ctx = stream_context_create(array('http' => array('timeout' => 15, 'header' => 'User-Agent: ' . $ua,
            'ignore_errors' => true, 'follow_location' => 0)));
        $out = @file_get_contents($url, false, $ctx);
        if ($out === false || !isset($http_response_header[0]) || strpos($http_response_header[0], ' 200') === false) {
            return null;
        }
        return $out;
    }

    public static function verifyRelease($payload, $sigB64)
    {
        if (!function_exists('openssl_verify')) {
            return false;
        }
        $sig = base64_decode(trim((string)$sigB64), true);
        if ($sig === false || $sig === '') {
            return false;
        }
        $pub = self::$releasePub !== null ? self::$releasePub : self::RELEASE_PUB;
        return openssl_verify((string)$payload, $sig, $pub, OPENSSL_ALGO_SHA256) === 1;
    }

    // Описание последнего релиза — gate/LATEST.json и подпись gate/LATEST.sig в ветке main. → массив или null ($err)
    public static function latestRelease(&$err)
    {
        $err = '';
        $base = rtrim((string)self::$cfg['update_repo'], '/') . '/main/gate/';
        $raw = self::fetch($base . 'LATEST.json');
        $sig = self::fetch($base . 'LATEST.sig');
        if ($raw === null || $sig === null) {
            $err = 'нет ответа ' . parse_url($base, PHP_URL_HOST);
            return null;
        }
        if (!self::verifyRelease($raw, $sig)) {
            $err = function_exists('openssl_verify') ? 'подпись описания релиза не сошлась' : 'нет openssl — проверить подпись нечем';
            return null;
        }
        $m = json_decode($raw, true);
        if (!is_array($m) || !isset($m['version'], $m['tag'], $m['files']) || !is_array($m['files'])
            || !preg_match('~^\d{1,3}\.\d{1,3}\.\d{1,3}$~', (string)$m['version'])
            || (string)$m['tag'] !== 'gate-v' . $m['version']) {
            $err = 'описание релиза неполное';
            return null;
        }
        $want = self::updateFiles();
        foreach ($m['files'] as $f => $sha) {
            if (!in_array((string)$f, $want, true) || !is_string($sha) || !preg_match('~^[0-9a-f]{64}$~', $sha)) {
                $err = 'в описании релиза лишний файл: ' . substr((string)$f, 0, 40);
                return null;
            }
        }
        foreach ($want as $f) {
            if (!isset($m['files'][$f])) {
                $err = 'в описании релиза нет файла ' . $f;
                return null;
            }
        }
        $m['notes'] = isset($m['notes']) ? substr((string)$m['notes'], 0, 2000) : '';
        $m['date'] = isset($m['date']) ? substr((string)$m['date'], 0, 20) : '';
        return $m;
    }

    // Раз в сутки (после связи с хабом): есть ли новая версия. Ничего не ставит.
    public static function checkUpdate($now, $force)
    {
        if (!$force && !self::$cfg['update_check']) {
            return;
        }
        $u = (array)self::readPhp(self::updateFile());
        if (!$force && isset($u['checked']) && $now - (int)$u['checked'] < 86400) {
            return;
        }
        $err = '';
        $m = self::latestRelease($err);
        $u['checked'] = $now;
        $u['error'] = $m ? '' : $err;
        if ($m) {
            $u['latest'] = $m['version'];
            $u['date'] = $m['date'];
            $u['notes'] = $m['notes'];
        }
        self::writePhp(self::updateFile(), $u);
    }

    // Для страницы состояния и сервера защиты: последняя известная версия, ошибка проверки, последняя установка
    public static function updateInfo()
    {
        $u = (array)self::readPhp(self::updateFile());
        $out = array();
        foreach (array('checked', 'latest', 'date', 'error', 'installed', 'from', 'install_error') as $k) {
            if (isset($u[$k])) {
                $out[$k] = is_int($u[$k]) ? $u[$k] : substr((string)$u[$k], 0, 200);
            }
        }
        $out['available'] = !empty($u['latest']) && version_compare((string)$u['latest'], self::VERSION, '>');
        return $out;
    }

    // Поставить новую версию: скачать файлы по метке релиза, сверить хэши с подписанным описанием, сохранить прежние
    // файлы в data/backup/<версия>/, заменить. Ошибка на любом шаге — ничего не меняется. → '' или текст ошибки
    public static function doUpdate($now)
    {
        $err = '';
        $m = self::latestRelease($err);
        if (!$m) {
            return self::updateResult($now, $err);
        }
        if (!version_compare($m['version'], self::VERSION, '>')) {
            return self::updateResult($now, 'стоит последняя версия ' . self::VERSION);
        }
        $dir = self::gateDir();
        $src = rtrim((string)self::$cfg['update_repo'], '/') . '/' . $m['tag'] . '/gate/';
        $new = array();
        foreach ($m['files'] as $f => $sha) {
            $raw = self::fetch($src . $f);
            if ($raw === null) {
                return self::updateResult($now, 'не скачался ' . $f);
            }
            if (!hash_equals($sha, hash('sha256', $raw))) {
                return self::updateResult($now, 'хэш не сошёлся: ' . $f);
            }
            $new[$f] = $raw;
        }
        foreach (array('gate.php', 'sync.php') as $f) {
            if (strncmp($new[$f], '<?php', 5) !== 0) {
                return self::updateResult($now, 'не PHP: ' . $f);
            }
        }
        foreach ($new as $f => $raw) {
            $p = $dir . '/' . $f;
            if (file_exists($p) ? !is_writable($p) : !is_writable($dir)) {
                return self::updateResult($now, 'нет прав на запись: ' . $f . ' — обновите вручную (README-gate.md, «Обновление»)');
            }
        }
        $bk = self::$cfg['data_dir'] . '/backup/' . self::VERSION;
        if (!is_dir($bk) && !@mkdir($bk, 0750, true)) {
            return self::updateResult($now, 'не создалась папка копии');
        }
        foreach ($new as $f => $raw) {
            if (is_file($dir . '/' . $f) && !@copy($dir . '/' . $f, $bk . '/' . $f)) {
                return self::updateResult($now, 'не сохранилась копия ' . $f);
            }
        }
        foreach ($new as $f => $raw) {
            if (@file_put_contents($dir . '/' . $f . '.new', $raw) !== strlen($raw)) {
                foreach ($new as $g => $x) {
                    @unlink($dir . '/' . $g . '.new');
                }
                return self::updateResult($now, 'не записался ' . $f);
            }
        }
        $done = array();
        foreach ($new as $f => $raw) {
            if (!@rename($dir . '/' . $f . '.new', $dir . '/' . $f)) {
                foreach ($done as $g) {
                    @copy($bk . '/' . $g, $dir . '/' . $g);
                }
                foreach ($new as $g => $x) {
                    @unlink($dir . '/' . $g . '.new');
                }
                return self::updateResult($now, 'не заменился ' . $f . ' — прежняя версия на месте');
            }
            $done[] = $f;
            if (function_exists('opcache_invalidate')) {
                @opcache_invalidate($dir . '/' . $f, true);
            }
        }
        $u = (array)self::readPhp(self::updateFile());
        $u['installed'] = $m['version'];
        $u['from'] = self::VERSION;
        $u['installed_at'] = $now;
        $u['install_error'] = '';
        self::writePhp(self::updateFile(), $u);
        return '';
    }

    private static function updateResult($now, $err)
    {
        $u = (array)self::readPhp(self::updateFile());
        $u['install_error'] = $err;
        $u['install_try'] = $now;
        self::writePhp(self::updateFile(), $u);
        return $err;
    }

    // Вернуть версию, которая стояла до обновления (data/backup/<версия>/). → '' или текст ошибки
    public static function rollback()
    {
        $u = (array)self::readPhp(self::updateFile());
        $from = isset($u['from']) ? (string)$u['from'] : '';
        $bk = self::$cfg['data_dir'] . '/backup/' . $from;
        if ($from === '' || !preg_match('~^\d+\.\d+\.\d+$~', $from) || !is_file($bk . '/gate.php')) {
            return 'копии прежней версии нет';
        }
        $dir = self::gateDir();
        foreach (self::updateFiles() as $f) {
            if (is_file($bk . '/' . $f) && !@copy($bk . '/' . $f, $dir . '/' . $f)) {
                return 'не вернулся ' . $f;
            }
            if (function_exists('opcache_invalidate')) {
                @opcache_invalidate($dir . '/' . $f, true);
            }
        }
        $u['installed'] = $from;
        $u['from'] = '';
        $u['rolled_back'] = time();
        self::writePhp(self::updateFile(), $u);
        return '';
    }

    public static function serveStatus($key)
    {
        $want = (string)self::$cfg['status_key'];
        if (strlen($want) < 16 || !hash_equals($want, (string)$key)) {
            return;
        }
        while (ob_get_level() > 0) {
            @ob_end_clean();
        }
        if (!headers_sent()) {
            header('Content-Type: text/html; charset=utf-8');
            header('Cache-Control: no-store, private');
            header('X-Robots-Tag: noindex');
            header('X-Frame-Options: DENY');
            header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'");
            header('Referrer-Policy: no-referrer');
        }
        $msg = '';
        if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['abg_do'])) {
            if ($_POST['abg_do'] === 'update') {
                $e = self::doUpdate(time());
                $msg = $e === '' ? 'Обновление поставлено. Обновите страницу — в шапке будет новая версия.' : 'Не обновилось: ' . $e;
            } elseif ($_POST['abg_do'] === 'check') {
                self::checkUpdate(time(), true);
                $msg = 'Проверено.';
            } elseif ($_POST['abg_do'] === 'rollback') {
                $e = self::rollback();
                $msg = $e === '' ? 'Прежняя версия возвращена.' : 'Не вернулось: ' . $e;
            }
        }
        if (!self::canFinish()) {
            try {
                self::checkUpdate(time(), false);
            } catch (\Throwable $e) {
            }
        }
        echo self::statusHtml(time(), $msg);
        exit;
    }

    public static function statusHtml($now, $msg = '')
    {
        $h = function ($s) {
            return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        };
        $when = function ($ts) {
            return $ts ? date('d.m.Y H:i', (int)$ts) : 'ни разу';
        };
        $st = self::state();
        $l = self::lists();
        $m = self::mine();
        $agg = self::aggregate($now);
        $modeRu = array('on' => 'закрывать', 'watch' => 'только отмечать', 'off' => 'не брать');
        $grpRu = array('bans' => 'Адреса сканеров и ботов', 'nets' => 'Сети хостингов без людей',
            'names' => 'Имена браузеров сборщиков', 'seo' => 'SEO-роботы (Ahrefs, Semrush и т. п.)',
            'patterns' => 'Связки примет ботов');
        $tagRu = array('@bans' => 'адреса из общего списка', '@nets' => 'сети из общего списка', '@names' => 'имена из общего списка',
            '@seo' => 'SEO-роботы', 'own' => 'ваши правила', 'local' => 'сканер (закрыт на месте)',
            '@hop' => 'метка из другой сети (наблюдение)');
        $cnt = array('bans' => count($l['ips']), 'nets' => 0, 'names' => 0, 'seo' => 0, 'patterns' => count($l['rules']));
        foreach ($l['nets'] as $n) {
            $cnt[(is_array($n) && isset($n[2]) && $n[2] === 'bans') ? 'bans' : 'nets']++;
        }
        foreach (array_merge($l['ua_exact'], $l['ua_regex']) as $u) {
            $cnt[(isset($l['ua_grp'][$u]) && $l['ua_grp'][$u] === 'seo') ? 'seo' : 'names']++;
        }
        $td = 'style="padding:4px 10px;border-bottom:1px solid #e3e5e8;vertical-align:top"';
        $table = function (array $head, array $rows) use ($h, $td) {
            $o = '<table style="border-collapse:collapse;margin:6px 0 4px;font-size:14px"><tr>';
            foreach ($head as $x) {
                $o .= '<th ' . $td . ' align="left">' . $h($x) . '</th>';
            }
            $o .= '</tr>';
            foreach ($rows as $r) {
                $o .= '<tr>';
                foreach ($r as $x) {
                    $o .= '<td ' . $td . '>' . $h($x) . '</td>';
                }
                $o .= '</tr>';
            }
            return $o . '</table>';
        };
        $o = '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,'
            . 'initial-scale=1"><meta name="robots" content="noindex"><title>Защита от ботов — состояние</title></head>'
            . '<body style="margin:0;background:#f5f6f8;color:#222;font:15px/1.5 Arial,Helvetica,sans-serif">'
            . '<div style="max-width:880px;margin:24px auto;padding:20px 24px;background:#fff;border-radius:10px">'
            . '<h1 style="font-size:21px;margin:0 0 4px">Защита от ботов — ' . $h(self::$cfg['domain']) . '</h1>'
            . '<p style="color:#666;margin:0 0 12px">Привратник ' . $h(self::VERSION) . ', ' . $h(date('d.m.Y H:i', $now))
            . '. Страница открывается только по ключу — не пересылайте ссылку.</p>';
        // обновление (с 0.4.0): кнопки шлют POST на этот же адрес с ключом
        $ui = self::updateInfo();
        $ud = (array)self::readPhp(self::updateFile());
        $key = (string)self::$cfg['status_key'];
        $form = function ($do, $label) use ($h, $key) {
            return '<form method="post" action="/?abg=s&amp;k=' . $h(rawurlencode($key)) . '" style="display:inline-block;margin:4px 8px 0 0">'
                . '<input type="hidden" name="abg_do" value="' . $h($do) . '"><button type="submit" style="font:inherit;padding:4px 12px">'
                . $h($label) . '</button></form>';
        };
        $o .= '<div style="margin:0 0 14px;padding:10px 14px;background:#f3f6fb;border-radius:8px">';
        if ($msg !== '') {
            $o .= '<p style="margin:0 0 8px"><b>' . $h($msg) . '</b></p>';
        }
        if (!empty($ui['available'])) {
            $o .= '<p style="margin:0 0 4px"><b>Есть новая версия ' . $h($ui['latest']) . '</b>'
                . (!empty($ui['date']) ? ' от ' . $h($ui['date']) : '') . '. Что нового:</p>';
            if (!empty($ud['notes'])) {
                $o .= '<div style="white-space:pre-wrap;margin:0 0 6px;font-size:14px">' . $h($ud['notes']) . '</div>';
            }
            $o .= $form('update', 'Обновить до ' . $ui['latest']);
        } else {
            $o .= '<p style="margin:0">Обновления: ' . (isset($ui['checked'])
                ? 'стоит последняя версия (проверено ' . $h($when($ui['checked'])) . ')' : 'ещё не проверялись')
                . (!empty($ui['error']) ? ' — ' . $h($ui['error']) : '') . '.</p>';
        }
        if (!empty($ud['install_error'])) {
            $o .= '<p style="margin:6px 0 0;color:#a33">Последняя попытка обновления: ' . $h($ud['install_error']) . '.</p>';
        }
        $o .= $form('check', 'Проверить сейчас');
        if (!empty($ud['from']) && is_file(self::$cfg['data_dir'] . '/backup/' . $ud['from'] . '/gate.php')) {
            $o .= $form('rollback', 'Вернуть версию ' . $ud['from']);
        }
        $o .= '</div>';
        $o .= '<h2 style="font-size:17px">Связь с сервером защиты</h2><p>Последний обмен: ' . $h($when(isset($st['hub_ok']) ? $st['hub_ok'] : 0))
            . '. Список от: ' . $h($when(isset($st['issued']) ? $st['issued'] : 0)) . '.'
            . (!empty($st['error']) ? ' <b style="color:#b00">Ошибка: ' . $h($st['error']) . '</b>' : ' Ошибок нет.') . '</p>';
        $fi = self::failInfo($now);
        $o .= '<h2 style="font-size:17px">Работа привратника</h2><p>PHP ' . $h(PHP_VERSION) . ' (' . $h(PHP_SAPI) . '). Обмен с сервером защиты: '
            . (self::canFinish() ? 'после ответа посетителю' : 'в запросе посетителя, раз в минуту, не дольше 2 с')
            . '. Записей «на адрес»: ' . $h(self::fileGuard()) . ' из ' . $h(max(100, (int)self::$cfg['max_files']))
            . (self::isFull() ? ' — <b style="color:#b00">предел, новые не заводятся</b>' : '') . '. '
            . ($fi['n'] ? '<b style="color:#b00">Своих ошибок за час: ' . $h($fi['n']) . '. Последняя: ' . $h($fi['last']) . '</b>'
                : 'Своих ошибок за час нет.')
            . ($fi['off_until'] ? ' <b style="color:#b00">Предохранитель: привратник молчит до ' . $h(date('H:i', $fi['off_until'])) . '.</b>' : '')
            . '</p><p style="color:#666;font-size:13px">Выключить привратник совсем: положите пустой файл <b>off</b> в папку привратника '
            . '(рядом с gate.php). Включить — удалите его. При своей ошибке привратник пропускает запрос, сайт работает.</p>';
        $rows = array();
        foreach (self::GROUPS as $g) {
            $rows[] = array($grpRu[$g], $modeRu[self::mode($g)], $cnt[$g]);
        }
        $o .= '<h2 style="font-size:17px">Что вы берёте из общего списка</h2>'
            . $table(array('Группа', 'Ваш выбор', 'Записей'), $rows)
            . '<p style="color:#666;font-size:13px">Меняется в config.php, строка \'shared\': on — закрывать, watch — только отмечать '
            . '(видно ниже, сайт работает как раньше), off — не брать. Белый список (\'allow\') сильнее всего.</p>';
        if ($l['rules']) {
            $pm = self::mode('patterns');
            $rows = array();
            foreach ($l['rules'] as $r) {
                $eff = $pm === 'off' ? 'выключено' : (($pm === 'on' && $r['mode'] === 'on') ? 'закрывает' : 'только отмечает');
                $rows[] = array($r['id'], $eff);
            }
            $o .= '<h2 style="font-size:17px">Связки примет</h2>' . $table(array('Связка', 'У вас'), $rows);
        }
        $s = $agg['stats'];
        $o .= '<h2 style="font-size:17px">Последний час</h2><p>Запросов: ' . $h($s['req_hour']) . ', адресов: ' . $h($s['ips_hour'])
            . ', доля страниц с меткой браузера: ' . $h($s['mark_share'] === null ? '—' : $s['mark_share']) . '.</p>';
        if ($agg['watch']) {
            $rows = array();
            foreach ($agg['watch'] as $id => $x) {
                $rows[] = array(isset($tagRu[$id]) ? $tagRu[$id] : 'связка ' . $id, $x['hits'], $x['blocked'], $x['ips'], $x['mark_ips']);
            }
            $o .= $table(array('Что сработало', 'Запросов', 'Из них закрыто', 'Адресов', 'С меткой браузера'), $rows)
                . '<p style="color:#666;font-size:13px">«С меткой браузера» — у адреса выполнился скрипт страницы: похоже на человека. '
                . 'Если таких много у того, что вы «только отмечаете», включать закрытие нельзя.</p>';
        } else {
            $o .= '<p>Ничего не сработало.</p>';
        }
        $kinds = array('ip' => 0, 'net' => 0, 'ua' => 0, 'ua_re' => 0, 'pattern' => 0);
        foreach ($m['items'] as $it) {
            $kinds[$it['t']]++;
        }
        $o .= '<h2 style="font-size:17px">Ваши правила (my-rules.php)</h2><p>Адресов: ' . ($kinds['ip'] + 0) . ', сетей: ' . $kinds['net']
            . ', имён: ' . $kinds['ua'] . ', частей имени: ' . $kinds['ua_re'] . ', связок: ' . $kinds['pattern']
            . '. Действуют на вашем сайте сразу. Предлагаются в общий список: ' . ($m['offer'] ? 'да' : 'нет') . '.</p>';
        if ($m['errors']) {
            $o .= '<p style="color:#b00">Не приняты (поправьте в my-rules.php):</p><ul>';
            foreach (array_slice($m['errors'], 0, 50) as $e) {
                $o .= '<li>' . $h($e) . '</li>';
            }
            $o .= '</ul>';
        }
        $offs = self::readPhp(self::$cfg['data_dir'] . '/offers.php');
        if (is_array($offs) && $offs) {
            $stRu = array('new' => 'ждёт решения', 'approved' => 'принято в общий список', 'rejected' => 'отклонено');
            $kRu = array('ip' => 'адрес', 'net' => 'сеть', 'ua' => 'имя', 'ua_re' => 'часть имени', 'pattern' => 'связка');
            $rows = array();
            foreach ($offs as $x) {
                $rows[] = array(isset($kRu[$x[0]]) ? $kRu[$x[0]] : $x[0], substr($x[1], 0, 160),
                    isset($stRu[$x[2]]) ? $stRu[$x[2]] : $x[2], $x[3]);
            }
            $o .= '<h2 style="font-size:17px">Ваши предложения в общий список</h2>'
                . $table(array('Что', '', 'Статус', 'Пометка'), $rows);
        }
        return $o . '</div></body></html>';
    }
}

}

if (!defined('ABG_NO_RUN')) {
    AbGate::run(__DIR__ . '/config.php');
}
