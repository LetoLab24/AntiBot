<?php
// Синхронизация с хабом из cron (если хостинг даёт cron): php /путь/antibot-gate/sync.php
// Без cron привратник синхронизируется сам после ответа посетителю.
// С 0.4.0: php sync.php check — есть ли новая версия; php sync.php update — поставить её (подпись и хэши проверяются);
// php sync.php rollback — вернуть версию, которая стояла до обновления.
if (PHP_SAPI !== 'cli') {
    exit;
}
define('ABG_NO_RUN', 1);
require __DIR__ . '/gate.php';
if (!AbGate::load(__DIR__ . '/config.php')) {
    fwrite(STDERR, "config.php не найден или нет secret\n");
    exit(1);
}
$cmd = isset($argv[1]) ? (string)$argv[1] : '';
if ($cmd === 'check') {
    AbGate::checkUpdate(time(), true);
    $u = AbGate::updateInfo();
    if (!empty($u['error'])) {
        echo 'проверить не удалось: ' . $u['error'] . "\n";
        exit(2);
    }
    echo !empty($u['available']) ? 'есть новая версия ' . $u['latest'] . ' (стоит ' . AbGate::VERSION . ")\n"
        : 'стоит последняя версия ' . AbGate::VERSION . "\n";
    exit(0);
}
if ($cmd === 'update') {
    $e = AbGate::doUpdate(time());
    $u = AbGate::updateInfo();
    echo ($e === '' ? 'обновлено: ' . AbGate::VERSION . ' → ' . $u['installed'] : 'не обновилось: ' . $e) . "\n";
    exit($e === '' ? 0 : 2);
}
if ($cmd === 'rollback') {
    $e = AbGate::rollback();
    echo ($e === '' ? 'прежняя версия возвращена' : 'не вернулось: ' . $e) . "\n";
    exit($e === '' ? 0 : 2);
}
$r = AbGate::maybeSync(true);
$s = AbGate::state();
echo ($r ? 'ok' : 'нет ответа хаба или список не принят') . (empty($s['error']) ? '' : ': ' . $s['error']) . "\n";
exit($r ? 0 : 2);
