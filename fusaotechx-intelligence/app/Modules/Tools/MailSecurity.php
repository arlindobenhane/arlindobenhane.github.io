<?php
declare(strict_types=1);

namespace App\Modules\Tools;

use App\Engines\{CollectContext, Collector};
use App\Services\SourceException;

/** Classificação da proteção do correio. Verificações adaptadas do checkdmarc (Apache-2.0). */
final class MailSecurity extends Collector
{
    public function slug(): string { return 'domain.mailgrade'; }
    public function module(): string { return 'domain'; }
    public function source(): string { return 'checkdmarc: proteção do correio'; }

    public function collect(CollectContext $c): void
    {
        $d = $c->value;
        $txt = static fn (string $n, string $v) => array_values(array_filter($c->dns->query($n, 'TXT'), static fn ($t) => stripos(trim($t), $v) === 0));
        $spf = $txt($d, 'v=spf1');
        $dmarc = $txt("_dmarc.$d", 'v=DMARC1');
        if (!$spf && !$dmarc && !$c->dns->query($d, 'MX')) {
            $c->none('O domínio não usa correio eletrónico.');
            return;
        }
        $ok = $bad = [];
        $lookups = 0;
        if (count($spf) === 1) {
            $lookups = $this->lookups($c, $spf[0], [$d => 1]);
            $lookups <= 10 ? $ok[] = "SPF válido, com $lookups consultas DNS (máximo 10)" : $bad[] = "O SPF faz $lookups consultas DNS; acima de 10 os servidores ignoram-no";
            preg_match('/[-~]all\b/', $spf[0]) ? $ok[] = 'O SPF rejeita ou marca servidores não autorizados' : $bad[] = 'O SPF não termina em -all nem ~all: qualquer servidor pode enviar';
            if (stripos($spf[0], 'ptr') !== false) {
                $bad[] = 'O SPF usa "ptr", desaconselhado pela norma';
            }
        } else {
            $bad[] = $spf ? 'Há mais de um registo SPF, o que anula a proteção' : 'Não há SPF: não se sabe que servidores podem enviar correio';
        }
        $tags = [];
        foreach (explode(';', $dmarc[0] ?? '') as $p) {
            if (str_contains($p, '=')) {
                [$k, $v] = explode('=', $p, 2);
                $tags[strtolower(trim($k))] = strtolower(trim($v));
            }
        }
        if ($dmarc) {
            in_array($tags['p'] ?? '', ['quarantine', 'reject'], true) ? $ok[] = 'O DMARC manda ' . ($tags['p'] === 'reject' ? 'rejeitar' : 'colocar em spam') . ' os emails falsificados' : $bad[] = 'O DMARC só observa (p=none): os emails falsificados são entregues';
            !empty($tags['rua']) ? $ok[] = 'O dono recebe relatórios de abuso (rua)' : $bad[] = 'O DMARC não envia relatórios: o dono não sabe se está a ser imitado';
            if ((int) ($tags['pct'] ?? 100) < 100) {
                $bad[] = "O DMARC só se aplica a {$tags['pct']} % das mensagens";
            }
            if (($tags['sp'] ?? '') === 'none' && ($tags['p'] ?? '') !== 'none') {
                $bad[] = 'Os subdomínios ficam sem proteção (sp=none)';
            }
        } else {
            $bad[] = 'Não há DMARC: qualquer pessoa pode imitar o remetente sem que o destinatário seja avisado';
        }
        $sts = $txt("_mta-sts.$d", 'v=STSv1');
        $mode = null;
        if ($sts) {
            try {
                $mode = preg_match('/^mode:\s*(\w+)/mi', $c->http->get("https://mta-sts.$d/.well-known/mta-sts.txt", ['timeout' => 10])->body, $m) ? strtolower($m[1]) : null;
            } catch (SourceException) {
            }
        }
        $mode === 'enforce' ? $ok[] = 'Exige cifra na entrega do correio (MTA-STS)' : $bad[] = 'Não exige cifra na entrega do correio (MTA-STS ausente ou em teste)';
        $txt("_smtp._tls.$d", 'v=TLSRPTv1') ? $ok[] = 'Recebe relatórios de falhas de cifra (TLS-RPT)' : $bad[] = 'Sem relatórios de falhas de cifra (TLS-RPT)';
        $bimi = $txt("default._bimi.$d", 'v=BIMI1');
        if ($bimi) {
            $ok[] = 'Mostra o logótipo oficial nas caixas de correio (BIMI)';
        }
        // Só SPF e DMARC impedem a falsificação; o resto melhora a nota.
        $strong = count($spf) === 1 && $lookups <= 10 && preg_match('/[-~]all\b/', $spf[0]);
        $policy = $tags['p'] ?? null;
        $grade = match (true) {
            $strong && $policy === 'reject' && $mode === 'enforce' => 'A',
            $strong && in_array($policy, ['reject', 'quarantine'], true) => 'B',
            $strong && $policy === 'none' => 'C',
            $strong || $policy !== null => 'D',
            default => 'E',
        };
        $mean = ['A' => 'excelente: imitar este remetente é muito difícil', 'B' => 'boa: os emails falsificados são barrados', 'C' => 'parcial: deteta falsificações, mas não as impede', 'D' => 'fraca: é fácil imitar este remetente', 'E' => 'inexistente: qualquer pessoa pode enviar em nome deste domínio'][$grade];
        $c->finding(['title' => "Proteção do correio: nota $grade (de A a E)", 'category' => 'configuracao', 'assertion' => 'fact', 'severity' => in_array($grade, ['D', 'E'], true) ? 'low' : 'none', 'source' => 'checkdmarc, ' . $c->dns->source,
            'description' => ucfirst($mean) . '.' . ($ok ? "\n✓ " . implode("\n✓ ", $ok) : '') . ($bad ? "\n✗ " . implode("\n✗ ", $bad) : ''),
            'data' => ['nota' => $grade, 'positivos' => $ok, 'a_corrigir' => $bad, 'spf_consultas' => $lookups, 'dmarc' => $tags]]);
    }

    /** Conta as consultas DNS do SPF, seguindo include e redirect (limite da norma: 10). */
    private function lookups(CollectContext $c, string $record, array $seen): int
    {
        $n = 0;
        foreach (preg_split('/\s+/', trim($record)) as $t) {
            $t = strtolower(ltrim($t, '+-~?'));
            if (preg_match('/^(?:include:|redirect=)(.+)$/', $t, $m)) {
                $n++;
                if (!isset($seen[$m[1]]) && count($seen) < 20 && !str_contains($m[1], '%')) {
                    $seen[$m[1]] = 1;
                    foreach ($c->dns->query($m[1], 'TXT') as $r) {
                        if (stripos($r, 'v=spf1') === 0) {
                            $n += $this->lookups($c, $r, $seen);
                            break;
                        }
                    }
                }
            } elseif (preg_match('/^(?:a|mx|ptr|exists)(?:[:\/]|$)/', $t)) {
                $n++;
            }
        }
        return $n;
    }
}
