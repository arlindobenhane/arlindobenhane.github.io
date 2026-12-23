<?php
declare(strict_types=1);

namespace App\Engines;

use App\Core\DB;
use App\Services\SourceException;

/**
 * Análise por regras, sem IA: resume, aponta lacunas e contradições, formula hipóteses com a respetiva base e sugere passos.
 * Cada frase resulta de uma condição verificável sobre os dados guardados.
 */
final class AnalysisEngine
{
    private array $inv;
    private array $findings = [];
    private array $indicators = [];
    private array $tasks = [];

    public function run(int $id): array
    {
        $this->inv = DB::one('SELECT * FROM investigations WHERE id = ?', [$id]);
        $this->indicators = DB::all('SELECT * FROM indicators WHERE investigation_id = ? ORDER BY id', [$id]);
        $this->tasks = DB::all('SELECT t.*, i.value, i.type FROM tasks t JOIN indicators i ON i.id = t.indicator_id WHERE t.investigation_id = ?', [$id]);
        $this->findings = array_map(static function ($f) {
            $f['d'] = json_decode((string) $f['data'], true) ?: [];
            return $f;
        }, DB::all("SELECT f.*, i.type itype, i.value ivalue FROM findings f LEFT JOIN indicators i ON i.id = f.indicator_id WHERE f.investigation_id = ? AND f.review <> 'discarded' ORDER BY FIELD(f.severity,'high','medium','low','none'), f.id", [$id]));
        $corr = (new CorrelationEngine())->insights($id);
        return [
            'summary' => $this->summary($corr),
            'facts' => $this->pick(static fn ($f) => $f['assertion'] === 'fact' && $f['severity'] === 'none' && !in_array($f['category'], ['tecnico', 'manual'], true), 15),
            'indications' => $this->pick(static fn ($f) => $f['severity'] !== 'none', 20),
            'hypotheses' => $this->hypotheses($corr),
            'unverified' => $this->unverified(),
            'contradictions' => $this->contradictions(),
            'gaps' => $this->gaps(),
            'suggestions' => $this->suggestions($id),
            'correlations' => $corr,
        ];
    }

    private function pick(callable $where, int $max): array
    {
        return array_map(static fn ($f) => ['id' => (int) $f['id'], 'text' => $f['title'], 'detail' => excerpt(preg_replace('/(?<=[^\s.:;,])\s*\n\s*/u', '; ', (string) $f['description']), 260), 'source' => $f['source_name'], 'url' => $f['source_url'], 'severity' => $f['severity'], 'about' => excerpt($f['ivalue'], 80)],
            array_slice(array_values(array_filter($this->findings, $where)), 0, $max));
    }

    private function find(string $category, ?string $itype = null): array
    {
        return array_values(array_filter($this->findings, static fn ($f) => $f['category'] === $category && ($itype === null || $f['itype'] === $itype)));
    }

    private function outcomes(string $o): array
    {
        return array_values(array_filter($this->tasks, static fn ($t) => $t['outcome'] === $o));
    }

    private function summary(array $corr): string
    {
        $in = array_filter($this->indicators, static fn ($i) => $i['origin'] !== 'discovered');
        $found = count($this->indicators) - count($in);
        $sev = array_count_values(array_column($this->findings, 'severity'));
        $answered = count($this->outcomes(SourceException::OK));
        $empty = count($this->outcomes(SourceException::NO_RESULTS));
        $fail = count($this->outcomes(SourceException::UNAVAILABLE)) + count($this->outcomes(SourceException::LIMIT));
        $off = count($this->outcomes(SourceException::NOT_CONFIGURED));
        $pl = static fn (int $n, string $one, string $many) => $n . ' ' . ($n === 1 ? $one : $many);

        $s = 'A investigação partiu de ' . $pl(count($in), 'indicador', 'indicadores') . ' (' . implode(', ', array_unique(array_map(static fn ($i) => strtr(mb_strtolower(type_label($i['type'])), ['endereço ip' => 'endereço IP', 'url' => 'URL']), $in))) . ')'
            . ($found ? ' e expandiu-se a ' . $pl($found, 'indicador técnico descoberto', 'indicadores técnicos descobertos') : '') . '. ';
        $parts = [$answered ? $pl($answered, 'devolveu resultados', 'devolveram resultados') : 'nenhuma devolveu resultados'];
        if ($empty) {
            $parts[] = $pl($empty, 'não encontrou nada', 'não encontraram nada');
        }
        if ($fail) {
            $parts[] = $pl($fail, 'falhou', 'falharam');
        }
        if ($off) {
            $parts[] = $pl($off, 'não foi feita por falta de chave', 'não foram feitas por falta de chave');
        }
        $last = array_pop($parts);
        $s .= 'Das ' . count($this->tasks) . ' consultas, ' . ($parts ? implode(', ', $parts) . ' e ' : '') . $last . '. ';
        $n = count($this->findings);
        $s .= $pl($n, 'resultado foi registado', 'resultados foram registados');
        $h = $sev['high'] ?? 0;
        $m = $sev['medium'] ?? 0;
        $s .= $h + $m ? ', com ' . $pl($h, 'alerta de severidade alta', 'alertas de severidade alta') . ' e ' . $pl($m, 'de severidade média', 'de severidade média') . '. ' : ', sem alertas de severidade média ou alta. ';
        if ($corr['paths']) {
            $s .= 'Existe ligação documentada entre ' . $pl(count($corr['paths']), 'par de indicadores fornecidos', 'pares de indicadores fornecidos') . '. ';
        } elseif (count($in) > 1) {
            $s .= 'Não foi encontrada ligação documentada entre os indicadores fornecidos. ';
        }
        return trim($s);
    }

    private function hypotheses(array $corr): array
    {
        $out = [];
        $threat = array_filter($this->findings, static fn ($f) => $f['severity'] === 'high' && in_array($f['module'], ['threat', 'ip'], true));
        $by = [];
        foreach ($threat as $f) {
            $by[$f['ivalue']][$f['source_name']] = true;
        }
        foreach ($by as $v => $src) {
            $out[] = count($src) > 1
                ? ['text' => "$v está provavelmente envolvido em atividade maliciosa.", 'basis' => 'Assinalado com severidade alta por fontes independentes: ' . implode(', ', array_keys($src)) . '.', 'strength' => 'forte']
                : ['text' => "$v pode estar envolvido em atividade maliciosa.", 'basis' => 'Assinalado por uma única fonte (' . array_key_first($src) . '). Falta confirmação independente.', 'strength' => 'moderada'];
        }
        $names = [];
        foreach ($this->find('perfil', 'username') as $f) {
            $n = mb_strtolower(trim((string) ($f['d']['nome_publico'] ?? '')));
            if ($n !== '' && $n !== mb_strtolower((string) $f['ivalue'])) {
                $names[$n][] = $f['d']['plataforma'] ?? $f['source_name'];
            }
        }
        foreach ($names as $n => $platforms) {
            if (count($platforms) > 1) {
                $out[] = ['text' => 'Os perfis em ' . implode(', ', $platforms) . ' podem pertencer à mesma pessoa.', 'basis' => 'Partilham o nome de utilizador e o nome público "' . mb_convert_case($n, MB_CASE_TITLE) . '". Não é prova: ambos podem ser copiados.', 'strength' => 'moderada'];
            }
        }
        $inputNames = array_column(array_filter($this->indicators, static fn ($i) => $i['type'] === 'name'), 'value');
        foreach ($inputNames as $in) {
            foreach (array_keys($names) as $n) {
                if (\App\Modules\Name\WebSearch::match($in, (string) $n) === 'Exata no título ou excerto') {
                    $out[] = ['text' => "O nome de utilizador investigado pode ser usado por $in.", 'basis' => 'O nome público do perfil em ' . implode(', ', $names[$n]) . ' coincide com o nome fornecido. Confirme por outro elemento.', 'strength' => 'moderada'];
                }
            }
        }
        foreach ($corr['paths'] as $p) {
            $soft = array_filter($p['steps'], static fn ($s) => $s['assertion'] !== 'fact');
            if ($soft) {
                $out[] = ['text' => "{$p['from']} e {$p['to']} podem estar relacionados.", 'basis' => 'Caminho com ' . count($p['steps']) . ' ligações, das quais ' . count($soft) . ' são apenas indício.', 'strength' => 'fraca'];
            }
        }
        $new = array_filter($this->findings, static fn ($f) => ($f['d']['idade_dias'] ?? 999) < 90 && $f['category'] === 'alerta');
        foreach ($new as $f) {
            if (array_filter($this->findings, static fn ($g) => str_starts_with($g['title'], 'Sinais compatíveis com phishing') && $g['ivalue'] === $f['ivalue'])) {
                $out[] = ['text' => "{$f['ivalue']} pode ter sido criado para uma campanha de fraude.", 'basis' => 'Combina registo recente com sinais de phishing na página.', 'strength' => 'moderada'];
            }
        }
        return $out;
    }

    private function unverified(): array
    {
        $out = [];
        $people = array_filter($this->findings, static fn ($f) => $f['category'] === 'pessoa');
        if (count($people) > 1) {
            $out[] = ['text' => count($people) . ' registos de pessoas com nome igual ou parecido.', 'basis' => 'Provável presença de homónimos: ' . implode('; ', array_slice(array_map(static fn ($f) => $f['title'] . ' (' . $f['source_name'] . ')', $people), 0, 6)) . '.'];
        }
        $profiles = $this->find('perfil', 'username');
        if ($profiles) {
            $out[] = ['text' => count($profiles) . ' perfis públicos com o nome de utilizador pesquisado.', 'basis' => 'Os nomes de utilizador não são exclusivos de uma pessoa entre plataformas diferentes.'];
        }
        $pages = array_filter($this->findings, static fn ($f) => in_array($f['category'], ['pagina', 'noticia', 'documento', 'imagem'], true));
        if ($pages) {
            $exact = count(array_filter($pages, static fn ($f) => str_starts_with((string) $f['match_level'], 'Exata')));
            $out[] = ['text' => count($pages) . " páginas, notícias ou imagens que mencionam o termo, $exact com correspondência exata.", 'basis' => 'A menção do nome não demonstra que se trata do alvo.'];
        }
        return $out;
    }

    private function contradictions(): array
    {
        $out = [];
        foreach ($this->find('metadados') as $f) {
            $d = $f['d'];
            [$c, $m] = [strtotime((string) ($d['CreationDate'] ?? $d['created'] ?? '')), strtotime((string) ($d['ModDate'] ?? $d['modified'] ?? ''))];
            if ($c && $m && $m < $c - 60) {
                $out[] = ['text' => "Em {$f['ivalue']}, a data de modificação é anterior à de criação.", 'basis' => 'Criado ' . date('d/m/Y H:i', $c) . ', modificado ' . date('d/m/Y H:i', $m) . '. Aponta para relógio incorreto ou metadados alterados.'];
            }
            if ($c && $c > time() + 86400) {
                $out[] = ['text' => "{$f['ivalue']} tem data de criação no futuro.", 'basis' => date('d/m/Y', $c)];
            }
            [$o, $w] = [strtotime((string) ($d['DateTimeOriginal'] ?? '')), strtotime((string) ($d['DateTime'] ?? ''))];
            if ($o && $w && abs($w - $o) > 86400) {
                $out[] = ['text' => 'A imagem foi gravada em data diferente da captura.', 'basis' => 'Captura ' . date('d/m/Y H:i', $o) . ', gravação ' . date('d/m/Y H:i', $w) . '. Compatível com edição posterior.'];
            }
        }
        $names = [];
        foreach ($this->find('perfil', 'username') as $f) {
            $n = trim((string) ($f['d']['nome_publico'] ?? ''));
            if ($n !== '' && mb_strtolower($n) !== mb_strtolower((string) $f['ivalue'])) {
                $names[mb_strtolower($n)] = $n . ' (' . ($f['d']['plataforma'] ?? $f['source_name']) . ')';
            }
        }
        if (count($names) > 1) {
            $out[] = ['text' => 'O mesmo nome de utilizador aparece com nomes públicos diferentes.', 'basis' => implode('; ', $names) . '. É provável que se trate de pessoas distintas.'];
        }
        foreach ($this->find('registo', 'domain') as $f) {
            $created = strtotime((string) ($f['d']['criado'] ?? ''));
            foreach ($this->find('historico', 'domain') as $h) {
                $first = isset($h['d']['primeira']) ? \DateTime::createFromFormat('d/m/Y', $h['d']['primeira']) : false;
                if ($h['ivalue'] === $f['ivalue'] && $created && $first && $first->getTimestamp() < $created - 86400 * 30) {
                    $out[] = ['text' => "{$f['ivalue']} tem cópias arquivadas anteriores ao registo atual.", 'basis' => "Arquivo desde {$h['d']['primeira']}, registo de " . date('d/m/Y', $created) . '. O domínio teve provavelmente outro titular.'];
                }
            }
        }
        $verdict = [];
        foreach ($this->findings as $f) {
            if ($f['module'] === 'threat' && $f['category'] !== 'servicos' && $f['category'] !== 'historico') {
                $verdict[$f['ivalue']][$f['severity'] === 'high' ? 'sim' : ($f['severity'] === 'none' ? 'nao' : 'x')][] = $f['source_name'];
            }
        }
        foreach ($verdict as $v => $s) {
            if (!empty($s['sim']) && !empty($s['nao'])) {
                $out[] = ['text' => "As fontes divergem sobre $v.", 'basis' => 'Assinalado por ' . implode(', ', array_unique($s['sim'])) . '; sem deteções em ' . implode(', ', array_unique($s['nao'])) . '. Pode ser recente ou falso positivo.'];
            }
        }
        return $out;
    }

    private function gaps(): array
    {
        $out = [];
        foreach ([SourceException::NOT_CONFIGURED => 'Não consultadas por falta de chave', SourceException::UNAVAILABLE => 'Fontes que falharam', SourceException::LIMIT => 'Limite de consultas atingido', SourceException::MANUAL => 'Dependem de verificação manual'] as $o => $label) {
            $n = [];
            foreach ($this->outcomes($o) as $t) {
                $n[CollectorRegistry::get($t['collector'])?->source() ?? $t['collector']] = true;
            }
            if ($n) {
                $out[] = ['text' => $label, 'basis' => implode(', ', array_keys($n)) . '.', 'outcome' => $o];
            }
        }
        $types = array_column($this->indicators, 'type');
        if ($types === ['name'] || array_unique($types) === ['name']) {
            $out[] = ['text' => 'Só foi fornecido um nome', 'basis' => 'Sem um segundo elemento (email, organização, localidade, nome de utilizador) não é possível distinguir homónimos.', 'outcome' => null];
        }
        return $out;
    }

    private function suggestions(int $id): array
    {
        $out = [];
        $rows = DB::all("SELECT e.type, e.label, r.explanation FROM entities e LEFT JOIN relations r ON r.to_id = e.id WHERE e.investigation_id = ? AND e.is_input = 0 AND e.type IN ('email','phone','organization')
            AND NOT EXISTS (SELECT 1 FROM indicators i WHERE i.investigation_id = e.investigation_id AND i.type = e.type AND i.value = e.label) GROUP BY e.id ORDER BY e.id LIMIT 12", [$id]);
        foreach ($rows as $r) {
            $out[] = ['type' => $r['type'], 'value' => $r['label'], 'why' => $r['explanation'] ?: 'Encontrado durante a investigação.'];
        }
        $have = array_column(array_filter($this->indicators, static fn ($i) => $i['type'] === 'username'), 'value');
        foreach (DB::all("SELECT label FROM entities WHERE investigation_id = ? AND type IN ('url','profile') ORDER BY id LIMIT 200", [$id]) as $u) {
            if (preg_match('#^https?://(?:www\.|web\.|m\.)?(github\.com|gitlab\.com|instagram\.com|tiktok\.com|x\.com|twitter\.com|t\.me|facebook\.com|youtube\.com|reddit\.com/user)/@?([A-Za-z0-9][A-Za-z0-9._-]{2,38})/?$#i', $u['label'], $m) && !in_array(mb_strtolower($m[2]), array_map('mb_strtolower', $have), true)) {
                $have[] = $m[2];
                $out[] = ['type' => 'username', 'value' => $m[2], 'why' => "Nome do perfil {$m[1]}/{$m[2]}, encontrado no caso."];
            }
        }
        foreach ($this->indicators as $i) {
            if ($i['type'] === 'email') {
                $local = strtok(strstr($i['value'], '@', true), '+');
                $role = array_filter($this->findings, static fn ($f) => $f['ivalue'] === $i['value'] && !empty($f['d']['funcional']));
                if (!$role && !in_array($local, $have, true) && preg_match('/^[a-z0-9][a-z0-9._-]{4,38}$/', $local)) {
                    $out[] = ['type' => 'username', 'value' => $local, 'why' => 'Parte local do email. Muitas pessoas reutilizam-na como nome de utilizador, mas a coincidência não prova identidade.'];
                }
            }
        }
        return $out;
    }
}
