<?php
declare(strict_types=1);

namespace App\Modules\Image;

use App\Core\DB;
use App\Engines\{CollectContext, Collector};
use App\Services\{FileStore, ImageAnalyzer, SourceException};

final class ImageCollectors extends Collector
{
    private const EXIF_LABELS = [
        'Make' => 'Fabricante', 'Model' => 'Modelo', 'LensModel' => 'Objetiva', 'Software' => 'Software', 'DateTime' => 'Última alteração', 'DateTimeOriginal' => 'Data da captura',
        'DateTimeDigitized' => 'Data da digitalização', 'OffsetTimeOriginal' => 'Fuso horário', 'Artist' => 'Autor', 'Copyright' => 'Direitos de autor', 'ImageDescription' => 'Descrição',
        'UserComment' => 'Comentário', 'ExposureTime' => 'Tempo de exposição', 'FNumber' => 'Abertura', 'ISOSpeedRatings' => 'ISO', 'FocalLength' => 'Distância focal', 'Orientation' => 'Orientação', 'GPS' => 'Coordenadas GPS',
    ];

    public const VARIANTS = ['technical' => 'Análise técnica local', 'compare' => 'Biblioteca interna', 'forensics' => 'Análise forense local', 'visual' => 'Medição visual local', 'commons' => 'Wikimedia Commons (SHA-1)', 'reverse' => 'Pesquisa reversa'];

    public function __construct(private string $variant)
    {
    }

    public function slug(): string { return 'image.' . $this->variant; }
    public function module(): string { return 'image'; }
    public function source(): string { return self::VARIANTS[$this->variant]; }

    public function collect(CollectContext $c): void
    {
        $this->{$this->variant}($c, $c->file());
    }

    private function technical(CollectContext $c, array $f): void
    {
        [$w, $h] = getimagesize($f['path']);
        $hash = ImageAnalyzer::hashes(ImageAnalyzer::load($f['path']));
        DB::update('files', $hash, $f['id']);
        $c->finding(['title' => "Ficheiro {$f['mime']}, {$w}×{$h} px", 'category' => 'tecnico', 'assertion' => 'fact',
            'description' => 'Tamanho: ' . fmt_bytes((int) $f['size']) . "\nMD5: {$f['md5']}\nSHA-1: {$f['sha1']}\nSHA-256: {$f['sha256']}\nHashes percetuais: aHash {$hash['ahash']} · dHash {$hash['dhash']} · pHash {$hash['phash']}",
            'data' => ['formato' => $f['mime'], 'largura' => $w, 'altura' => $h, 'sha256' => $f['sha256']] + $hash]);
        $exif = ImageAnalyzer::exif($f['path']);
        if ($exif) {
            $c->finding(['title' => 'Metadados EXIF: ' . trim(($exif['Make'] ?? '') . ' ' . ($exif['Model'] ?? '')), 'category' => 'metadados', 'assertion' => 'fact',
                'description' => implode("\n", array_map(static fn ($k, $v) => (self::EXIF_LABELS[$k] ?? $k) . ": $v", array_keys($exif), $exif)) . "\nOs metadados podem ser editados: confirme-os com outras fontes.", 'data' => $exif]);
            if (isset($exif['GPS'])) {
                [$lat, $lon] = array_map('floatval', explode(',', $exif['GPS']));
                $c->finding(['title' => "Coordenadas gravadas na imagem: {$exif['GPS']}", 'category' => 'geolocalizacao', 'assertion' => 'indication', 'url' => "https://www.openstreetmap.org/?mlat=$lat&mlon=$lon#map=15/$lat/$lon",
                    'description' => 'Local registado pelo equipamento no momento da captura, se os metadados não tiverem sido alterados.', 'data' => ['lat' => $lat, 'lon' => $lon, 'origem' => 'EXIF']]);
            }
        } else {
            $c->finding(['title' => 'Sem metadados EXIF', 'category' => 'metadados', 'assertion' => 'fact', 'description' => 'Redes sociais e aplicações de mensagens removem os metadados. A ausência não indica, por si só, manipulação.']);
        }
        $prov = ImageAnalyzer::provenance($f['path']);
        if ($prov) {
            $c->finding(['title' => 'Marcas de proveniência e edição', 'category' => 'metadados', 'assertion' => 'fact', 'description' => implode("\n", array_map(static fn ($k, $v) => (self::EXIF_LABELS[$k] ?? $k) . ": $v", array_keys($prov), $prov)), 'data' => $prov]);
        }
        $all = strtolower(to_json([$exif, $prov]));
        if (preg_match('/trainedalgorithmicmedia|midjourney|stable diffusion|dall-?e|"png: (?:parameters|prompt|workflow)"|adobe firefly/', $all)) {
            $c->finding(['title' => 'Metadados declaram conteúdo gerado por algoritmo', 'category' => 'alerta', 'assertion' => 'indication', 'severity' => 'medium', 'description' => 'O ficheiro contém marcas deixadas por geradores de imagens.']);
        } elseif (preg_match('/photoshop|gimp|lightroom|snapseed|picsart|facetune|canva|affinity|pixelmator/', $all, $m)) {
            $c->finding(['title' => 'Processada em software de edição: ' . ucfirst($m[0]), 'category' => 'manipulacao', 'assertion' => 'indication', 'severity' => 'low', 'description' => 'Os metadados mencionam este programa. Pode ter servido apenas para recortar ou ajustar a imagem.']);
        }
    }

    private function compare(CollectContext $c, array $f): void
    {
        $hash = $f['dhash'] ? $f : ImageAnalyzer::hashes(ImageAnalyzer::load($f['path']));
        $user = DB::one('SELECT u.id, u.role FROM investigations i JOIN users u ON u.id = i.user_id WHERE i.id = ?', [$c->investigationId]);
        // Só compara com investigações a que o autor tem acesso.
        $rows = DB::all("SELECT f.id, f.original_name, f.sha256, f.dhash, f.phash, i.id inv, i.reference FROM files f JOIN investigations i ON i.id = f.investigation_id
            WHERE f.kind = 'image' AND f.id <> ? AND f.dhash IS NOT NULL" . ($user['role'] === 'admin' ? '' : ' AND i.user_id = ' . (int) $user['id']) . ' ORDER BY f.id DESC LIMIT 5000', [$f['id']]);
        foreach ($rows as $r) {
            $exact = $r['sha256'] === $f['sha256'];
            $d = ImageAnalyzer::distance($hash['dhash'], $r['dhash']);
            $p = ImageAnalyzer::distance($hash['phash'], $r['phash']);
            if (!$exact && ($d > 10 || $p > 12)) {
                continue;
            }
            $c->finding(['title' => ($exact ? 'Ficheiro idêntico em ' : 'Imagem visualmente semelhante em ') . $r['reference'], 'category' => 'correspondencia', 'assertion' => $exact ? 'fact' : 'indication', 'match' => $exact ? 'SHA-256 idêntico' : 'Semelhança ' . round((1 - ($d + $p) / 128) * 100) . ' %',
                'description' => "\"{$r['original_name']}\". Comparação do ficheiro e do padrão visual, não de rostos.", 'data' => ['ficheiro' => (int) $r['id'], 'investigacao' => (int) $r['inv'], 'distancia_dhash' => $d, 'distancia_phash' => $p]]);
        }
        if (!$c->count) {
            $c->none('Sem imagens iguais ou semelhantes nas suas investigações.');
        }
    }

    private function forensics(CollectContext $c, array $f): void
    {
        if ($f['mime'] !== 'image/jpeg') {
            $c->none('A análise de níveis de erro só tem significado em ficheiros JPEG.');
            return;
        }
        $ela = ImageAnalyzer::ela(ImageAnalyzer::load($f['path']));
        $tmp = tempnam(sys_get_temp_dir(), 'ela');
        file_put_contents($tmp, $ela['image']);
        $id = FileStore::store(['name' => 'ELA de ' . pathinfo($f['original_name'], PATHINFO_FILENAME) . '.png', 'tmp' => $tmp], ['kind' => 'derivative', 'mime' => 'image/png'], $c->investigationId, false);
        unlink($tmp);
        $uneven = $ela['ratio'] >= 6;
        $c->finding(['title' => $uneven ? 'Níveis de erro irregulares (ELA)' : 'Níveis de erro sem irregularidade evidente (ELA)', 'category' => 'manipulacao', 'assertion' => 'indication', 'severity' => $uneven ? 'low' : 'none',
            'description' => "Erro médio: {$ela['mean']}. Relação entre as zonas mais ativas e a mediana: {$ela['ratio']}×.\nZonas claras isoladas podem indicar inserção posterior, mas também texto, contornos nítidos ou recompressão. Exige interpretação humana e não constitui prova.",
            'data' => ['ficheiro' => $id, 'erro_medio' => $ela['mean'], 'erro_maximo' => $ela['max'], 'relacao' => $ela['ratio']]]);
    }

    private function visual(CollectContext $c, array $f): void
    {
        $v = ImageAnalyzer::visual(ImageAnalyzer::load($f['path']));
        $c->finding(['title' => 'Características visuais: ' . $v['leitura'], 'category' => 'visual', 'assertion' => 'fact',
            'description' => "Luminosidade {$v['luminosidade']} %, contraste {$v['contraste']} %, nitidez central {$v['nitidez']}.\nO sistema não reconhece objetos nem pessoas: descreva o conteúdo relevante nas observações da evidência.", 'data' => $v]);
    }

    private function commons(CollectContext $c, array $f): void
    {
        $r = $c->http->json('https://commons.wikimedia.org/w/api.php?' . http_build_query(['action' => 'query', 'list' => 'allimages', 'aisha1' => $f['sha1'], 'aiprop' => 'url|user|timestamp', 'format' => 'json']));
        foreach ($r['query']['allimages'] ?? [] as $i) {
            $c->finding(['title' => 'Ficheiro idêntico no Wikimedia Commons: ' . $i['name'], 'category' => 'correspondencia', 'assertion' => 'fact', 'match' => 'SHA-1 idêntico', 'url' => $i['descriptionurl'], 'image' => $i['url'],
                'description' => 'Carregado por ' . ($i['user'] ?? '—') . ' em ' . fmt_date($i['timestamp'] ?? null, 'd/m/Y') . '.', 'data' => $i]);
        }
        if (!$c->count) {
            $c->none('Este ficheiro exato não existe no Commons.');
        }
    }

    private function reverse(CollectContext $c, array $f): void
    {
        $c->finding(['title' => 'Pesquisa reversa em motores externos', 'category' => 'reversa', 'assertion' => 'unverified',
            'description' => 'Os motores de pesquisa reversa não têm API gratuita. Ao abrir um deles, a plataforma cria uma ligação temporária de 15 minutos para que esse serviço leia a imagem. A imagem é então transmitida a terceiros.', 'data' => ['ficheiro' => (int) $f['id']]]);
        $c->outcome = SourceException::MANUAL;
        $c->message = 'Requer ação do investigador.';
    }
}
