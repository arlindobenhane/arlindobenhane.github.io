<?php
declare(strict_types=1);

namespace App\Services;

/**
 * Obtém miniaturas de fontes externas pelo servidor, para que o browser do investigador não contacte o site investigado.
 * A imagem é recodificada, o que elimina conteúdo ativo.
 */
final class MediaProxy
{
    public static function thumbnail(string $url): ?string
    {
        $file = storage_path('cache/media-' . hash('sha256', $url) . '.jpg');
        if (is_file($file)) {
            return filesize($file) > 0 ? $file : null;
        }
        try {
            $r = (new SourceClient())->get($url, ['ttl' => 0, 'max' => 4_000_000, 'timeout' => 10, 'headers' => ['Accept' => 'image/*']]);
            $dim = @getimagesizefromstring($r->body);
            if (!$dim || $dim[0] * $dim[1] > 25_000_000 || !($img = @imagecreatefromstring($r->body))) {
                throw new \RuntimeException('não é imagem');
            }
            $scale = min(1, 480 / max($dim[0], $dim[1]));
            $w = max(1, (int) ($dim[0] * $scale));
            $h = max(1, (int) ($dim[1] * $scale));
            $out = imagecreatetruecolor($w, $h);
            imagefill($out, 0, 0, 0xFFFFFF);
            imagecopyresampled($out, $img, 0, 0, 0, 0, $w, $h, $dim[0], $dim[1]);
            imagejpeg($out, $file, 82);
            return $file;
        } catch (\Throwable) {
            @file_put_contents($file, ''); // memoriza a falha até à limpeza diária
            return null;
        }
    }
}
