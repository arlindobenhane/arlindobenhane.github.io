<?php
declare(strict_types=1);

namespace App\Services;

use GdImage;

/** Análise técnica de imagens com GD: hashes percetuais, metadados, ELA e características visuais. */
final class ImageAnalyzer
{
    public static function load(string $path): GdImage
    {
        [$w, $h] = getimagesize($path) ?: [0, 0];
        $limit = self::memoryLimit();
        if ($limit > 0 && $w * $h * 5 + memory_get_usage() > $limit * 0.85) {
            throw new SourceException(SourceException::UNAVAILABLE, "A imagem ({$w}×{$h}) exige mais memória do que o alojamento permite. Aumente memory_limit no PHP.");
        }
        $img = @imagecreatefromstring((string) file_get_contents($path));
        if (!$img) {
            throw new SourceException(SourceException::UNAVAILABLE, 'Não foi possível descodificar a imagem.');
        }
        if (!imageistruecolor($img)) {
            imagepalettetotruecolor($img);
        }
        return $img;
    }

    private static function memoryLimit(): int
    {
        $v = trim((string) ini_get('memory_limit'));
        return $v === '-1' ? 0 : (int) $v * (['g' => 1 << 30, 'm' => 1 << 20, 'k' => 1024][strtolower(substr($v, -1))] ?? 1);
    }

    /** @return float[][] matriz de luminância */
    private static function gray(GdImage $img, int $w, int $h): array
    {
        $s = imagecreatetruecolor($w, $h);
        imagefill($s, 0, 0, 0xFFFFFF);
        imagecopyresampled($s, $img, 0, 0, 0, 0, $w, $h, imagesx($img), imagesy($img));
        $m = [];
        for ($y = 0; $y < $h; $y++) {
            for ($x = 0; $x < $w; $x++) {
                $c = imagecolorat($s, $x, $y);
                $m[$y][$x] = 0.299 * (($c >> 16) & 255) + 0.587 * (($c >> 8) & 255) + 0.114 * ($c & 255);
            }
        }
        return $m;
    }

    private static function bitsToHex(string $bits): string
    {
        return implode('', array_map(static fn ($n) => dechex(bindec($n)), str_split($bits, 4)));
    }

    /** @return array{ahash:string,dhash:string,phash:string} */
    public static function hashes(GdImage $img): array
    {
        $g = array_merge(...self::gray($img, 8, 8));
        $avg = array_sum($g) / 64;
        $a = implode('', array_map(static fn ($v) => $v >= $avg ? '1' : '0', $g));

        $d = '';
        foreach (self::gray($img, 9, 8) as $row) {
            for ($x = 0; $x < 8; $x++) {
                $d .= $row[$x] > $row[$x + 1] ? '1' : '0';
            }
        }

        $m = self::gray($img, 32, 32);
        $cos = [];
        for ($u = 0; $u < 8; $u++) {
            for ($x = 0; $x < 32; $x++) {
                $cos[$u][$x] = cos((2 * $x + 1) * $u * M_PI / 64);
            }
        }
        $rows = [];
        for ($y = 0; $y < 32; $y++) {
            for ($u = 0; $u < 8; $u++) {
                $sum = 0.0;
                for ($x = 0; $x < 32; $x++) {
                    $sum += $m[$y][$x] * $cos[$u][$x];
                }
                $rows[$y][$u] = $sum;
            }
        }
        $dct = [];
        for ($v = 0; $v < 8; $v++) {
            for ($u = 0; $u < 8; $u++) {
                $sum = 0.0;
                for ($y = 0; $y < 32; $y++) {
                    $sum += $rows[$y][$u] * $cos[$v][$y];
                }
                $dct[] = $sum;
            }
        }
        $sorted = array_slice($dct, 1);
        sort($sorted);
        $median = $sorted[31];
        $p = implode('', array_map(static fn ($v) => $v > $median ? '1' : '0', $dct));
        return ['ahash' => self::bitsToHex($a), 'dhash' => self::bitsToHex($d), 'phash' => self::bitsToHex($p)];
    }

    public static function distance(string $a, string $b): int
    {
        $d = 0;
        for ($i = 0; $i < 16; $i++) {
            $d += substr_count(decbin(hexdec($a[$i]) ^ hexdec($b[$i])), '1');
        }
        return $d;
    }

    /** @return array<string,string> */
    public static function exif(string $path): array
    {
        $out = [];
        if (!function_exists('exif_read_data') || !in_array(@exif_imagetype($path), [IMAGETYPE_JPEG, IMAGETYPE_TIFF_II, IMAGETYPE_TIFF_MM], true)) {
            return $out;
        }
        $raw = @exif_read_data($path, null, true) ?: [];
        $wanted = ['Make', 'Model', 'LensModel', 'Software', 'DateTime', 'DateTimeOriginal', 'DateTimeDigitized', 'OffsetTimeOriginal', 'Artist', 'Copyright', 'ImageDescription', 'UserComment', 'ExposureTime', 'FNumber', 'ISOSpeedRatings', 'FocalLength', 'Flash', 'Orientation', 'ExifImageWidth', 'ExifImageLength', 'BodySerialNumber'];
        foreach (['IFD0', 'EXIF', 'COMPUTED'] as $sec) {
            foreach ($raw[$sec] ?? [] as $k => $v) {
                if (in_array($k, $wanted, true) && is_scalar($v)) {
                    $v = trim(preg_replace('/[\x00-\x1f]+/', ' ', utf8((string) $v)));
                    if ($v !== '') {
                        $out[$k] ??= mb_substr($v, 0, 300);
                    }
                }
            }
        }
        $gps = $raw['GPS'] ?? [];
        if (!empty($gps['GPSLatitude']) && !empty($gps['GPSLongitude'])) {
            $lat = self::coord($gps['GPSLatitude']) * (($gps['GPSLatitudeRef'] ?? 'N') === 'S' ? -1 : 1);
            $lon = self::coord($gps['GPSLongitude']) * (($gps['GPSLongitudeRef'] ?? 'E') === 'W' ? -1 : 1);
            if (abs($lat) <= 90 && abs($lon) <= 180 && ($lat != 0.0 || $lon != 0.0)) {
                $out['GPS'] = round($lat, 6) . ', ' . round($lon, 6);
            }
        }
        return $out;
    }

    private static function coord(array $parts): float
    {
        $v = 0.0;
        foreach (array_values($parts) as $i => $p) {
            [$n, $d] = array_pad(explode('/', (string) $p), 2, 1);
            $v += ((float) $d ? (float) $n / (float) $d : 0) / (60 ** $i);
        }
        return $v;
    }

    /** Procura marcas de edição, proveniência e geração em XMP, C2PA e blocos de texto PNG. */
    public static function provenance(string $path): array
    {
        $raw = (string) file_get_contents($path);
        $out = [];
        if (preg_match('#<x:xmpmeta.*?</x:xmpmeta>#s', $raw, $m)) {
            foreach (['CreatorTool' => 'Programa (XMP)', 'CreateDate' => 'Criação (XMP)', 'ModifyDate' => 'Modificação (XMP)', 'DigitalSourceType' => 'Tipo de origem digital', 'Credit' => 'Crédito'] as $tag => $label) {
                if (preg_match('#(?:\w+:' . $tag . '="([^"]+)"|<\w+:' . $tag . '[^>]*>([^<]+)<)#', $m[0], $x)) {
                    $out[$label] = mb_substr(html_entity_decode($x[1] !== '' ? $x[1] : $x[2]), 0, 200);
                }
            }
            $edits = preg_match_all('#stEvt:action#', $m[0]);
            if ($edits) {
                $out['Passos no histórico de edição (XMP)'] = (string) $edits;
            }
        }
        if (str_contains($raw, 'jumbf') && str_contains($raw, 'c2pa')) {
            $out['Content Credentials'] = 'Contém manifesto C2PA. Valide-o em contentcredentials.org/verify';
        }
        if (str_starts_with($raw, "\x89PNG")) {
            $pos = 8;
            $len = strlen($raw);
            while ($pos + 8 <= $len) {
                $size = unpack('N', substr($raw, $pos, 4))[1];
                $type = substr($raw, $pos + 4, 4);
                if (in_array($type, ['tEXt', 'iTXt'], true) && $size < 100000) {
                    [$k, $v] = array_pad(explode("\0", substr($raw, $pos + 8, $size), 2), 2, '');
                    $k = mb_substr(utf8($k), 0, 60);
                    if ($k !== 'XML:com.adobe.xmp') {
                        $out["PNG: $k"] = excerpt(utf8(trim(str_replace("\0", ' ', $v))), 300);
                    }
                }
                $pos += 12 + $size;
                if ($type === 'IEND') {
                    if ($pos < $len) {
                        $out['Dados após o fim da imagem'] = fmt_bytes($len - $pos);
                    }
                    break;
                }
            }
        }
        return $out;
    }

    /**
     * Error Level Analysis: recomprime a JPEG 90 e mede a diferença por blocos.
     * @return array{image:string,mean:float,max:float,ratio:float} image = PNG binário
     */
    public static function ela(GdImage $img): array
    {
        $w = imagesx($img);
        $h = imagesy($img);
        // Recorta em vez de redimensionar: redimensionar destruiria os artefactos de compressão.
        $cw = min($w, 1400);
        $ch = min($h, 1400);
        $src = imagecrop($img, ['x' => intdiv($w - $cw, 2), 'y' => intdiv($h - $ch, 2), 'width' => $cw, 'height' => $ch]);
        ob_start();
        imagejpeg($src, null, 90);
        $re = imagecreatefromstring((string) ob_get_clean());
        $out = imagecreatetruecolor($cw, $ch);
        $blocks = [];
        $max = 0;
        $sum = 0;
        for ($y = 0; $y < $ch; $y++) {
            for ($x = 0; $x < $cw; $x++) {
                $a = imagecolorat($src, $x, $y);
                $b = imagecolorat($re, $x, $y);
                $r = abs((($a >> 16) & 255) - (($b >> 16) & 255));
                $g = abs((($a >> 8) & 255) - (($b >> 8) & 255));
                $l = abs(($a & 255) - ($b & 255));
                $d = $r + $g + $l;
                $sum += $d;
                $max = max($max, $d);
                $key = ($y >> 5) . ':' . ($x >> 5);
                $blocks[$key] = ($blocks[$key] ?? 0) + $d;
                imagesetpixel($out, $x, $y, (min(255, $r * 15) << 16) | (min(255, $g * 15) << 8) | min(255, $l * 15));
            }
        }
        sort($blocks);
        $median = $blocks[intdiv(count($blocks), 2)] ?: 1;
        $p98 = $blocks[(int) floor(count($blocks) * 0.98)] ?? $median;
        ob_start();
        imagepng($out, null, 7);
        return ['image' => (string) ob_get_clean(), 'mean' => round($sum / ($cw * $ch * 3), 2), 'max' => round($max / 3, 1), 'ratio' => round($p98 / $median, 1)];
    }

    /** Características visuais mensuráveis. Não identifica objetos nem pessoas. */
    public static function visual(GdImage $img): array
    {
        $g = self::gray($img, 96, 96);
        $flat = array_merge(...$g);
        $mean = array_sum($flat) / count($flat);
        $var = array_sum(array_map(static fn ($v) => ($v - $mean) ** 2, $flat)) / count($flat);

        $n = 256;
        $sx = (int) max(0, (imagesx($img) - $n) / 2);
        $sy = (int) max(0, (imagesy($img) - $n) / 2);
        $crop = imagecrop($img, ['x' => $sx, 'y' => $sy, 'width' => min($n, imagesx($img)), 'height' => min($n, imagesy($img))]);
        $c = self::gray($crop, imagesx($crop), imagesy($crop));
        $lap = [];
        for ($y = 1; $y < count($c) - 1; $y++) {
            for ($x = 1; $x < count($c[0]) - 1; $x++) {
                $lap[] = $c[$y - 1][$x] + $c[$y + 1][$x] + $c[$y][$x - 1] + $c[$y][$x + 1] - 4 * $c[$y][$x];
            }
        }
        $lm = $lap ? array_sum($lap) / count($lap) : 0;
        $sharp = $lap ? array_sum(array_map(static fn ($v) => ($v - $lm) ** 2, $lap)) / count($lap) : 0;

        $small = imagescale($img, 48, 48);
        $colors = [];
        for ($y = 0; $y < 48; $y++) {
            for ($x = 0; $x < 48; $x++) {
                $p = imagecolorat($small, $x, $y);
                $q = ((($p >> 16) & 0xE0) << 16) | ((($p >> 8) & 0xE0) << 8) | ($p & 0xE0);
                $colors[$q] = ($colors[$q] ?? 0) + 1;
            }
        }
        arsort($colors);
        $palette = [];
        foreach (array_slice($colors, 0, 5, true) as $q => $count) {
            $palette[] = ['hex' => sprintf('#%06x', $q | 0x101010), 'share' => round($count / 2304 * 100)];
        }
        return [
            'luminosidade' => round($mean / 2.55), 'contraste' => round(sqrt($var) / 1.28), 'nitidez' => round($sharp),
            'leitura' => implode('; ', [
                $mean < 60 ? 'imagem escura' : ($mean > 190 ? 'imagem muito clara' : 'exposição equilibrada'),
                sqrt($var) < 25 ? 'baixo contraste' : 'contraste normal',
                $sharp < 60 ? 'zona central pouco nítida' : 'zona central nítida',
            ]),
            'paleta' => $palette,
        ];
    }
}
