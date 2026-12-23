<?php
declare(strict_types=1);

namespace App\Services;

use Smalot\PdfParser\{Config as PdfConfig, Parser};
use ZipArchive;

/** Lê texto e metadados. O conteúdo é tratado como dados: nada do ficheiro é executado. */
final class DocumentReader
{
    /** @return array{text:string,meta:array<string,string>,warnings:string[]} */
    public static function read(string $path, string $mime): array
    {
        return match (true) {
            $mime === 'application/pdf' => self::pdf($path),
            str_contains($mime, 'wordprocessingml') => self::docx($path),
            str_starts_with($mime, 'text/') => ['text' => utf8((string) file_get_contents($path, false, null, 0, 2_000_000)), 'meta' => [], 'warnings' => []],
            default => throw new SourceException(SourceException::UNAVAILABLE, 'Formato de documento não suportado.'),
        };
    }

    private static function pdf(string $path): array
    {
        $raw = (string) file_get_contents($path);
        $warnings = [];
        foreach (['/JavaScript' => 'Contém JavaScript embutido', '/Launch' => 'Contém ação para lançar programas', '/EmbeddedFile' => 'Contém ficheiros anexados', '/OpenAction' => 'Executa uma ação ao abrir'] as $needle => $label) {
            if (preg_match('#' . $needle . '\b#', $raw)) {
                $warnings[] = $label;
            }
        }
        $updates = substr_count($raw, '%%EOF');
        if ($updates > 1) {
            $warnings[] = "O ficheiro tem $updates marcas de fim: foi gravado em várias passagens (edição incremental, assinatura ou linearização)";
        }
        unset($raw);
        try {
            $cfg = new PdfConfig();
            $cfg->setRetainImageContent(false);
            $cfg->setDecodeMemoryLimit(64 * 1024 * 1024);
            $pdf = (new Parser([], $cfg))->parseFile($path);
            $meta = [];
            foreach ($pdf->getDetails() as $k => $v) {
                $v = is_array($v) ? implode(', ', array_filter($v, 'is_scalar')) : (string) $v;
                if ($v !== '') {
                    $meta[(string) $k] = mb_substr(utf8($v), 0, 500);
                }
            }
            $text = utf8($pdf->getText());
        } catch (\Throwable $e) {
            throw new SourceException(SourceException::UNAVAILABLE, 'Não foi possível ler o PDF: pode estar cifrado ou danificado.');
        }
        if (trim($text) === '') {
            $warnings[] = 'Sem camada de texto: é provavelmente uma digitalização. Carregue as páginas como imagem e use o OCR';
        }
        return ['text' => $text, 'meta' => $meta, 'warnings' => $warnings];
    }

    private static function docx(string $path): array
    {
        $zip = new ZipArchive();
        if ($zip->open($path, ZipArchive::RDONLY) !== true) {
            throw new SourceException(SourceException::UNAVAILABLE, 'O documento DOCX está danificado.');
        }
        $total = 0;
        $warnings = [];
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $s = $zip->statIndex($i);
            $total += $s['size'];
            if (str_ends_with($s['name'], 'vbaProject.bin')) {
                $warnings[] = 'Contém macros VBA (não executadas)';
            }
            if (str_contains($s['name'], 'embeddings/')) {
                $warnings[] = 'Contém objeto incorporado: ' . basename($s['name']);
            }
        }
        if ($total > 150 * 1024 * 1024) {
            $zip->close();
            throw new SourceException(SourceException::UNAVAILABLE, 'Documento recusado: o conteúdo descomprimido é excessivo.');
        }
        $text = '';
        foreach (['word/document.xml', 'word/footnotes.xml', 'word/comments.xml'] as $part) {
            $xml = $zip->getFromName($part);
            if ($xml !== false) {
                $xml = preg_replace(['#</w:p>#', '#<w:tab/>#', '#<w:br/>#', '#</w:tc>#'], ["\n", "\t", "\n", "\t"], $xml);
                $text .= html_entity_decode(strip_tags($xml), ENT_QUOTES | ENT_XML1, 'UTF-8') . "\n";
            }
        }
        $rels = (string) $zip->getFromName('word/_rels/document.xml.rels') . (string) $zip->getFromName('word/_rels/settings.xml.rels');
        preg_match_all('/Target="(https?:[^"]+)"/i', $rels, $m);
        foreach (array_unique($m[1]) as $u) {
            $text .= "\n" . html_entity_decode($u, ENT_QUOTES | ENT_XML1);
        }
        if (preg_match('/attachedTemplate"[^>]*Target="https?:/i', $rels)) {
            $warnings[] = 'Carrega um modelo remoto ao abrir, técnica usada em ataques';
        }
        $meta = [];
        foreach (['docProps/core.xml', 'docProps/app.xml'] as $part) {
            $xml = $zip->getFromName($part);
            if ($xml && !str_contains($xml, '<!DOCTYPE') && ($sx = @simplexml_load_string($xml, options: LIBXML_NONET))) {
                foreach ($sx->xpath('//*[not(*)]') ?: [] as $node) {
                    $v = trim((string) $node);
                    if ($v !== '') {
                        $meta[$node->getName()] = mb_substr($v, 0, 500);
                    }
                }
            }
        }
        $zip->close();
        return ['text' => $text, 'meta' => $meta, 'warnings' => array_values(array_unique($warnings))];
    }
}
