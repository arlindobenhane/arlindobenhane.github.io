<?php
declare(strict_types=1);

namespace App\Services;

use App\Core\{DB, HttpException};
use InvalidArgumentException;

/** Guarda ficheiros fora da raiz pública, com nome aleatório e tipo determinado pelo conteúdo. */
final class FileStore
{
    private const TYPES = [
        'image/jpeg' => 'image', 'image/png' => 'image', 'image/webp' => 'image', 'image/gif' => 'image',
        'application/pdf' => 'document', 'text/plain' => 'document', 'text/csv' => 'document',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document' => 'document',
    ];

    /** Converte $_FILES['x'] com múltiplos ficheiros numa lista simples. */
    public static function uploaded(string $field): array
    {
        $f = $_FILES[$field] ?? null;
        if (!$f) {
            return [];
        }
        $list = [];
        foreach ((array) $f['name'] as $i => $name) {
            $error = ((array) $f['error'])[$i];
            if ($error === UPLOAD_ERR_NO_FILE) {
                continue;
            }
            $list[] = ['name' => (string) $name, 'tmp' => ((array) $f['tmp_name'])[$i], 'error' => $error];
        }
        return $list;
    }

    /** @return array{kind:string,mime:string} */
    public static function inspect(array $file): array
    {
        $name = excerpt($file['name'], 60);
        if ($file['error'] !== UPLOAD_ERR_OK) {
            throw new InvalidArgumentException("\"$name\" não foi recebido: " . ($file['error'] <= 2 ? 'excede o tamanho aceite pelo servidor.' : 'o envio foi interrompido.'));
        }
        $size = filesize($file['tmp']);
        if ($size === 0 || $size > config('app.upload_max')) {
            throw new InvalidArgumentException("\"$name\" está vazio ou excede " . fmt_bytes(config('app.upload_max')) . '.');
        }
        $mime = (new \finfo(FILEINFO_MIME_TYPE))->file($file['tmp']) ?: '';
        if ($mime === 'application/zip' || $mime === 'application/octet-stream') {
            $zip = new \ZipArchive();
            if ($zip->open($file['tmp'], \ZipArchive::RDONLY) === true) {
                if ($zip->locateName('word/document.xml') !== false) {
                    $mime = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
                }
                $zip->close();
            }
        }
        if ($mime === 'application/csv' || $mime === 'text/html') {
            $mime = 'text/plain'; // é lido e servido apenas como texto
        }
        $kind = self::TYPES[$mime] ?? null;
        if (!$kind) {
            throw new InvalidArgumentException("\"$name\" tem um formato não suportado ($mime). Aceites: JPG, PNG, WEBP, GIF, PDF, DOCX, TXT e CSV.");
        }
        if ($kind === 'image') {
            $dim = @getimagesize($file['tmp']);
            if (!$dim || $dim[0] * $dim[1] > 60_000_000) {
                throw new InvalidArgumentException("\"$name\" não é uma imagem legível ou excede 60 megapíxeis.");
            }
        }
        return ['kind' => $kind, 'mime' => $mime];
    }

    public static function store(array $file, array $info, int $investigationId, bool $isUpload = true): int
    {
        $rel = 'evidence/' . $investigationId . '/' . bin2hex(random_bytes(16)) . '.bin';
        $dest = storage_path($rel);
        if (!is_dir(dirname($dest)) && !mkdir(dirname($dest), 0750, true) && !is_dir(dirname($dest))) {
            throw new HttpException(500, 'Sem permissão de escrita em storage/evidence.');
        }
        $ok = $isUpload ? move_uploaded_file($file['tmp'], $dest) : copy($file['tmp'], $dest);
        if (!$ok) {
            throw new HttpException(500, 'Não foi possível guardar o ficheiro.');
        }
        @chmod($dest, 0640);
        return DB::insert('files', [
            'investigation_id' => $investigationId, 'kind' => $info['kind'],
            'original_name' => mb_substr(basename(utf8($file['name'])), 0, 255), 'stored_path' => $rel, 'mime' => $info['mime'],
            'size' => filesize($dest), 'sha256' => hash_file('sha256', $dest), 'sha1' => hash_file('sha1', $dest), 'md5' => hash_file('md5', $dest),
        ]);
    }

    public static function deleteInvestigation(int $id): void
    {
        foreach (glob(storage_path("evidence/$id/*")) ?: [] as $f) {
            @unlink($f);
        }
        @rmdir(storage_path("evidence/$id"));
        foreach (DB::all('SELECT filename FROM reports WHERE investigation_id = ?', [$id]) as $r) {
            @unlink(storage_path('reports/' . basename($r['filename'])));
        }
    }
}
