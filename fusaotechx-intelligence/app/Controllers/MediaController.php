<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\{Crypto, DB, HttpException, Request, Response};
use App\Models\{Finding, Investigation};
use App\Services\{Audit, MediaProxy};

final class MediaController
{
    /** Ficheiro original. Só imagens são mostradas no browser; o resto é sempre descarregado. */
    public function file(string $id): string
    {
        $f = DB::one('SELECT * FROM files WHERE id = ?', [$id]) ?? throw new HttpException(404, 'Ficheiro não encontrado.');
        Investigation::find((int) $f['investigation_id']);
        session_write_close();
        Response::file(storage_path($f['stored_path']), $f['mime'], $f['original_name'], $f['kind'] !== 'document' && Request::str('download') !== '1');
    }

    public function thumbnail(string $findingId): string
    {
        $f = Finding::find((int) $findingId);
        session_write_close();
        $path = $f['image_url'] ? MediaProxy::thumbnail($f['image_url']) : null;
        if (!$path) {
            throw new HttpException(404, 'Imagem indisponível.');
        }
        Response::file($path, 'image/jpeg', 'miniatura.jpg', true);
    }

    /** Cria a ligação temporária e devolve o endereço do motor de pesquisa reversa. */
    public function reverse(string $id): string
    {
        $f = DB::one("SELECT * FROM files WHERE id = ? AND kind = 'image'", [$id]) ?? throw new HttpException(404, 'Imagem não encontrada.');
        $inv = Investigation::find((int) $f['investigation_id'], true);
        $base = config('app.url');
        if (!$base || !str_starts_with($base, 'https://')) {
            throw new HttpException(422, 'Defina APP_URL com o endereço público https da plataforma: o motor externo precisa de o alcançar.');
        }
        $exp = time() + 900;
        $u = rawurlencode("$base/share/$id/$exp/" . Crypto::sign("share|$id|$exp"));
        $engines = ['tineye' => "https://tineye.com/search?url=$u", 'lens' => "https://lens.google.com/uploadbyurl?url=$u", 'bing' => "https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:$u"];
        $engine = Request::str('engine');
        $target = $engines[$engine] ?? throw new HttpException(422, 'Motor desconhecido.');
        Audit::log('image.shared', $inv['reference'], ['motor' => $engine, 'ficheiro' => $f['original_name'], 'expira' => date('c', $exp)]);
        Response::json(['url' => $target]);
    }

    /** Acesso público temporário, autorizado apenas pela assinatura. */
    public function share(string $id, string $exp, string $sig): string
    {
        if (!ctype_digit($exp) || (int) $exp < time() || !hash_equals(Crypto::sign("share|$id|$exp"), $sig)) {
            throw new HttpException(404, 'Ligação expirada.');
        }
        $f = DB::one("SELECT * FROM files WHERE id = ? AND kind = 'image'", [$id]) ?? throw new HttpException(404, 'Ligação expirada.');
        Response::file(storage_path($f['stored_path']), $f['mime'], 'imagem', true);
    }
}
