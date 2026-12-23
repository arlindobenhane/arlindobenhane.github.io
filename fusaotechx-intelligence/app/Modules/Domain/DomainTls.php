<?php
declare(strict_types=1);

namespace App\Modules\Domain;

use App\Core\Config;
use App\Engines\{CollectContext, Collector};
use App\Services\{NetGuard, SourceException};

final class DomainTls extends Collector
{
    public function slug(): string { return 'domain.tls'; }
    public function module(): string { return 'domain'; }
    public function source(): string { return 'Certificado TLS do servidor'; }

    public function collect(CollectContext $c): void
    {
        $d = $c->value;
        [$pem, $error] = $this->fetch($d, true);
        if (!$pem) {
            [$pem] = $this->fetch($d, false);
        }
        if (!$pem) {
            throw new SourceException(SourceException::UNAVAILABLE, "$d não respondeu com TLS na porta 443" . ($error ? ": $error." : '.'), true);
        }
        $x = openssl_x509_parse($pem);
        $flat = static fn ($v) => is_array($v) ? implode(' / ', $v) : (string) $v;
        $issuer = $flat($x['issuer']['O'] ?? $x['issuer']['CN'] ?? 'desconhecido');
        $subject = $flat($x['subject']['CN'] ?? '');
        $org = $flat($x['subject']['O'] ?? '');
        preg_match_all('/DNS:([^,\s]+)/', $x['extensions']['subjectAltName'] ?? '', $m);
        $sans = array_values(array_unique(array_map('strtolower', $m[1])));
        $days = (int) floor(($x['validTo_time_t'] - time()) / 86400);
        $fp = openssl_x509_fingerprint($pem, 'sha256');
        $url = "https://$d/";

        $c->finding(['title' => "Certificado TLS de $d", 'category' => 'certificado', 'assertion' => 'fact', 'url' => $url,
            'description' => "Emitido por: $issuer\nTitular (CN): $subject" . ($org ? "\nOrganização: $org" : '') . "\nVálido de " . date('d/m/Y', $x['validFrom_time_t']) . ' a ' . date('d/m/Y', $x['validTo_time_t']) . "\nNomes abrangidos: " . implode(', ', array_slice($sans, 0, 30)),
            'data' => ['emissor' => $issuer, 'cn' => $subject, 'organizacao' => $org, 'sha256' => $fp, 'serie' => $x['serialNumberHex'] ?? null, 'dias_restantes' => $days, 'san' => $sans]]);
        if ($error) {
            $c->finding(['title' => 'Certificado não confiável', 'category' => 'alerta', 'assertion' => 'fact', 'severity' => 'medium', 'url' => $url,
                'description' => "A validação do certificado falhou: $error."]);
        } elseif ($days < 15) {
            $c->finding(['title' => "Certificado expira em $days dias", 'category' => 'alerta', 'assertion' => 'fact', 'severity' => 'low', 'url' => $url,
                'description' => 'Se não for renovado, os visitantes verão um aviso de segurança.']);
        }
        $self = $c->self();
        $cert = $c->entity('certificate', 'SHA-256 ' . strtoupper(substr($fp, 0, 16)) . '…', ['sha256' => $fp, 'emissor' => $issuer]);
        $c->relate($self, $cert, 'apresenta certificado', "$d apresenta este certificado na porta 443.", $url);
        foreach (array_slice($sans, 0, 15) as $san) {
            if ($san !== $d && !str_starts_with($san, '*.')) {
                $c->relate($cert, $c->entity('domain', $san), 'abrange', "O certificado inclui $san na lista de nomes alternativos.", $url);
            }
        }
        if ($org) {
            $c->relate($cert, $c->entity('organization', $org), 'emitido para', "A autoridade $issuer validou \"$org\" como titular do certificado.", $url);
        }
    }

    /** @return array{0:?string,1:?string} [PEM, erro] */
    private function fetch(string $host, bool $verify): array
    {
        $ip = NetGuard::resolve($host);
        $ch = curl_init("https://$host/");
        curl_setopt_array($ch, [
            CURLOPT_NOBODY => true, CURLOPT_CERTINFO => true, CURLOPT_CONNECTTIMEOUT => 8, CURLOPT_TIMEOUT => 12, CURLOPT_RETURNTRANSFER => true,
            CURLOPT_SSL_VERIFYPEER => $verify, CURLOPT_SSL_VERIFYHOST => $verify ? 2 : 0, // sem validação só para ler o certificado inválido; nada é enviado
            CURLOPT_USERAGENT => config('app.user_agent'), CURLOPT_PROXY => (string) Config::env('OUTBOUND_PROXY', ''),
        ]);
        if ($ip) {
            curl_setopt($ch, CURLOPT_RESOLVE, ["$host:443:" . (str_contains($ip, ':') ? "[$ip]" : $ip)]);
        }
        curl_exec($ch);
        $error = curl_errno($ch) ? curl_error($ch) : null;
        $info = curl_getinfo($ch, CURLINFO_CERTINFO);
        curl_close($ch);
        return [$error && $verify ? null : ($info[0]['Cert'] ?? null), $error];
    }
}
