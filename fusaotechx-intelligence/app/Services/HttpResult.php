<?php
declare(strict_types=1);

namespace App\Services;

final class HttpResult
{
    /** @param array<string,string> $headers nomes em minúsculas */
    public function __construct(
        public readonly int $status,
        public readonly array $headers,
        public readonly string $body,
        public readonly string $url = '',
        public readonly array $redirects = [],
        public readonly bool $cached = false,
    ) {
    }

    public function json(): array
    {
        $data = json_decode($this->body, true);
        if (!is_array($data)) {
            throw new SourceException(SourceException::UNAVAILABLE, 'A fonte devolveu uma resposta que não é JSON válido.');
        }
        return $data;
    }
}
