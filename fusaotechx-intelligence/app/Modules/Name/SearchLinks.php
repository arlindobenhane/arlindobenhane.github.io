<?php
declare(strict_types=1);

namespace App\Modules\Name;

use App\Engines\{CollectContext, Collector};
use App\Services\SourceException;

final class SearchLinks extends Collector
{
    public function slug(): string { return 'web.links'; }
    public function module(): string { return 'name'; }
    public function source(): string { return 'Pesquisa assistida'; }

    public function collect(CollectContext $c): void
    {
        $t = WebSearch::terms($c->type, $c->value);
        $q = rawurlencode($t);
        $links = ['Google' => "https://www.google.com/search?q=$q", 'Bing' => "https://www.bing.com/search?q=$q", 'DuckDuckGo' => "https://duckduckgo.com/?q=$q", 'Google Notícias' => "https://news.google.com/search?q=$q", 'Imagens' => "https://www.google.com/search?udm=2&q=$q",
            'Documentos PDF' => 'https://www.google.com/search?q=' . rawurlencode("$t filetype:pdf"), 'Sites moçambicanos' => 'https://www.google.com/search?q=' . rawurlencode("$t site:mz"), 'Redes sociais' => 'https://www.google.com/search?q=' . rawurlencode("$t (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:x.com)")];
        $c->finding(['title' => 'Consultas preparadas para motores de pesquisa', 'category' => 'manual', 'assertion' => 'unverified',
            'description' => 'Abra-as no browser e registe como evidência o que for relevante. Os motores de pesquisa não permitem consulta automática gratuita.', 'data' => ['ligacoes' => $links]]);
        $c->outcome = SourceException::MANUAL;
        $c->message = count($links) . ' consultas para abrir no browser.';
    }
}
