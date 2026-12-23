<?php
declare(strict_types=1);

namespace App\Modules\Name;

use App\Engines\{CollectContext, Collector};

/** Fontes abertas para nomes de pessoas e organizações. */
final class NameLookups extends Collector
{
    public const VARIANTS = ['wikidata' => 'Wikidata', 'wikipedia' => 'Wikipédia', 'news' => 'GDELT (notícias)', 'duckduckgo' => 'DuckDuckGo Instant Answer', 'commons' => 'Wikimedia Commons', 'orcid' => 'ORCID', 'crossref' => 'Crossref', 'gleif' => 'GLEIF (registo LEI)'];
    private const NOTE = 'Correspondência por nome: pode tratar-se de um homónimo.';

    public function __construct(private string $variant)
    {
    }

    public function slug(): string { return 'name.' . $this->variant; }
    public function module(): string { return 'name'; }
    public function source(): string { return self::VARIANTS[$this->variant]; }

    public function collect(CollectContext $c): void
    {
        $this->{$this->variant}($c, $c->value);
    }

    private function wikidata(CollectContext $c, string $n): void
    {
        $api = 'https://www.wikidata.org/w/api.php?';
        $hits = $c->http->json($api . http_build_query(['action' => 'wbsearchentities', 'search' => $n, 'language' => 'pt', 'uselang' => 'pt', 'type' => 'item', 'limit' => 10, 'format' => 'json']))['search'] ?? [];
        if (!$hits) {
            return;
        }
        $ents = $c->http->json($api . http_build_query(['action' => 'wbgetentities', 'ids' => implode('|', array_column($hits, 'id')), 'props' => 'claims', 'format' => 'json']))['entities'] ?? [];
        foreach ($hits as $h) {
            $claim = static fn (string $p) => $ents[$h['id']]['claims'][$p][0]['mainsnak']['datavalue']['value'] ?? null;
            $human = ($claim('P31')['id'] ?? '') === 'Q5';
            if ($c->type === 'name' && !$human) {
                continue;
            }
            $img = $claim('P18');
            $site = $claim('P856');
            $url = "https://www.wikidata.org/wiki/{$h['id']}";
            $c->finding(['title' => $h['label'] ?? $n, 'category' => $human ? 'pessoa' : 'entidade', 'assertion' => 'unverified', 'url' => $url, 'match' => WebSearch::match($n, $h['label'] ?? '') ?? 'Nome alternativo',
                'image' => is_string($img) ? 'https://commons.wikimedia.org/wiki/Special:FilePath/' . rawurlencode($img) . '?width=320' : null,
                'description' => ucfirst($h['description'] ?? 'Sem descrição') . '. ' . self::NOTE, 'data' => ['website' => $site, 'id' => $h['id'], 'pessoa' => $human]]);
            if ($c->type === 'organization' && is_string($site)) {
                $c->relate($c->entity('organization', $h['label'] ?? $n), $c->entity('url', $site), 'website oficial', 'A Wikidata indica este endereço como website oficial.', $url, 'indication');
            }
        }
    }

    private function wikipedia(CollectContext $c, string $n): void
    {
        foreach (['pt', 'en'] as $lang) {
            $r = $c->http->json("https://$lang.wikipedia.org/w/api.php?" . http_build_query(['action' => 'query', 'generator' => 'search', 'gsrsearch' => "\"$n\"", 'gsrlimit' => 6, 'prop' => 'extracts|pageimages|info', 'exintro' => 1, 'explaintext' => 1, 'exsentences' => 3, 'exlimit' => 6, 'piprop' => 'thumbnail', 'pithumbsize' => 320, 'inprop' => 'url', 'format' => 'json', 'formatversion' => 2]));
            foreach ($r['query']['pages'] ?? [] as $p) {
                $m = WebSearch::match($n, $p['title'] . ' ' . ($p['extract'] ?? ''));
                $c->finding(['title' => $p['title'], 'category' => 'pagina', 'assertion' => 'unverified', 'url' => $p['fullurl'] ?? null, 'image' => $p['thumbnail']['source'] ?? null, 'match' => $m ?? 'Mencionado no artigo',
                    'source' => 'Wikipédia (' . $lang . ')', 'description' => excerpt($p['extract'] ?? '', 500), 'data' => ['idioma' => $lang]]);
            }
        }
    }

    private function news(CollectContext $c, string $n): void
    {
        $r = $c->http->get('https://api.gdeltproject.org/api/v2/doc/doc?' . http_build_query(['query' => "\"$n\"", 'mode' => 'artlist', 'format' => 'json', 'maxrecords' => 20, 'sort' => 'datedesc']), ['timeout' => 25]);
        $j = json_decode($r->body, true);
        if (!is_array($j)) {
            $c->none('A GDELT não aceitou o termo: ' . excerpt(strip_tags($r->body), 150));
            return;
        }
        foreach ($j['articles'] ?? [] as $a) {
            $date = \DateTime::createFromFormat('Ymd\THis\Z', $a['seendate'] ?? '');
            $c->finding(['title' => $a['title'] ?: $a['url'], 'category' => 'noticia', 'assertion' => 'unverified', 'url' => $a['url'], 'image' => $a['socialimage'] ?? null, 'match' => WebSearch::match($n, $a['title'] ?? '') ?? 'Mencionado no artigo',
                'description' => 'Publicado em ' . ($a['domain'] ?? '—') . ' (' . ($a['sourcecountry'] ?? '—') . ')' . ($date ? ', recolhido a ' . $date->format('d/m/Y') : '') . '. ' . self::NOTE, 'data' => ['site' => $a['domain'] ?? null, 'data' => $date ? $date->format('Y-m-d') : null, 'lingua' => $a['language'] ?? null]]);
        }
    }

    private function duckduckgo(CollectContext $c, string $n): void
    {
        $j = $c->http->json('https://api.duckduckgo.com/?' . http_build_query(['q' => $n, 'format' => 'json', 'no_html' => 1, 't' => 'ftxi']));
        if (!empty($j['AbstractText'])) {
            $c->finding(['title' => $j['Heading'] ?: $n, 'category' => 'pagina', 'assertion' => 'unverified', 'url' => $j['AbstractURL'] ?? null, 'match' => WebSearch::match($n, $j['Heading'] ?? '') ?? 'Parcial', 'description' => $j['AbstractText'], 'data' => ['origem' => $j['AbstractSource'] ?? null]]);
        }
        foreach (array_slice($j['RelatedTopics'] ?? [], 0, 8) as $t) {
            if (!empty($t['FirstURL']) && ($m = WebSearch::match($n, $t['Text'] ?? ''))) {
                $c->finding(['title' => excerpt($t['Text'], 120), 'category' => 'pagina', 'assertion' => 'unverified', 'url' => $t['FirstURL'], 'match' => $m, 'description' => $t['Text']]);
            }
        }
    }

    private function commons(CollectContext $c, string $n): void
    {
        $r = $c->http->json('https://commons.wikimedia.org/w/api.php?' . http_build_query(['action' => 'query', 'generator' => 'search', 'gsrnamespace' => 6, 'gsrsearch' => "\"$n\" filetype:bitmap", 'gsrlimit' => 12, 'prop' => 'imageinfo', 'iiprop' => 'url|extmetadata', 'iiurlwidth' => 320, 'format' => 'json', 'formatversion' => 2]));
        foreach ($r['query']['pages'] ?? [] as $p) {
            $i = $p['imageinfo'][0] ?? [];
            $x = static fn (string $k) => trim(strip_tags((string) ($i['extmetadata'][$k]['value'] ?? '')));
            $c->finding(['title' => preg_replace('/^(File|Ficheiro):/', '', $p['title']), 'category' => 'imagem', 'assertion' => 'unverified', 'url' => $i['descriptionurl'] ?? null, 'image' => $i['thumburl'] ?? null, 'match' => WebSearch::match($n, $p['title'] . ' ' . $x('ImageDescription')) ?? 'Mencionado na página',
                'description' => excerpt($x('ImageDescription'), 400) . "\nAutor: " . (excerpt($x('Artist'), 120) ?: '—') . "\nLicença: " . ($x('LicenseShortName') ?: '—'), 'data' => ['licenca' => $x('LicenseShortName'), 'autor' => excerpt($x('Artist'), 120), 'data' => $x('DateTimeOriginal')]]);
        }
    }

    private function orcid(CollectContext $c, string $n): void
    {
        $w = preg_split('/\s+/', preg_replace('/[^\p{L}\s\'-]/u', '', $n));
        $q = count($w) > 1 ? 'given-names:"' . $w[0] . '" AND family-name:"' . end($w) . '"' : 'family-name:"' . $w[0] . '"';
        foreach ($c->http->json('https://pub.orcid.org/v3.0/expanded-search/?' . http_build_query(['q' => $q, 'rows' => 10]))['expanded-result'] ?? [] as $p) {
            $name = trim(($p['given-names'] ?? '') . ' ' . ($p['family-names'] ?? ''));
            $c->finding(['title' => $name, 'category' => 'pessoa', 'assertion' => 'unverified', 'url' => "https://orcid.org/{$p['orcid-id']}", 'match' => WebSearch::match($n, $name) ?? 'Parcial',
                'description' => 'Investigador registado. Instituições: ' . (implode(', ', $p['institution-name'] ?? []) ?: 'não indicadas') . '. ' . self::NOTE, 'data' => ['orcid' => $p['orcid-id'], 'instituicoes' => $p['institution-name'] ?? []]]);
        }
    }

    private function crossref(CollectContext $c, string $n): void
    {
        $r = $c->http->json('https://api.crossref.org/works?' . http_build_query(['query.author' => $n, 'rows' => 15, 'select' => 'DOI,title,author,published,container-title,URL']), ['timeout' => 25]);
        foreach ($r['message']['items'] ?? [] as $w) {
            foreach ($w['author'] ?? [] as $a) {
                $name = trim(($a['given'] ?? '') . ' ' . ($a['family'] ?? ''));
                $m = WebSearch::match($n, $name);
                if ($m && $m !== 'Parcial') {
                    $c->finding(['title' => $w['title'][0] ?? $w['DOI'], 'category' => 'documento', 'assertion' => 'unverified', 'url' => $w['URL'] ?? null, 'match' => $m,
                        'description' => "Autor listado: $name. " . ($w['container-title'][0] ?? '') . ' (' . ($w['published']['date-parts'][0][0] ?? 's.d.') . '). ' . self::NOTE, 'data' => ['doi' => $w['DOI'], 'autor' => $name, 'afiliacao' => $a['affiliation'][0]['name'] ?? null]]);
                    break;
                }
            }
        }
    }

    private function gleif(CollectContext $c, string $n): void
    {
        $r = $c->http->json('https://api.gleif.org/api/v1/lei-records?' . http_build_query(['filter[entity.legalName]' => $n, 'page[size]' => 10]), ['headers' => ['Accept' => 'application/vnd.api+json']]);
        foreach ($r['data'] ?? [] as $d) {
            $e = $d['attributes']['entity'] ?? [];
            $name = $e['legalName']['name'] ?? '?';
            $a = $e['legalAddress'] ?? [];
            $c->finding(['title' => $name, 'category' => 'entidade', 'assertion' => 'unverified', 'url' => "https://search.gleif.org/#/record/{$d['id']}", 'match' => WebSearch::match($n, $name) ?? 'Parcial',
                'description' => 'Estado: ' . ($e['status'] ?? '—') . "\nSede: " . implode(', ', array_filter([...($a['addressLines'] ?? []), $a['city'] ?? '', $a['country'] ?? ''])) . "\nRegisto nacional: " . ($e['registeredAs'] ?? '—'),
                'data' => ['lei' => $d['id'], 'pais' => $a['country'] ?? null, 'jurisdicao' => $e['jurisdiction'] ?? null, 'registo' => $e['registeredAs'] ?? null]]);
        }
    }
}
