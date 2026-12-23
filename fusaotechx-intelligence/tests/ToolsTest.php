<?php
declare(strict_types=1);

namespace Tests;

use App\Engines\CollectorRegistry;
use App\Modules\Tools\{Lookalikes, Reputation, SiteScan, UrlDecoder};
use App\Modules\Username\SiteCatalogue;
use App\Services\{HttpResult, OpenData};
use PHPUnit\Framework\TestCase;

final class ToolsTest extends TestCase
{
    public function testEveryRuleAndToolPointsToARegisteredCollector(): void
    {
        $all = CollectorRegistry::all();
        foreach (config('rules.rules') as $r) {
            foreach ($r['run'] as $s) {
                self::assertArrayHasKey($s, $all);
            }
        }
        foreach (config('tools.integradas') as $t) {
            self::assertCount(6, $t);
            foreach ($t[5] as $s) {
                self::assertArrayHasKey($s, $all, $t[0]);
            }
        }
    }

    public function testCataloguePatternsCompileAndExcludeSensitiveSites(): void
    {
        $sites = SiteCatalogue::sites();
        self::assertGreaterThan(1000, count($sites));
        foreach ($sites as $s) {
            self::assertStringContainsString('{account}', $s['u'], $s['n']);
            self::assertDoesNotMatchRegularExpression('/porn|xvideos|onlyfans|grindr|tinder/i', $s['n'] . $s['u']);
            if (!empty($s['r'])) {
                self::assertNotFalse(@preg_match('~' . str_replace('~', '\~', $s['r']) . '~u', 'a'), $s['n']);
            }
        }
        $bad = 0;
        foreach (OpenData::load('segredos') as $r) {
            $bad += (int) (@preg_match('~' . str_replace('~', '\~', $r['r']) . '~', 'a') === false);
        }
        self::assertSame(0, $bad, 'regras do Gitleaks incompatíveis com PCRE');
    }

    public function testVerdictNeedsPositiveProof(): void
    {
        $wmn = ['k' => 'par', 'ec' => 200, 'es' => ['Perfil de'], 'mc' => 404, 'ms' => ['Não existe']];
        self::assertTrue(SiteCatalogue::verdict($wmn, new HttpResult(200, [], 'Perfil de ana')));
        self::assertNull(SiteCatalogue::verdict($wmn, new HttpResult(200, [], 'outra coisa')));
        self::assertFalse(SiteCatalogue::verdict($wmn, new HttpResult(404, [], '')));
        self::assertNull(SiteCatalogue::verdict(['k' => 'codigo'], new HttpResult(403, [], '')));
        self::assertNull(SiteCatalogue::verdict(['k' => 'codigo'], new HttpResult(200, [], '<title>Just a moment...</title>')));
        self::assertFalse(SiteCatalogue::verdict(['k' => 'texto', 'ms' => ['not found']], new HttpResult(200, [], 'user not found')));
    }

    public function testLookalikesUseSeveralTechniques(): void
    {
        $v = Lookalikes::variants('fusaotech.com');
        self::assertSame('outra terminação', $v['fusaotech.net']);
        self::assertArrayHasKey('fusa0tech.com', $v);
        self::assertArrayHasKey('fusaotech-login.com', $v);
        self::assertArrayNotHasKey('fusaotech.com', $v);
        self::assertGreaterThan(8, count(array_unique($v)));
    }

    public function testUrlDecoderReadsDatesAndDestinations(): void
    {
        [$l] = UrlDecoder::decode('https://x.com/jack/status/1212092628029698048');
        self::assertStringContainsString('31/12/2019', $l[0]);
        [$l, $to] = UrlDecoder::decode('https://www.google.com/url?q=https%3A%2F%2Fexemplo.org%2Fa&utm_source=boletim');
        self::assertSame('https://exemplo.org/a', $to);
        self::assertStringContainsString('utm_source=boletim', implode("\n", $l));
        self::assertSame([[], null], UrlDecoder::decode('https://exemplo.org/pagina'));
    }

    public function testDnsFilterAnswersAreParsed(): void
    {
        $q = "\7exemplo\3org\0\0\1\0\1";
        $answer = static fn (string $ip) => "\0\0\x81\x80\0\1\0\1\0\0\0\0$q\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" . inet_pton($ip);
        self::assertTrue(Reputation::blocked($answer('0.0.0.0')));
        self::assertTrue(Reputation::blocked($answer('146.112.61.108')));
        self::assertFalse(Reputation::blocked($answer('93.184.215.14')));
        self::assertTrue(Reputation::blocked("\0\0\x81\x83\0\1\0\0\0\0\0\0$q"));
    }

    public function testListsAndIconHash(): void
    {
        self::assertSame('103.21.244.0/22', OpenData::ipInList('103.21.245.9', ['10.0.0.0/8', '103.21.244.0/22']));
        self::assertNull(OpenData::ipInList('8.8.8.8', ['103.21.244.0/22', '2001:db8::/32']));
        self::assertTrue(OpenData::isDisposableMail('mailinator.com'));
        self::assertFalse(OpenData::isDisposableMail('gmail.com'));
        self::assertSame(-868969266, SiteScan::iconHash('abc'));
    }

    public function testDatabaseReconnectsAfterServerClosesIdleConnection(): void
    {
        $id = \App\Core\DB::val('SELECT CONNECTION_ID()');
        \App\Core\DB::connect(config('app.db'))->exec('KILL ' . (int) $id);
        self::assertSame(7, (int) \App\Core\DB::val('SELECT 7'));
    }
}
