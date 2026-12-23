<?php
declare(strict_types=1);

namespace Tests;

use App\Core\{DB, HttpException};
use App\Engines\{InvestigationEngine, Rules};
use App\Models\{Finding, Investigation};
use App\Services\{Audit, EvidenceManager, IndicatorParser, SourceException, TaskScheduler};
use PHPUnit\Framework\TestCase;

final class InvestigationTest extends TestCase
{
    private int $user;

    protected function setUp(): void
    {
        DB::q('DELETE FROM source_cache');
        DB::q('DELETE FROM investigations');
        $this->user = self::user('investigator');
        self::login($this->user);
    }

    private static function user(string $role): int
    {
        return DB::insert('users', ['name' => 'Teste', 'email' => bin2hex(random_bytes(6)) . '@example.org', 'password_hash' => 'x', 'role' => $role]);
    }

    private function run_(array $indicators, FakeClient $http): int
    {
        $e = new InvestigationEngine($http);
        $id = $e->create($this->user, ['title' => '', 'objective' => '', 'legal_basis' => 'Teste'], array_map(static fn ($i) => IndicatorParser::normalize(...$i), $indicators));
        for ($n = 0; $n < 400; $n++) {
            DB::q('UPDATE tasks SET available_at = DATE_SUB(NOW(), INTERVAL 1 MINUTE)');
            if (!$e->step($id)) {
                break;
            }
        }
        return $id;
    }

    private static function titles(int $id): array
    {
        return DB::q('SELECT title FROM findings WHERE investigation_id = ?', [$id])->fetchAll(\PDO::FETCH_COLUMN);
    }

    private static function outcome(int $id, string $collector): ?array
    {
        return DB::one('SELECT status, outcome, attempts FROM tasks WHERE investigation_id = ? AND collector = ?', [$id, $collector]);
    }

    private static function domainRoutes(): array
    {
        return FakeClient::dns([
            'example.org|A' => ['93.184.215.14'], 'example.org|MX' => ['10 aspmx.l.google.com.'], 'example.org|NS' => ['ns1.example.net.'],
            '14.215.184.93.in-addr.arpa|PTR' => ['web1.example.net.'],
        ]) + [
            'https://rdap.org/domain/example.org' => ['events' => [['eventAction' => 'registration', 'eventDate' => date('c', time() - 10 * 86400)], ['eventAction' => 'expiration', 'eventDate' => date('c', time() + 355 * 86400)]],
                'nameservers' => [['ldhName' => 'NS1.EXAMPLE.NET']], 'status' => ['active'], 'secureDNS' => ['delegationSigned' => false],
                'entities' => [['roles' => ['registrar'], 'vcardArray' => ['vcard', [['fn', [], 'text', 'Registrar Exemplo']]]], ['roles' => ['registrant'], 'vcardArray' => ['vcard', [['org', [], 'text', 'Exemplo Lda']]]]]],
            'https://crt.sh/' => [['name_value' => "example.org\nvpn.example.org", 'not_before' => '2026-01-02T00:00:00'], ['name_value' => '*.example.org', 'not_before' => '2026-02-02T00:00:00']],
            'https://ipwho.is/' => ['success' => true, 'country' => 'United States', 'country_code' => 'US', 'city' => 'Boston', 'region' => 'MA', 'latitude' => 42.3, 'longitude' => -71.0, 'connection' => ['asn' => 15133, 'isp' => 'Edgecast', 'org' => 'Edgecast']],
            'https://rdap.org/ip/' => ['name' => 'NET-93', 'startAddress' => '93.184.215.0', 'endAddress' => '93.184.215.255', 'country' => 'US', 'entities' => [['roles' => ['registrant'], 'vcardArray' => ['vcard', [['fn', [], 'text', 'Edgecast Inc.']]]]]],
            'https://stat.ripe.net/' => ['data' => ['resource' => '93.184.215.0/24', 'asns' => [['asn' => 15133, 'holder' => 'EDGECAST']]]],
            'https://internetdb.shodan.io/' => ['ports' => [80, 443, 3306], 'vulns' => ['CVE-2024-0001'], 'hostnames' => [], 'cpes' => []],
            'https://feodotracker.abuse.ch/' => [['ip_address' => '93.184.215.14', 'malware' => 'Emotet', 'status' => 'online', 'first_seen' => '2026-01-01']],
            'https://check.torproject.org/' => "1.1.1.1\n2.2.2.2",
            'https://api.xposedornot.com/' => ['breaches' => [['Adobe', 'Canva']]],
            'https://openphish.com/' => "https://mau.example/\n", 'https://raw.githubusercontent.com/openphish/' => "https://mau.example/\n",
        ];
    }

    public function testEmailExpandsToDomainAndIpWithSources(): void
    {
        $id = $this->run_([['auto', 'ana.tembe@example.org']], new FakeClient(self::domainRoutes()));
        $ind = array_column(DB::all('SELECT value, origin, depth FROM indicators WHERE investigation_id = ?', [$id]), null, 'value');
        self::assertSame(1, (int) $ind['example.org']['depth']);
        self::assertSame(2, (int) $ind['93.184.215.14']['depth']);
        $t = self::titles($id);
        foreach (['Presente em 2 fugas de dados conhecidas', 'Registo do domínio example.org', 'AS15133 EDGECAST', 'Servidor de comando de botnet: Emotet', 'Serviços sensíveis expostos: 3306', 'example.org é vulnerável a falsificação de remetente'] as $x) {
            self::assertContains($x, $t);
        }
        self::assertSame(0, (int) DB::val("SELECT COUNT(*) FROM findings WHERE investigation_id = ? AND (source_name = '' OR source_name IS NULL)", [$id]));
        self::assertSame(0, (int) DB::val("SELECT COUNT(*) FROM relations WHERE investigation_id = ? AND (explanation = '' OR source_name = '')", [$id]));
        self::assertSame('review', DB::val('SELECT status FROM investigations WHERE id = ?', [$id]), 'alerta de severidade alta exige revisão');
        self::assertGreaterThan(0, (int) DB::val('SELECT size FROM reports WHERE investigation_id = ?', [$id]));
        self::assertNotContains('username', DB::q('SELECT type FROM indicators WHERE investigation_id = ?', [$id])->fetchAll(\PDO::FETCH_COLUMN), 'nunca expande automaticamente para pessoas');
    }

    public function testUnconfiguredApisAreNeverSimulated(): void
    {
        $http = new FakeClient(self::domainRoutes());
        $id = $this->run_([['ip', '93.184.215.14']], $http);
        foreach (['threat.virustotal', 'threat.abuseipdb', 'threat.shodan'] as $c) {
            self::assertSame(SourceException::NOT_CONFIGURED, self::outcome($id, $c)['outcome']);
        }
        self::assertSame([], preg_grep('/virustotal|abuseipdb|api\.shodan/', $http->calls));
    }

    public function testAllSourcesDownIsPartialAndRetried(): void
    {
        $id = $this->run_([['domain', 'example.org']], new FakeClient());
        self::assertSame('partial', DB::val('SELECT status FROM investigations WHERE id = ?', [$id]));
        self::assertSame(['status' => 'failed', 'outcome' => 'SOURCE UNAVAILABLE'], array_slice(self::outcome($id, 'domain.rdap'), 0, 2));
        self::assertSame(0, (int) DB::val("SELECT COUNT(*) FROM findings WHERE investigation_id = ? AND category <> 'manual'", [$id]), 'sem fontes não há resultados');

        $e = new InvestigationEngine(new FakeClient(self::domainRoutes()));
        self::assertGreaterThan(0, $e->retry($id));
        while ($e->step($id)) {
        }
        self::assertContains('Registo do domínio example.org', self::titles($id));
    }

    public function testTransientErrorIsRetriedThreeTimes(): void
    {
        $id = $this->run_([['domain', 'example.org']], new FakeClient(['https://rdap.org/' => 503] + self::domainRoutes()));
        self::assertSame(3, (int) self::outcome($id, 'domain.rdap')['attempts']);
    }

    public function testQueriesAreCachedAndIndicatorsNotDuplicated(): void
    {
        $http = new FakeClient(self::domainRoutes());
        $this->run_([['domain', 'example.org']], $http);
        $http->calls = [];
        $id = $this->run_([['domain', 'example.org']], $http);
        self::assertSame([], preg_grep('#rdap\.org|crt\.sh#', $http->calls));
        self::assertNull((new InvestigationEngine($http))->addIndicator($id, 'domain', 'example.org'));
    }

    public function testQueueClaimIsExclusiveAndRecovers(): void
    {
        $id = (new InvestigationEngine(new FakeClient()))->create($this->user, ['title' => '', 'objective' => '', 'legal_basis' => ''], [['type' => 'phone', 'value' => '+258841234567']]);
        $a = TaskScheduler::claim($id);
        $b = TaskScheduler::claim($id);
        self::assertNotSame($a['id'], $b['id']);
        DB::q('UPDATE tasks SET locked_at = DATE_SUB(NOW(), INTERVAL 10 MINUTE) WHERE id = ?', [$a['id']]);
        self::assertSame(1, TaskScheduler::releaseStale());
        self::assertSame('pending', DB::val('SELECT status FROM tasks WHERE id = ?', [$a['id']]));
    }

    public function testNameAloneProducesNoIdentityClaim(): void
    {
        $id = $this->run_([['name', 'Maria Tembe'], ['username', 'mtembe']], new FakeClient());
        $a = json_decode(DB::val('SELECT analysis FROM investigations WHERE id = ?', [$id]), true);
        self::assertSame([], $a['facts']);
        self::assertSame([], $a['correlations']['paths']);
        self::assertSame(0, (int) DB::val('SELECT COUNT(*) FROM relations WHERE investigation_id = ?', [$id]));
    }

    public function testRulesDoNotPivotToSharedOrPrivateTargets(): void
    {
        self::assertFalse(Rules::canPivot('domain', 'gmail.com'));
        self::assertFalse(Rules::canPivot('url', 'https://facebook.com/x'));
        self::assertFalse(Rules::canPivot('ip', '192.168.0.1'));
        self::assertFalse(Rules::canPivot('email', 'a@example.org'));
        self::assertTrue(Rules::canPivot('domain', 'example.org'));
    }

    public function testInvestigatorsOnlySeeTheirOwnCases(): void
    {
        $id = $this->run_([['phone', '+258841234567']], new FakeClient());
        $finding = (int) DB::val('SELECT id FROM findings WHERE investigation_id = ?', [$id]);
        self::assertSame($id, (int) Investigation::find($id)['id']);
        self::login(self::user('investigator'));
        foreach ([static fn () => Investigation::find($id), static fn () => Finding::find($finding)] as $f) {
            try {
                $f();
                self::fail('acesso indevido');
            } catch (HttpException $e) {
                self::assertSame(404, $e->status);
            }
        }
        self::login(self::user('viewer'));
        self::assertSame($id, (int) Investigation::find($id)['id']);
        $this->expectExceptionMessage('leitura');
        Investigation::find($id, true);
    }

    private static function login(int $id): void
    {
        $_SESSION = ['uid' => $id, 'uver' => 1];
        (new \ReflectionProperty(\App\Core\Auth::class, 'user'))->setValue(null, null);
    }

    public function testEvidenceTamperingIsDetected(): void
    {
        $id = $this->run_([['phone', '+258841234567']], new FakeClient());
        $ev = DB::one('SELECT * FROM evidence WHERE investigation_id = ?', [$id]);
        self::assertTrue(EvidenceManager::verify($ev));
        DB::q("UPDATE evidence SET content = CONCAT(content, ' ') WHERE id = ?", [$ev['id']]);
        self::assertFalse(EvidenceManager::verify(DB::one('SELECT * FROM evidence WHERE id = ?', [$ev['id']])));
    }

    public function testAuditChainDetectsChanges(): void
    {
        foreach (['a', 'b', 'c'] as $x) {
            Audit::log("teste.$x", $x);
        }
        self::assertNull(Audit::verify());
        $mid = (int) DB::val("SELECT id FROM audit_logs WHERE action = 'teste.b' ORDER BY id DESC LIMIT 1");
        DB::q("UPDATE audit_logs SET target = 'x' WHERE id = ?", [$mid]);
        self::assertSame($mid, Audit::verify());
        DB::q("UPDATE audit_logs SET target = 'b' WHERE id = ?", [$mid]);
    }
}
