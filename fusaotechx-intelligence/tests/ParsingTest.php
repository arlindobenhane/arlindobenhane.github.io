<?php
declare(strict_types=1);

namespace Tests;

use App\Core\Crypto;
use App\Services\{Dns, ImageAnalyzer, IndicatorParser, NetGuard, SourceClient, SourceException, TextIndicators};
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ParsingTest extends TestCase
{
    public static function types(): array
    {
        return [
            ['fusaotech.com', 'domain', 'fusaotech.com'], ['HXXPS://Exemplo[.]org/a', 'url', 'https://exemplo.org/a'], ['8.8.8.8', 'ip', '8.8.8.8'], ['2001:4860:4860::8888', 'ip', '2001:4860:4860::8888'],
            ['Info@Exemplo.ORG', 'email', 'info@exemplo.org'], ['84 123 4567', 'phone', '+258841234567'], ['+351 912 345 678', 'phone', '+351912345678'],
            ['@joao_m', 'username', 'joao_m'], ['octocat', 'username', 'octocat'], ['Maria', 'name', 'Maria'], ['Maria João Tembe', 'name', 'Maria João Tembe'], ['Banco de Moçambique', 'organization', 'Banco de Moçambique'],
            [str_repeat('a1', 32), 'hash', str_repeat('a1', 32)],
        ];
    }

    #[DataProvider('types')]
    public function testDetectsAndNormalizes(string $in, string $type, string $value): void
    {
        self::assertSame(['type' => $type, 'value' => $value], IndicatorParser::normalize('auto', $in));
    }

    public function testRejectsInvalid(): void
    {
        foreach ([['ip', '999.1.1.1'], ['email', 'a@b'], ['phone', '12'], ['url', 'javascript:alert(1)'], ['domain', 'nao dominio'], ['username', 'a/../b']] as [$t, $v]) {
            try {
                IndicatorParser::normalize($t, $v);
                self::fail("$t: $v devia ser recusado");
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testExtractsFromText(): void
    {
        $r = TextIndicators::extract("Contacto: ana@exemplo.org ou +258 84 123 4567.\nVer https://exemplo.org/pagina e 203.0.113.9; hash d41d8cd98f00b204e9800998ecf8427e em 12/03/2026.");
        self::assertContains('ana@exemplo.org', $r['email']);
        self::assertContains('+258841234567', $r['phone']);
        self::assertContains('https://exemplo.org/pagina', $r['url']);
        self::assertContains('203.0.113.9', $r['ip']);
        self::assertContains('d41d8cd98f00b204e9800998ecf8427e', $r['hash']);
    }

    public function testNetGuardBlocksInternalTargets(): void
    {
        foreach (['127.0.0.1', '10.0.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', '::ffff:127.0.0.1', 'fe80::1', 'fd00::1', '64:ff9b::7f00:1', '2002:7f00:1::', '224.0.0.1'] as $ip) {
            self::assertFalse(NetGuard::isPublicIp($ip), $ip);
        }
        self::assertTrue(NetGuard::isPublicIp('8.8.8.8'));
        self::assertTrue(NetGuard::isPublicIp('2001:4860:4860::8888'));
        foreach (['localhost', 'intranet', '127.1', '2130706433', '0x7f.1', 'printer.local', '[::1]'] as $h) {
            try {
                NetGuard::resolve($h);
                self::fail("$h devia ser recusado");
            } catch (SourceException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testRedirectToInternalAddressIsBlocked(): void
    {
        $this->expectException(SourceException::class);
        (new SourceClient())->get('http://169.254.169.254/latest/meta-data/', ['ttl' => 0]);
    }

    public function testReverseDns(): void
    {
        self::assertSame('4.3.2.1.in-addr.arpa', Dns::reverseName('1.2.3.4'));
        self::assertStringStartsWith('8.8.8.8.0.0.0.0', Dns::reverseName('2001:4860:4860::8888'));
    }

    public function testImageHashesSurviveResizing(): void
    {
        $img = imagecreatetruecolor(400, 300);
        mt_srand(7);
        for ($i = 0; $i < 25; $i++) {
            imagefilledellipse($img, mt_rand(0, 400), mt_rand(0, 300), mt_rand(30, 160), mt_rand(30, 160), imagecolorallocate($img, mt_rand(0, 255), mt_rand(0, 255), mt_rand(0, 255)));
        }
        $a = ImageAnalyzer::hashes($img);
        $b = ImageAnalyzer::hashes(imagescale($img, 180, 135));
        imageflip($img, IMG_FLIP_VERTICAL);
        $c = ImageAnalyzer::hashes($img);
        self::assertLessThanOrEqual(6, ImageAnalyzer::distance($a['dhash'], $b['dhash']));
        self::assertGreaterThan(12, ImageAnalyzer::distance($a['dhash'], $c['dhash']));
    }

    public function testCredentialsAreEncryptedAndAuthenticated(): void
    {
        $x = Crypto::encrypt('segredo');
        self::assertStringNotContainsString('segredo', base64_decode($x));
        self::assertSame('segredo', Crypto::decrypt($x));
        $raw = base64_decode($x);
        $raw[30] = chr(ord($raw[30]) ^ 1);
        self::assertNull(Crypto::decrypt(base64_encode($raw)));
    }
}
