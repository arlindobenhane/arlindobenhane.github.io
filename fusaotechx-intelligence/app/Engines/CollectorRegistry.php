<?php
declare(strict_types=1);

namespace App\Engines;

use App\Modules\{Document\DocumentRead, Domain\DomainArchive, Domain\DomainCt, Domain\DomainDns, Domain\DomainMail, Domain\DomainRdap, Domain\DomainTls, Email\EmailLookups, Image\ImageCollectors, Ip\IpLookups, Name\NameLookups, Name\SearchLinks, Name\WebSearch, Phone\PhoneParse, Social\PublicPosts, Threat\ThreatFeeds, Url\PageCollector, Username\ManualProfiles, Username\PlatformProfile, Username\RedditProfile};

/** Catálogo de coletores. Para acrescentar uma fonte: criar a classe, registá-la aqui e citá-la em config/rules.php. */
final class CollectorRegistry
{
    /** @var array<string,Collector>|null */
    private static ?array $all = null;

    /** @return array<string,Collector> */
    public static function all(): array
    {
        if (self::$all !== null) {
            return self::$all;
        }
        $list = [
            new DomainDns(), new DomainRdap(), new DomainTls(), new DomainCt(), new DomainMail(false), new DomainMail(true),
            new DomainArchive('domain'), new DomainArchive('url'), new PageCollector(true), new PageCollector(false),
            new PhoneParse(), new RedditProfile(), new ManualProfiles(), new SearchLinks(),
            new PublicPosts('mastodon'), new PublicPosts('bluesky'), new DocumentRead(false), new DocumentRead(true),
        ];
        foreach ([IpLookups::class, EmailLookups::class, NameLookups::class, WebSearch::class, ThreatFeeds::class, ImageCollectors::class] as $class) {
            foreach (array_keys($class::VARIANTS) as $v) {
                $list[] = new $class($v);
            }
        }
        foreach (array_keys(PlatformProfile::platforms()) as $p) {
            $list[] = new PlatformProfile($p);
        }
        self::$all = [];
        foreach ($list as $c) {
            self::$all[$c->slug()] = $c;
        }
        return self::$all;
    }

    public static function get(string $slug): ?Collector
    {
        return self::all()[$slug] ?? null;
    }
}
