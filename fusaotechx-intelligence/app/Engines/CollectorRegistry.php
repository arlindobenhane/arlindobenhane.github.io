<?php
declare(strict_types=1);

namespace App\Engines;

use App\Modules\{Document\DocumentRead, Domain\DomainArchive, Domain\DomainCt, Domain\DomainDns, Domain\DomainMail, Domain\DomainRdap, Domain\DomainTls, Email\EmailLookups, Email\RegisteredSites, Image\ImageCollectors, Ip\IpLookups, Name\NameLookups, Name\SearchLinks, Name\WebSearch, Phone\PhoneParse, Social\PublicPosts, Threat\ThreatFeeds, Tools\ContactTools, Tools\GithubTrail, Tools\Lookalikes, Tools\MailSecurity, Tools\Reputation, Tools\SiteContent, Tools\SiteScan, Tools\Subdomains, Tools\UrlDecoder, Url\PageCollector, Username\ManualProfiles, Username\PlatformProfile, Username\RedditProfile, Username\SiteCatalogue};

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
            new RegisteredSites(), new GithubTrail(true), new GithubTrail(false), new Lookalikes(), new MailSecurity(), new UrlDecoder(),
        ];
        foreach ([IpLookups::class, EmailLookups::class, NameLookups::class, WebSearch::class, ThreatFeeds::class, ImageCollectors::class, Subdomains::class, SiteScan::class, SiteContent::class, Reputation::class, ContactTools::class] as $class) {
            foreach (array_keys($class::VARIANTS) as $v) {
                $list[] = new $class($v);
            }
        }
        foreach (array_keys(PlatformProfile::platforms()) as $p) {
            $list[] = new PlatformProfile($p);
        }
        for ($b = 1; $b <= SiteCatalogue::BATCHES; $b++) {
            $list[] = new SiteCatalogue($b);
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
