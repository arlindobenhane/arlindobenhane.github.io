<?php
/*
 * Motor de regras: que consultas fazer para cada indicador.
 * for       tipos a que se aplica          if        condição sobre o valor (opcional)
 * run       coletores a executar           priority  menor = primeiro
 * on_pivot  aplica-se também a indicadores descobertos automaticamente
 * why       justificação mostrada ao investigador e no relatório
 */
use App\Engines\Rules;
use App\Services\NetGuard;

$emailDomain = static fn (string $v) => substr(strrchr($v, '@') ?: '@', 1);

return [
    'rules' => [
        // Domínios
        ['for' => 'domain', 'priority' => 10, 'on_pivot' => true, 'run' => ['domain.dns', 'domain.rdap', 'domain.http', 'domain.tls'],
            'why' => 'Estabelecer registo, resolução, certificado e servidor web do domínio.'],
        ['for' => 'domain', 'priority' => 30, 'on_pivot' => true, 'run' => ['domain.mail', 'domain.ct'],
            'why' => 'Avaliar a proteção contra falsificação de email e enumerar subdomínios publicados em certificados.'],
        ['for' => 'domain', 'priority' => 40, 'run' => ['domain.archive', 'web.search', 'web.links'],
            'why' => 'Reconstituir o histórico público e localizar menções.'],
        ['for' => 'domain', 'priority' => 20, 'on_pivot' => true, 'run' => ['threat.openphish', 'threat.virustotal', 'threat.urlhaus', 'threat.threatfox', 'threat.otx', 'threat.safebrowsing'],
            'why' => 'Confrontar o domínio com bases de ameaças.'],

        // Endereços IP
        ['for' => 'ip', 'priority' => 10, 'on_pivot' => true, 'if' => static fn ($v) => NetGuard::isPublicIp($v), 'run' => ['ip.geo', 'ip.rdap', 'ip.asn', 'ip.reverse', 'ip.internetdb'],
            'why' => 'Identificar rede, titular e serviços expostos do endereço.'],
        ['for' => 'ip', 'priority' => 20, 'on_pivot' => true, 'if' => static fn ($v) => NetGuard::isPublicIp($v), 'run' => ['ip.dnsbl', 'ip.tor', 'ip.feodo', 'threat.abuseipdb', 'threat.virustotal', 'threat.urlhaus', 'threat.threatfox', 'threat.otx', 'threat.shodan', 'threat.censys'],
            'why' => 'Procurar denúncias de abuso e listas de bloqueio.'],
        ['for' => 'ip', 'priority' => 10, 'if' => static fn ($v) => !NetGuard::isPublicIp($v), 'run' => ['ip.private'],
            'why' => 'O endereço é privado ou reservado: não existe na Internet pública.'],

        // URLs
        ['for' => 'url', 'priority' => 10, 'run' => ['url.page', 'url.archive'], 'why' => 'Documentar a página, os redirecionamentos e as cópias arquivadas.'],
        ['for' => 'url', 'priority' => 15, 'on_pivot' => true, 'run' => ['threat.openphish', 'threat.virustotal', 'threat.urlhaus', 'threat.threatfox', 'threat.otx', 'threat.safebrowsing'],
            'why' => 'Verificar se o endereço é conhecido por phishing ou malware.'],

        // Hashes
        ['for' => 'hash', 'priority' => 10, 'run' => ['threat.virustotal', 'threat.bazaar', 'threat.threatfox', 'threat.otx'], 'why' => 'Verificar se o ficheiro é conhecido em bases de malware.'],

        // Email
        ['for' => 'email', 'priority' => 5, 'run' => ['email.syntax', 'email.auth'], 'why' => 'Validar o endereço e a configuração de correio do domínio.'],
        ['for' => 'email', 'priority' => 20, 'run' => ['email.exposure', 'email.gravatar', 'web.search', 'web.links'], 'why' => 'Procurar exposições conhecidas, perfil público e menções.'],
        ['for' => 'email', 'priority' => 20, 'if' => static fn ($v) => !Rules::isFreeMail($emailDomain($v)), 'run' => ['threat.openphish'],
            'why' => 'O domínio é próprio: verifica-se também a sua reputação.'],

        // Telefone
        ['for' => 'phone', 'priority' => 5, 'run' => ['phone.parse'], 'why' => 'Validar o número e obter país, tipo e operadora original.'],
        ['for' => 'phone', 'priority' => 20, 'run' => ['web.search', 'web.links'], 'why' => 'Localizar páginas que publicam o número, por exemplo contactos de empresas.'],

        // Usernames
        ['for' => 'username', 'priority' => 10, 'run' => ['username.github', 'username.gitlab', 'username.keybase', 'username.mastodon', 'username.bluesky', 'username.tiktok', 'username.medium', 'username.pinterest', 'username.youtube', 'username.reddit', 'username.stackoverflow', 'username.hackernews', 'username.devto', 'username.dockerhub', 'username.codeberg'],
            'why' => 'Verificar em cada plataforma se existe um perfil público com este identificador.'],
        ['for' => 'username', 'priority' => 30, 'run' => ['social.mastodon', 'social.bluesky'], 'why' => 'Analisar publicações públicas quando a plataforma as disponibiliza por API.'],
        ['for' => 'username', 'priority' => 40, 'run' => ['web.search', 'username.manual'], 'why' => 'Instagram, X e outras redes não têm API pública gratuita: pesquisa web e verificação manual.'],

        // Nomes e organizações
        ['for' => ['name', 'organization'], 'priority' => 10, 'run' => ['name.wikidata', 'name.wikipedia', 'name.news', 'web.search', 'web.documents', 'web.images', 'name.duckduckgo', 'name.commons', 'web.links'],
            'why' => 'Procurar ocorrências públicas, notícias, documentos e imagens, assinalando homónimos.'],
        ['for' => 'name', 'priority' => 20, 'run' => ['name.orcid', 'name.crossref'], 'why' => 'Procurar registos académicos com o mesmo nome.'],
        ['for' => 'organization', 'priority' => 20, 'run' => ['name.gleif'], 'why' => 'Consultar o registo internacional de entidades legais (LEI).'],

        // Ficheiros e texto
        ['for' => 'image', 'priority' => 5, 'run' => ['image.technical', 'image.compare', 'image.forensics', 'image.visual', 'image.commons', 'image.reverse'],
            'why' => 'Extrair metadados e hashes, procurar duplicados e sinais de edição.'],
        ['for' => 'document', 'priority' => 5, 'run' => ['document.read'], 'why' => 'Extrair texto, metadados e indicadores do documento.'],
        ['for' => 'text', 'priority' => 5, 'run' => ['text.extract'], 'why' => 'Identificar indicadores no texto.'],
    ],

    'free_mail' => ['gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'yahoo.com', 'yahoo.com.br', 'yahoo.co.uk', 'ymail.com', 'icloud.com', 'me.com', 'mac.com', 'aol.com', 'proton.me', 'protonmail.com', 'pm.me', 'tutanota.com', 'tuta.com', 'gmx.com', 'gmx.net', 'mail.com', 'zoho.com', 'yandex.com', 'yandex.ru', 'mail.ru', 'sapo.pt', 'hotmail.co.uk', 'outlook.pt', 'uol.com.br', 'bol.com.br', 'terra.com.br', 'fastmail.com', 'hey.com', 'qq.com', '163.com', 'tdm.co.mz', 'tvcabo.co.mz'],

    'disposable_mail' => ['mailinator.com', 'guerrillamail.com', 'sharklasers.com', '10minutemail.com', 'tempmail.com', 'temp-mail.org', 'yopmail.com', 'trashmail.com', 'getnada.com', 'dispostable.com', 'maildrop.cc', 'throwawaymail.com', 'fakeinbox.com', 'mintemail.com', 'mohmal.com', 'emailondeck.com', 'tempail.com', 'moakt.com', 'mail.tm', 'grr.la'],

    'shared_platforms' => ['google.com', 'youtube.com', 'youtu.be', 'facebook.com', 'fb.com', 'instagram.com', 'x.com', 'twitter.com', 'linkedin.com', 'tiktok.com', 'whatsapp.com', 'wa.me', 't.me', 'telegram.org', 'pinterest.com', 'reddit.com', 'github.com', 'github.io', 'gitlab.com', 'medium.com', 'wikipedia.org', 'wikimedia.org', 'wordpress.org', 'wordpress.com', 'blogspot.com', 'blogger.com', 'w3.org', 'schema.org', 'cloudflare.com', 'cloudfront.net', 'amazonaws.com', 'akamai.net', 'gstatic.com', 'googleapis.com', 'jsdelivr.net', 'unpkg.com', 'gravatar.com', 'apple.com', 'microsoft.com', 'windows.net', 'office.com', 'bit.ly', 'goo.gl', 'openxmlformats.org', 'adobe.com', 'creativecommons.org', 'orcid.org', 'doi.org', 'archive.org', 'hostinger.com', 'mozilla.org', 'paypal.com', 'vimeo.com', 'spotify.com'],
];
