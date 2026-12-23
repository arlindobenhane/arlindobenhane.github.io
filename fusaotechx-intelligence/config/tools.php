<?php
/*
 * Ferramentas de código aberto do GitHub. Página "Ferramentas" e créditos.
 * integradas: [nome, repositório, licença, tipo de uso, o que faz aqui, coletores]
 *   uso: dados   = usa a base de dados do projeto, convertida para PHP
 *        codigo  = algoritmo do projeto reescrito em PHP a partir do código original
 *        metodo  = mesma técnica, programada de raiz (nenhum código copiado)
 * cobertas: a função já existe na plataforma por outra via.   excluidas: não foram incluídas, com o motivo.
 */
return [
    'integradas' => [
        ['Sherlock', 'sherlock-project/sherlock', 'MIT', 'dados', 'Procura um nome de utilizador em centenas de sites.', ['username.sites1']],
        ['Maigret', 'soxoj/maigret', 'MIT', 'dados', 'Acrescenta fóruns, comunidades e sites de vários países à procura do nome.', ['username.sites1']],
        ['WhatsMyName', 'WebBreacher/WhatsMyName', 'CC BY-SA 4.0', 'dados', 'Catálogo mais rigoroso de sites com perfis públicos por nome de utilizador.', ['username.sites1']],
        ['gitrecon', 'GONZOsint/gitrecon', 'GPL-3.0', 'metodo', 'Descobre código público assinado por um email ou conta GitHub.', ['email.github', 'username.commits']],
        ['Subfinder', 'projectdiscovery/subfinder', 'MIT', 'codigo', 'Lista subdomínios a partir de seis fontes públicas e diz quais estão ativos.', ['subdomains.passive']],
        ['dnsrecon', 'darkoperator/dnsrecon', 'GPL-2.0', 'metodo', 'Testa no DNS os nomes que as organizações costumam usar e os serviços anunciados.', ['subdomains.common']],
        ['can-i-take-over-xyz', 'EdOverflow/can-i-take-over-xyz', 'CC BY 4.0', 'dados', 'Encontra subdomínios abandonados que terceiros podem ocupar.', ['subdomains.abandoned']],
        ['dnstwist', 'elceef/dnstwist', 'Apache-2.0', 'codigo', 'Encontra domínios parecidos, usados para imitar uma organização.', ['domain.lookalikes']],
        ['checkdmarc', 'domainaware/checkdmarc', 'Apache-2.0', 'codigo', 'Dá uma nota de A a E à proteção contra emails falsificados.', ['domain.mailgrade']],
        ['wappalyzergo', 'projectdiscovery/wappalyzergo', 'MIT', 'dados', 'Reconhece as tecnologias com que um site foi construído.', ['site.stack']],
        ['wafw00f', 'EnableSecurity/wafw00f', 'BSD-3-Clause', 'dados', 'Reconhece a firewall ou CDN que protege o site, sem enviar ataques.', ['site.firewall']],
        ['Retire.js', 'RetireJS/retire.js', 'Apache-2.0', 'dados', 'Encontra bibliotecas JavaScript antigas com falhas conhecidas.', ['site.libraries']],
        ['Gitleaks', 'gitleaks/gitleaks', 'MIT', 'dados', 'Encontra credenciais esquecidas no código público do site. Nunca guarda o valor.', ['site.secrets']],
        ['LinkFinder', 'GerbenJavado/LinkFinder', 'MIT', 'metodo', 'Lê no código os caminhos internos e os serviços externos do site.', ['site.endpoints']],
        ['FavFreak', 'devanshbatham/FavFreak', 'MIT', 'metodo', 'Identifica o ícone do site para encontrar cópias e servidores do mesmo dono.', ['site.favicon']],
        ['Photon', 's0md3v/Photon', 'GPL-3.0', 'metodo', 'Percorre as páginas de contacto e recolhe emails, telefones e documentos.', ['content.crawl']],
        ['gau', 'lc/gau', 'MIT', 'metodo', 'Recupera endereços antigos do site no arquivo da Internet.', ['content.archived']],
        ['metagoofil', 'opsdisk/metagoofil', 'GPL-3.0', 'metodo', 'Reúne os documentos que o site publicou, para ler autor e datas.', ['content.archived']],
        ['SpiderFoot', 'smicallef/spiderfoot', 'MIT', 'codigo', 'Onze fontes de reputação: listas de ataques, filtros DNS, GreyNoise, SANS, urlscan, PGP e sites vizinhos.', ['open.iplists', 'open.filters', 'open.greynoise', 'open.isc', 'open.neighbours', 'content.urlscan', 'contact.pgp']],
        ['IPsum', 'stamparm/ipsum', 'Unlicense', 'dados', 'Diz em quantas listas negras está um endereço IP.', ['open.iplists']],
        ['FireHOL IP Lists', 'firehol/blocklist-ipsets', 'Licença de cada lista', 'dados', 'Redes e endereços usados em ataques, atualizados todos os dias.', ['open.iplists']],
        ['Phishing.Database', 'Phishing-Database/Phishing.Database', 'MIT', 'dados', 'Domínios de phishing confirmados como ativos.', ['open.domainlists']],
        ['StevenBlack hosts', 'StevenBlack/hosts', 'MIT', 'dados', 'Domínios de publicidade, rastreio e malware.', ['open.domainlists']],
        ['MISP warninglists', 'MISP/misp-warninglists', 'CC0 1.0', 'dados', 'Reconhece nuvens, VPN, Tor, encurtadores e universidades, para evitar conclusões erradas.', ['open.context']],
        ['disposable-email-domains', 'disposable-email-domains/disposable-email-domains', 'CC0 1.0', 'dados', 'Reconhece mais de 12 mil serviços de email temporário.', ['email.syntax']],
        ['Holehe', 'megadose/holehe', 'GPL-3.0', 'metodo', 'Diz em que sites um email já tem conta. Só usa verificações que não avisam o titular.', ['email.sites']],
        ['PhoneInfoga', 'sundowndev/phoneinfoga', 'GPL-3.0', 'metodo', 'Prepara pesquisas com todas as formas de escrever um número.', ['contact.phone']],
        ['Unfurl', 'obsidianforensics/unfurl', 'Apache-2.0', 'codigo', 'Lê a data de publicação, o destino real e o rastreio dentro de um endereço.', ['url.decode']],
        ['OSINT Framework', 'lockfale/OSINT-Framework', 'MIT', 'dados', 'Diretório de ferramentas externas, organizado por tema, nesta página.', []],
    ],
    'cobertas' => [
        ['Blackbird, Nexfil e Social Analyzer', 'Procuram nomes de utilizador. Já é feito com os catálogos Sherlock, Maigret e WhatsMyName.'],
        ['Sublist3r, Amass e theHarvester', 'Listam subdomínios e contactos. Já é feito com o Subfinder e o Photon.'],
        ['waybackurls', 'Endereços arquivados. Já é feito com o método do gau.'],
        ['h8mail e Mosint', 'Fugas de dados de um email. Já é feito com a XposedOrNot e a Hudson Rock.'],
        ['humble e shcheck', 'Cabeçalhos de segurança. Já fazem parte da análise do website.'],
        ['testssl.sh', 'Certificado do site. A plataforma lê o certificado, mas não testa todas as cifras.'],
        ['ExifTool e Sherloq', 'Metadados e sinais de edição. Já fazem parte da análise de imagens.'],
        ['TruffleHog e SecretFinder', 'Credenciais expostas. Já é feito com as regras do Gitleaks.'],
        ['WhatWeb', 'Tecnologias do site. Já é feito com a base do wappalyzergo.'],
        ['Subjack', 'Subdomínios abandonados. Já é feito com a base can-i-take-over-xyz.'],
        ['Socialscan', 'Contas registadas com um email ou nome. Já é feito com o Holehe e os catálogos de nomes.'],
        ['recon-ng', 'Conjunto de módulos de recolha. As mesmas fontes já são consultadas.'],
    ],
    'excluidas' => [
        ['GHunt, Toutatis, Osintgram e Instaloader', 'Exigem iniciar sessão com uma conta pessoal ou contornar limites do Google e do Instagram. A conta pode ser bloqueada.'],
        ['Recuperação de conta do Holehe', 'Alguns sites enviam uma mensagem ao titular quando alguém pede a recuperação. Essa parte ficou desligada.'],
        ['Nmap, Nuclei e sqlmap', 'Atacam ou varrem servidores alheios. Só são legais com autorização escrita e não correm neste alojamento.'],
        ['cloud_enum', 'Tenta adivinhar armazenamentos privados na nuvem.'],
        ['face_recognition', 'Identificação de pessoas pelo rosto, excluída pelas regras deste projeto.'],
    ],
];
