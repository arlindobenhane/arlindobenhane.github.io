# FUSÃOTECHX INTELLIGENCE

**Investigar. Correlacionar. Compreender.**

Plataforma web de investigação digital em fontes abertas (OSINT), da FusãoTechX Mz. Recebe nomes, emails, telefones, nomes de utilizador, domínios, IPs, URLs, imagens e documentos; escolhe as fontes, executa as consultas, cruza os resultados e produz um relatório PDF em que tudo tem origem indicada.

- Funciona em alojamento partilhado com cPanel: PHP 8.2+, MySQL 8 ou MariaDB 10.4+, cron.
- Não usa inteligência artificial nem serviços pagos. A análise é um motor de regras em PHP.
- Não inventa resultados. Fontes sem chave mostram `API NÃO CONFIGURADA`; fontes em baixo mostram `FONTE INDISPONÍVEL`.

## Documentação

| Documento | Para quem |
|---|---|
| [Instalação no cPanel](docs/INSTALACAO.md) | Quem instala |
| [Manual do utilizador](docs/MANUAL.md) | Investigadores e administradores |
| [Arquitetura e limitações](docs/ARQUITETURA.md) | Programadores |
| [Acrescentar uma fonte](docs/ADICIONAR-FONTES.md) | Programadores |

## Instalação rápida

1. Obtenha `dist/fusaotechx-intelligence.zip` com `bin/build-release.sh` (exige Composer).
2. Carregue e extraia no cPanel, e aponte o domínio para a pasta `public`.
3. Abra `https://o-seu-dominio/install.php`.

## Desenvolvimento

```bash
composer install
php -S 127.0.0.1:8000 -t public bin/dev-router.php
FTX_TEST_DB="localhost;ftx_test;utilizador;palavra-passe" vendor/bin/phpunit
```

Os testes apagam a base indicada e recusam nomes que não terminem em `_test`. Nenhum teste acede à rede.

## Utilização responsável

A plataforma consulta apenas informação pública ou APIs autorizadas. Não faz reconhecimento facial, não localiza pessoas por telefone, não acede a contas privadas e não contorna autenticação nem CAPTCHA. Em Moçambique, tenha em conta, entre outras, a Lei das Transações Eletrónicas (Lei n.º 3/2017) e o direito constitucional à reserva da vida privada. Confirme os requisitos legais aplicáveis a cada investigação.

## Ferramentas de código aberto

29 projetos do GitHub adaptados para PHP (Sherlock, Maigret, WhatsMyName, Holehe, Subfinder, dnstwist, wafw00f, Retire.js, Gitleaks, SpiderFoot, PhoneInfoga, Unfurl e outros). A lista completa, com licença, forma de uso e o que ficou de fora, está em `config/tools.php` e na página **Ferramentas**.

Os dados convertidos ficam em `resources/oss/` e mantêm a licença de origem: `nomes-whatsmyname.json` e trabalhos derivados dele, CC BY-SA 4.0; `subdominios-abandonados.json`, CC BY 4.0; `tecnologias.json`, `nomes-sherlock-maigret.json`, `segredos.json` e `diretorio.json`, MIT; `bibliotecas.json`, Apache-2.0; `firewalls.json`, BSD-3-Clause; `listas-misp.json` e `emails-descartaveis.txt`, CC0. Das ferramentas GPL foi usada apenas a técnica, sem copiar código. Para atualizar os dados: `bin/importar-dados-github.py`.

## Componentes de terceiros

DomPDF, libphonenumber-for-php, PDF Parser, Bootstrap, Bootstrap Icons, Chart.js, Cytoscape.js, Tesseract.js, Natural Earth (mapa), Archivo e IBM Plex Mono. Todos de código aberto e servidos localmente, sem CDN.
