# Arquitetura técnica — FUSÃOTECHX INTELLIGENCE

*Investigar. Correlacionar. Compreender.*

## 1. Princípios

| Princípio | Consequência no código |
|---|---|
| Alojamento partilhado cPanel | PHP 8.2+, MySQL/MariaDB, cron. Sem Node, Docker, Redis, root ou processos permanentes. |
| Sem IA | Interpretação, correlação e análise são regras em PHP (`config/rules.php`, `AnalysisEngine`). Nenhuma chamada a modelos de linguagem. |
| Nada fictício | Cada consulta termina num estado explícito. Um coletor sem chave regista `API NÃO CONFIGURADA` e não produz resultados. |
| Tudo com fonte | `findings`, `relations` e `evidence` têm sempre nome da fonte e data; URL quando existe. |
| Falha isolada | Uma tarefa = um coletor × um indicador. Uma fonte em baixo não afeta as outras. |
| Coincidência ≠ relação | Homónimos e nomes de utilizador iguais geram **hipóteses** na análise, nunca ligações no grafo. |

## 2. Componentes

```
 Browser ──► public/index.php ──► Router ──► Middleware ──► Controller ──► View
                                                                │
                                            ┌───────────────────┴─────────┐
                                            ▼                             ▼
                                   InvestigationEngine            Leitura (Models)
                                            │ classifica, planeia
                                            ▼
 cron/worker.php ────────────► TaskScheduler (fila MySQL) ◄──── /tick (página aberta)
                                            │ reserva 1 tarefa
                                            ▼
                                     OsintEngine ──► Coletor (app/Modules/*)
                                            │             │
                                            │             ▼
                                            │     SourceClient ── cache · quotas · registo · anti-SSRF
                                            ▼
                         findings / entities / relations / evidence
                                            │ pivots (config/rules.php)
                                            ▼
                    CorrelationEngine ─► AnalysisEngine ─► ReportingEngine (PDF)
```

| Componente pedido | Implementação |
|---|---|
| Investigation Engine | `app/Engines/InvestigationEngine.php` |
| OSINT Engine | `app/Engines/OsintEngine.php` + `CollectorRegistry` |
| AI Analysis Engine | `app/Engines/AnalysisEngine.php` — **motor de regras**, por exigência do requisito "zero IA" |
| Análise de imagens | `app/Modules/Image/*`, `app/Services/ImageAnalyzer.php`, OCR no browser |
| Email / Phone / Domain / IP / Social / Threat / Document | `app/Modules/{Email,Phone,Domain,Ip,Username,Social,Threat,Document,Url,Name}` |
| Evidências digitais Manager | `app/Services/EvidenceManager.php` |
| Correlation Engine | `app/Engines/CorrelationEngine.php` |
| Reporting Engine | `app/Engines/ReportingEngine.php` (DomPDF) |
| Task Scheduler | `app/Services/TaskScheduler.php`, `cron/worker.php` |
| API Integration Manager | `app/Services/IntegrationManager.php`, `config/integrations.php` |

## 3. Ciclo de vida de uma investigação

1. O investigador submete indicadores e/ou ficheiros, com finalidade declarada.
2. `IndicatorParser` valida e normaliza cada um (ex.: telefone → E.164, domínio IDN → punycode).
3. `config/rules.php` determina os coletores de cada tipo. Cada par gera uma linha em `tasks`; a chave única `(indicator_id, collector)` impede duplicações.
4. O cron (1×/minuto) e a página aberta executam tarefas. A reserva é um `UPDATE … LIMIT 1` atómico, portanto os dois podem correr em paralelo.
5. Tarefas presas há mais de 5 minutos voltam à fila; falhas transitórias são repetidas até 3 vezes com espera crescente.
6. Indicadores técnicos descobertos (domínio de um email, IP de um domínio) geram novas tarefas até à profundidade configurada (2 por omissão: email → domínio → IP). **Dados de pessoas nunca são expandidos automaticamente**: são apresentados como sugestão.
7. Sem tarefas pendentes: correlação → análise → estado final → relatório PDF automático.

### Estados

`Pendente → Em execução → Concluída | Parcialmente concluída | Falhou | Requer revisão`

- **Parcialmente concluída**: pelo menos uma fonte falhou ou atingiu o limite (a interface mostra `INVESTIGAÇÃO PARCIAL`). Uma API sem chave não torna a investigação parcial: aparece como lacuna na análise.
- **Requer revisão**: existe pelo menos um alerta de severidade alta por confirmar.
- **Failed**: todas as consultas falharam.

### Resultado de cada consulta

`OK` · `SEM RESULTADOS` · `FONTE INDISPONÍVEL` · `API NÃO CONFIGURADA` · `LIMITE ATINGIDO` · `VERIFICAÇÃO MANUAL`

## 4. Modelo de dados

```
users ─┬─< investigations ─┬─< indicators ─< tasks ─< findings ─── evidence ─< evidence_history
       │                   ├─< files
       │                   ├─< entities ═< relations
       │                   ├─< source_log
       │                   └─< reports
       └─< audit_logs (cadeia de hashes)      integrations · source_cache · settings · rate_limits
```

Esquema completo em [`database/database.sql`](../database/database.sql). Eliminar uma investigação elimina em cascata tudo o que lhe pertence; o registo de auditoria permanece.

### Classificação das afirmações

| Interface | `findings.assertion` | Significado |
|---|---|---|
| FACTO CONFIRMADO | `fact` | Resposta direta de fonte autoritativa sobre o indicador (DNS, RDAP, certificado, hash). |
| INDÍCIO | `indication` | Resultado técnico que exige interpretação (reputação, ELA). |
| HIPÓTESE | `hypothesis` | Só produzida pela análise, sempre com a base indicada. |
| NÃO VERIFICADO | `unverified` | Resultado de pesquisa cuja ligação ao alvo não está demonstrada (homónimos, nomes de utilizador). |

## 5. Diretórios

```
app/Core         núcleo MVC (router, BD, sessão, vistas)
app/Controllers  pedidos HTTP            app/Models    acesso a dados
app/Engines      orquestração            app/Services  serviços partilhados
app/Modules      um coletor por fonte    app/Middleware autenticação, CSRF, permissões
config/          app, regras, integrações     database/  esquema SQL
public/          ÚNICA pasta exposta     resources/views  vistas
routes/          tabela de rotas         storage/     carregamentos, evidências, relatórios, logs, cache (privado)
tasks/           rotinas invocadas pelo cron   cron/  pontos de entrada CLI
```

## 6. Fontes externas

### Sem chave
RDAP (rdap.org) · DNS do servidor e DNS-over-HTTPS (dns.google) · TLS direto · crt.sh · Cert Spotter · Internet Archive · ipwho.is · RIPEstat · Shodan InternetDB · Tor Project · Feodo Tracker · OpenPhish · DroneBL/SpamCop · XposedOrNot · Gravatar · Wikipedia · Wikidata · Wikimedia Commons · GDELT · Crossref · ORCID · GLEIF · DuckDuckGo Instant Answer · GitHub · GitLab · Stack Exchange · Hacker News · Mastodon · Bluesky · DEV · Docker Hub · Medium (RSS) · Pinterest (RSS) · TikTok (oEmbed)

Com as ferramentas de código aberto: IPsum · FireHOL · Phishing.Database · StevenBlack hosts · HackerTarget · urlscan.io · GreyNoise Community · SANS ISC · Hudson Rock · keyserver.ubuntu.com · filtros DNS (Quad9, Cloudflare, OpenDNS, CleanBrowsing, AdGuard) · 1220 sites do catálogo de nomes.

O catálogo de nomes corre em 18 tarefas, com 30 pedidos em paralelo cada. Em cada site onde o nome parece existir é feito um segundo pedido com um nome inventado: se também "existir", o site é ignorado.

### Com chave gratuita (opcionais)
VirusTotal · AbuseIPDB · AlienVault OTX · abuse.ch (URLhaus, ThreatFox, MalwareBazaar) · Google Safe Browsing · Shodan · Censys · YouTube Data API · Reddit · GitHub token

### Pesquisa web
- **SearXNG** — metamotor open-source; basta o URL de uma instância que permita JSON. É a via sem custos.
- **Brave Search API** — crédito mensal incluído, mas pode exigir cartão. Opcional.
- **Google Custom Search** foi deliberadamente excluída: fechada a novos clientes e com encerramento anunciado para 1 de janeiro de 2027.

## 7. Limitações e alternativas

| Pedido | Limitação real | Solução adotada |
|---|---|---|
| OCR | O alojamento partilhado não tem Tesseract | Tesseract.js corre **no browser do investigador**; a imagem não sai da plataforma |
| Reconhecimento de objetos/ambientes | Exige um modelo de visão, ou seja IA | Não implementado. Há análise de cor, luz, nitidez e um campo de observações visuais do analista |
| Pesquisa reversa de imagem | Não existe API gratuita geral | Correspondência exata no Wikimedia Commons; comparação com a biblioteca interna; ligação temporária assinada para TinEye, Google Lens e Bing, só por ação explícita |
| Instagram, X | Sem API pública gratuita de perfis | Ligação para verificação manual, marcada `VERIFICAÇÃO MANUAL` |
| Histórico DNS | Dados passivos são comerciais | Via AlienVault OTX (chave gratuita) |
| DKIM | O seletor não é publicado | Testam-se seletores comuns; ausência **não** é apresentada como "sem DKIM" |
| Localização por IP | Imprecisa por natureza | Rotulada "aproximada", nunca associada a uma pessoa |
| Tempo de execução | 30–60 s por pedido PHP | Tarefas curtas; o worker para antes do limite |
| Portas de saída fechadas | Alguns alojamentos bloqueiam DNS/43 | Só HTTPS (443); DNS tem alternativa DoH |

## 8. Fora do âmbito, por desenho

Reconhecimento facial · localização de pessoas por telefone · acesso a contas privadas · contorno de CAPTCHA ou autenticação · interceção · recolha de credenciais.

## 9. Segurança

Argon2id/bcrypt · sessões `HttpOnly`/`SameSite` com regeneração · CSRF em todos os POST · prepared statements reais · escape por omissão nas vistas + CSP sem scripts inline · limites por IP e por conta · credenciais de API em AES-256-GCM · uploads validados por conteúdo, renomeados e fora da raiz pública · proteção SSRF em URLs fornecidos (IPs privados bloqueados, redirecionamentos revalidados) · imagens externas servidas por proxy para não expor o IP do investigador · auditoria encadeada por hash · retenção e cópias de segurança por cron.


Os ficheiros carregados ficam em `storage/evidence`, e não em `public/uploads`, para que nunca possam ser abertos ou executados diretamente pelo servidor web. São entregues por `MediaController`, que confirma as permissões.

`OUTBOUND_PROXY` no `.env` encaminha os pedidos por um proxy HTTP, quando o alojamento o exige. Nesse caso o proxy passa a ser responsável por bloquear endereços internos, e o WHOIS (porta 43) deixa de estar disponível.
