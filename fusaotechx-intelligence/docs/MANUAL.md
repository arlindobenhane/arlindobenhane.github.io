# Manual do utilizador

## Iniciar uma investigação

1. **Nova investigação.** Escreva um elemento por linha. Com *Reconhecer tipo*, a plataforma identifica emails, telefones, domínios, IPs, URLs e hashes. Nomes de organizações e nomes de utilizador ambíguos devem ser escolhidos à mão.
2. Junte fotografias (JPG, PNG, WEBP, GIF) ou documentos (PDF, DOCX, TXT, CSV).
3. Indique a finalidade e confirme a autorização. Ficam no relatório e na auditoria.
4. **INICIAR INVESTIGAÇÃO.** Acompanhe em *Plano e fontes*. Com o cron ativo, pode fechar a página.

Quantos mais elementos ligados entre si fornecer, melhor é a correlação. Um nome sozinho devolve homónimos.

## Ler os resultados

| Classificação | Significado |
|---|---|
| Facto confirmado | Resposta direta de uma fonte autoritativa: DNS, registo, certificado, hash |
| Indício | Resultado técnico que exige interpretação |
| Hipótese | Dedução das regras, sempre com a base escrita |
| Não verificado | Encontrado numa pesquisa; a ligação ao alvo não está demonstrada |

Um perfil com o mesmo nome de utilizador **não prova** que pertence à mesma pessoa. A localização de um IP é a zona do operador.

| Mensagem | Significado |
|---|---|
| `SEM RESULTADOS` | A fonte respondeu e não tem registo |
| `FONTE INDISPONÍVEL` | A fonte não respondeu. Use *Repetir consultas* mais tarde |
| `API NÃO CONFIGURADA` | Falta a chave em Integrações |
| `LIMITE ATINGIDO` | Limite da fonte ou o que definiu |
| `VERIFICAÇÃO MANUAL` | Requer que abra a ligação e verifique |
| `INVESTIGAÇÃO PARCIAL` | Uma ou mais fontes falharam |

## Separadores do caso

- **Análise.** Resumo, factos, indícios, hipóteses, contradições, lacunas, caminhos entre elementos e próximas consultas sugeridas. A plataforma nunca investiga automaticamente outras pessoas: sugere, e a decisão é sua.
- **Resultados.** Filtre, marque como relevante, descarte ou registe como evidência. Alertas de severidade alta deixam o caso em *Requer revisão* até serem confirmados.
- **Relações.** Toque numa entidade ou ligação para ver a explicação e a fonte.
- **Evidências.** Cada uma tem identificador, fonte, datas, SHA-256, observações e histórico. *Verificar integridade* recalcula o hash.
- **Relatórios.** O primeiro é automático. Gere outro depois de rever os resultados.

## Ferramentas
A página **Ferramentas** mostra as ferramentas de código aberto que a plataforma usa, as que ficaram de fora e porquê, e um diretório pesquisável de sites externos. As integradas correm sozinhas: basta criar a investigação.

Na procura por nome de utilizador, "sem resposta conclusiva" quer dizer que o site bloqueou ou limitou o pedido. Não significa que o perfil não existe.

Na pesquisa por email, a verificação do Holehe pergunta a vários sites se o endereço já tem conta. O email é enviado a esses sites, mas o titular não recebe nenhuma mensagem. A recuperação de palavra-passe não é usada, porque avisa o titular. Os sites consultados estão em `config/email_sites.php`.

## Imagens

São extraídos metadados, coordenadas, hashes, sinais de edição e características visuais. A plataforma **não reconhece objetos nem pessoas**: escreva o que observa nas observações da evidência.

- **OCR.** Botão *Ler texto*. Corre no seu browser e a imagem não é enviada a terceiros.
- **Pesquisa reversa.** Os botões TinEye, Google Lens e Bing criam uma ligação válida por 15 minutos para esse serviço ler a imagem. Nesse momento a imagem **é transmitida a terceiros**: não use com material sensível. Requer que a plataforma esteja num endereço público.

## Assistente de análise

É um assistente baseado em regras, sem inteligência artificial. Mostra o que se confirma, o que falta e o que consultar a seguir, com a justificação de cada linha.

## Administração

- **Perfis.** *Investigador* vê e altera os seus casos. *Leitura* vê todos sem alterar. *Administrador* tem acesso total.
- **Integrações.** As chaves são cifradas. Defina um limite diário para não esgotar quotas gratuitas. A mais útil é **SearXNG**, que ativa a pesquisa web: precisa do endereço de uma instância com formato JSON ativo. As instâncias públicas raramente o permitem; o mais fiável é instalar a sua (exige VPS) ou pedir acesso ao operador.
- **Definições.** Profundidade de expansão, retenção, contas e cópias de segurança.
- **Registo de auditoria.** Registo encadeado por hash. *Verificar cadeia* deteta alterações.
