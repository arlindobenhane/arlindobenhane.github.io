# Instalação no cPanel

## 1. Requisitos

| Requisito | Onde confirmar |
|---|---|
| PHP 8.2 ou superior | MultiPHP Manager |
| Extensões: pdo_mysql, mbstring, openssl, curl, dom, xml, fileinfo, gd, zip, iconv, zlib | Select PHP Version → Extensions |
| Recomendadas: exif, intl, WebP em GD | O mesmo |
| MySQL 8.0 ou MariaDB 10.4 | phpMyAdmin, página inicial |
| Pedidos de saída por HTTPS (porta 443) | Normalmente permitidos |
| Espaço: cerca de 50 MB, mais evidências e relatórios | |

Não são precisos Node.js, Docker, Redis nem acesso root. O OCR corre no browser do investigador.

## 2. Carregar os ficheiros

1. Em **File Manager**, carregue `fusaotechx-intelligence.zip` para a pasta inicial da conta (`/home/CONTA`), **fora** de `public_html`.
2. Selecione o ficheiro e escolha **Extract**.

## 3. Apontar o domínio

**Recomendado.** Em **Domains**, crie um subdomínio (por exemplo `intelligence.oseudominio.co.mz`) e defina o Document Root como `fusaotechx-intelligence/public`. Assim, o código e as evidências ficam fora da área pública.

**Alternativa**, se o alojamento não permitir alterar a pasta: extraia tudo para `public_html/intelligence`. O `.htaccess` incluído encaminha os pedidos para `public/` e bloqueia o resto. Confirme que `https://oseudominio/intelligence/.env` e `https://oseudominio/intelligence/storage/` devolvem 403 ou 404. Só funciona em Apache ou LiteSpeed.

Ative o certificado em **SSL/TLS Status → Run AutoSSL** antes de continuar.

## 4. Criar a base de dados

Em **MySQL Databases**:

1. Crie uma base de dados.
2. Crie um utilizador com palavra-passe forte.
3. Em *Add User To Database*, atribua **ALL PRIVILEGES**.

## 5. Assistente de instalação

Abra `https://intelligence.oseudominio.co.mz/install.php`.

1. **Requisitos.** Copie o código de `storage/setup-code.txt` (File Manager → View). Impede que outra pessoa instale antes de si.
2. **Base de dados.** Use os nomes completos, com o prefixo da conta. O servidor é quase sempre `localhost`.
3. **Aplicação.** Organização, endereço, fuso horário e país.
4. **Administrador.** Palavra-passe com 12 ou mais caracteres.
5. **APIs.** Opcional.

No fim, o instalador bloqueia-se. Para reinstalar, apague `storage/installed.lock`; os dados existentes mantêm-se.

**Guarde uma cópia do ficheiro `.env` em local seguro.** Sem a `APP_KEY` as chaves de API guardadas deixam de poder ser lidas.

## 6. Cron

Em **Cron Jobs**, acrescente as duas linhas (os caminhos exatos aparecem em *Definições → Automação*):

```
* * * * * php /home/CONTA/fusaotechx-intelligence/cron/worker.php >/dev/null 2>&1
15 3 * * * php /home/CONTA/fusaotechx-intelligence/cron/maintenance.php >/dev/null 2>&1
```

A primeira faz avançar as investigações com o browser fechado. A segunda faz cópias de segurança, limpa a cache e elimina casos cujo prazo de retenção terminou.

- Se `php` no cron não for a versão 8.2+, use o caminho completo, por exemplo `/opt/cpanel/ea-php83/root/usr/bin/php` ou `/usr/local/bin/ea-php83`.
- Se o alojamento só permitir de 5 em 5 minutos, use `*/5 * * * *`.
- Sem cron a plataforma funciona, mas as investigações só avançam com a página aberta.

## 7. Verificar

1. Inicie sessão e abra **Nova investigação**.
2. Investigue o seu próprio domínio.
3. Em **Plano e fontes** veja o que respondeu.
4. Em **Integrações**, guarde as chaves que tiver e use **Testar ligação**.

## Resolução de problemas

| Sintoma | Causa provável |
|---|---|
| Página em branco ou erro 500 | Versão do PHP ou extensão em falta. Veja `storage/logs/php.log` |
| Erro 404 em todas as páginas menos a inicial | `mod_rewrite` inativo ou `.htaccess` não carregado (ficheiro oculto) |
| Todas as fontes com `FONTE INDISPONÍVEL` | O alojamento bloqueia ligações de saída. Peça ao suporte para abrir a porta 443 |
| Upload recusado | Aumente `upload_max_filesize` e `post_max_size` em MultiPHP INI Editor |
| Memória esgotada em imagens grandes ou relatórios | `memory_limit` de 256M |
| WHOIS indisponível | Porta 43 bloqueada; o RDAP continua a funcionar |

## Atualizar

1. Em *Definições*, crie uma cópia e descarregue-a.
2. Extraia a nova versão sobre a anterior. O pacote não contém `.env` nem dados, por isso não os substitui.

## Cópias de segurança

A cópia automática cobre a base de dados (`storage/backups`). Copie também `storage/evidence`, `storage/reports` e `.env`, por exemplo com o Backup do cPanel. Para restaurar, importe o `.sql.gz` no phpMyAdmin.
