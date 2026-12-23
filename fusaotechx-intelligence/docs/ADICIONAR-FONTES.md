# Acrescentar uma fonte

Uma fonte é uma classe em `app/Modules`, uma linha no registo e uma linha nas regras.

## 1. O coletor

```php
<?php
declare(strict_types=1);

namespace App\Modules\Ip;

use App\Engines\{CollectContext, Collector};

final class ExemploIp extends Collector
{
    public function slug(): string { return 'ip.exemplo'; }
    public function module(): string { return 'ip'; }
    public function source(): string { return 'Exemplo'; }

    public function collect(CollectContext $c): void
    {
        $url = 'https://api.exemplo.org/ip/' . $c->value;
        $r = $c->http->json($url, ['ttl' => 86400]);
        if (empty($r['name'])) {
            $c->none('Sem registo.');
            return;
        }
        $c->finding([
            'title' => $r['name'], 'description' => $r['about'] ?? '', 'url' => $url,
            'assertion' => 'fact',        // fact | indication | unverified
            'severity' => 'none',         // none | low | medium | high
            'data' => $r,
        ]);
        $c->relate($c->self(), $c->entity('organization', $r['name']), 'operado por', 'A Exemplo indica este operador.', $url);
    }
}
```

- `$c->http` trata de cache, limites, registo e proteção SSRF. Não use cURL diretamente.
- Erros HTTP tornam-se `FONTE INDISPONÍVEL` ou `LIMITE ATINGIDO`; 404 torna-se `SEM RESULTADOS`. Não os capture sem motivo.
- `relate()` exige explicação. Não crie relações a partir de nomes iguais.
- `$c->discover('domain', $valor, $motivo)` propõe expansão. Só domínios, IPs e URLs são aceites.

## 2. Registo e regra

Em `app/Engines/CollectorRegistry.php` acrescente `new ExemploIp()`. Em `config/rules.php` acrescente `'ip.exemplo'` à lista `run` de uma regra para `ip`, com a justificação em `why`.

## 3. Se precisar de chave

Acrescente a definição em `config/integrations.php` (campos, limite diário e função de teste) e, no coletor:

```php
$cred = IntegrationManager::require('exemplo');   // sem chave: API NÃO CONFIGURADA
$r = $c->http->json($url, ['integration' => 'exemplo', 'headers' => ['X-Key' => $cred['key']]]);
```

O formulário aparece sozinho em Integrações.

## 4. Teste

Em `tests/InvestigationTest.php`, passe uma resposta de exemplo ao `FakeClient` e confirme o resultado.
