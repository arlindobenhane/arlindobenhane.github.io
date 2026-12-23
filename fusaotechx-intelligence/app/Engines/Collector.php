<?php
declare(strict_types=1);

namespace App\Engines;

/** Um coletor consulta uma fonte sobre um indicador. Deve ser curto: corre dentro do tempo de um pedido PHP. */
abstract class Collector
{
    abstract public function slug(): string;

    /** Módulo da interface a que pertence: domain, email, phone, ip, username, name, social, threat, image, document, url */
    abstract public function module(): string;

    /** Nome da fonte apresentado ao investigador. */
    abstract public function source(): string;

    abstract public function collect(CollectContext $c): void;
}
