<?php
declare(strict_types=1);

namespace App\Services;

/** Falha controlada de uma fonte. O $outcome é o código guardado; outcome_label() dá o texto apresentado. */
final class SourceException extends \RuntimeException
{
    public const OK = 'OK';
    public const NO_RESULTS = 'NO RESULTS FOUND';
    public const UNAVAILABLE = 'SOURCE UNAVAILABLE';
    public const NOT_CONFIGURED = 'API NOT CONFIGURED';
    public const LIMIT = 'LIMIT REACHED';
    public const MANUAL = 'MANUAL CHECK';

    public function __construct(public readonly string $outcome, string $message, public readonly bool $retry = false)
    {
        parent::__construct($message);
    }
}
