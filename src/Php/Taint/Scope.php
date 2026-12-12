<?php

namespace Yourboomax\SecurityScanner\Php\Taint;

/**
 * Variables of one function body. Tracking is flow insensitive on purpose:
 * the last assignment seen in source order wins, which is right for the
 * straight line code most controllers are made of.
 */
final class Scope
{
    /** @var array<string, Taint> */
    public array $tainted = [];

    /** @var array<string, true> */
    public array $requestObjects = [];

    /** @var array<string, true> Variables last assigned a literal or an allow list match. */
    public array $constants = [];

    public function copy(): self
    {
        $copy = new self;
        $copy->tainted = $this->tainted;
        $copy->requestObjects = $this->requestObjects;
        $copy->constants = $this->constants;

        return $copy;
    }

    public function assign(string $name, ?Taint $taint, bool $isRequestObject = false, bool $isConstant = false): void
    {
        unset($this->tainted[$name], $this->requestObjects[$name], $this->constants[$name]);

        if ($isConstant) {
            $this->constants[$name] = true;
        }

        if ($taint !== null) {
            $this->tainted[$name] = $taint;
        }

        if ($isRequestObject) {
            $this->requestObjects[$name] = true;
        }
    }
}
