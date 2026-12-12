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

    /** @var array<string, array{sinks: list<Sink>, array: bool}> Request fields validated in this function. */
    public array $validatedFields = [];

    /** @var array<string, true> Variables holding the result of validate() or validated(). */
    public array $validatedArrays = [];

    public function copy(): self
    {
        $copy = new self;
        $copy->tainted = $this->tainted;
        $copy->requestObjects = $this->requestObjects;
        $copy->constants = $this->constants;
        $copy->validatedFields = $this->validatedFields;
        $copy->validatedArrays = $this->validatedArrays;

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
