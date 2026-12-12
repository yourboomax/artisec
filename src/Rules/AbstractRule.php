<?php

namespace Yourboomax\SecurityScanner\Rules;

abstract class AbstractRule implements Rule
{
    private ?RuleMeta $meta = null;

    final public function meta(): RuleMeta
    {
        return $this->meta ??= $this->describe();
    }

    abstract protected function describe(): RuleMeta;
}
