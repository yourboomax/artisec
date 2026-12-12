<?php

namespace Yourboomax\SecurityScanner\Php;

final class ClassInfo
{
    /**
     * @param  list<string>  $interfaces
     * @param  array<string, true>  $publicProperties
     */
    public function __construct(
        public readonly ?string $name,
        public readonly ?string $parent,
        public readonly array $interfaces = [],
        public readonly array $publicProperties = [],
    ) {}

    public function shortName(): ?string
    {
        if ($this->name === null) {
            return null;
        }

        $position = strrpos($this->name, '\\');

        return $position === false ? $this->name : substr($this->name, $position + 1);
    }

    public function isController(): bool
    {
        return str_ends_with((string) $this->name, 'Controller')
            || str_ends_with((string) $this->parent, 'Controller')
            || str_contains((string) $this->name, '\\Http\\Controllers\\');
    }

    /**
     * Form requests are request objects too: $this->input() inside one is user input.
     */
    public function isRequest(): bool
    {
        return $this->parent !== null && str_ends_with($this->parent, 'Request');
    }

    public function isLivewire(): bool
    {
        return $this->parent !== null && str_starts_with($this->parent, 'Livewire\\');
    }

    public function isModel(): bool
    {
        return $this->parent !== null && (
            str_ends_with($this->parent, '\\Model')
            || $this->parent === 'Model'
            || str_ends_with($this->parent, '\\Authenticatable')
            || str_ends_with($this->parent, 'Foundation\\Auth\\User')
            || str_ends_with($this->parent, '\\Pivot')
        );
    }
}
