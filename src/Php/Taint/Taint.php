<?php

namespace Yourboomax\SecurityScanner\Php\Taint;

use Yourboomax\SecurityScanner\Confidence;

final class Taint
{
    /**
     * @param  string  $source  Where the data came from, as code, for messages.
     * @param  bool  $wholeRequest  The value is every input field at once ($request->all()).
     * @param  list<Sink>  $sanitizedFor
     * @param  bool  $isArray  The value is an array of fields, which Laravel sends back as JSON.
     */
    public function __construct(
        public readonly string $source,
        public readonly TaintKind $kind = TaintKind::Input,
        public readonly bool $wholeRequest = false,
        public readonly array $sanitizedFor = [],
        public readonly bool $isArray = false,
    ) {}

    public function confidence(): Confidence
    {
        return match ($this->kind) {
            TaintKind::RouteParameter, TaintKind::LivewireProperty => Confidence::Medium,
            default => Confidence::High,
        };
    }

    public function isSanitizedFor(Sink $sink): bool
    {
        return in_array($sink, $this->sanitizedFor, true);
    }

    public function sanitizedFor(Sink ...$sinks): self
    {
        return new self(
            $this->source,
            $this->kind,
            $this->wholeRequest,
            array_values(array_unique([...$this->sanitizedFor, ...$sinks], SORT_REGULAR)),
            $this->isArray,
        );
    }

    /**
     * The value got embedded in or transformed into something else, so it is
     * no longer the full request and no longer an UploadedFile object.
     */
    public function derived(bool $keepWholeRequest = false): self
    {
        $kind = $this->kind === TaintKind::UploadedFile ? TaintKind::Input : $this->kind;

        return new self($this->source, $kind, $keepWholeRequest && $this->wholeRequest, $this->sanitizedFor, $keepWholeRequest && $this->isArray);
    }

    public function describe(): string
    {
        return match ($this->kind) {
            TaintKind::RouteParameter => 'route parameter '.$this->source,
            TaintKind::LivewireProperty => 'public Livewire property '.$this->source,
            TaintKind::ClientFileName => 'client supplied file name '.$this->source,
            default => 'user input '.$this->source,
        };
    }
}
