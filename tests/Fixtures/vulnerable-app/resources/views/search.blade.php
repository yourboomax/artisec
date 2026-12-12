<x-layout>
    <h1>Results for {!! request('q') !!}</h1> {{-- expect: blade-unescaped-output --}}

    @foreach ($products as $product)
        <article>
            <h2>{{ $product->name }}</h2>
            <div>{!! $product->description !!}</div> {{-- expect: blade-unescaped-output --}}
        </article>
    @endforeach

    <script>
        window.products = {!! json_encode($products) !!}; {{-- expect: blade-unescaped-output --}}
    </script>

    @if (env('SHOW_BANNER')) {{-- expect: env-outside-config --}}
        <p>{{ __('Welcome') }}</p>
    @endif

    {!! csrf_field() !!}
    {{-- {!! $commentedOut !!} is not output --}}
</x-layout>
