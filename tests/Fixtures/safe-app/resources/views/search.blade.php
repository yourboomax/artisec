<x-layout>
    <h1>Results for {{ request('q') }}</h1>

    @foreach ($products as $product)
        <article>
            <h2>{{ $product->name }}</h2>
            <div>{!! clean($product->description) !!}</div>
            <div>{!! nl2br(e($product->summary)) !!}</div>
        </article>
    @endforeach

    <script>
        window.products = @json($products);
        window.config = {{ Js::from(['locale' => app()->getLocale()]) }};
    </script>

    @if (config('services.show_banner'))
        <p>{{ __('Welcome') }}</p>
    @endif

    {!! csrf_field() !!}
    {!! $products->links() !!}
    {{ $slot }}
</x-layout>
