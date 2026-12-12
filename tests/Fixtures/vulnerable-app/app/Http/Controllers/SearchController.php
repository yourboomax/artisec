<?php

namespace App\Http\Controllers;

use App\Models\Product;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class SearchController extends Controller
{
    public function index(Request $request)
    {
        $term = $request->input('q');
        $sort = $request->query('sort', 'name');

        $products = Product::whereRaw("name LIKE '%$term%'") // expect: sql-injection
            ->orderByRaw($sort) // expect: sql-injection
            ->get();

        $count = DB::select('SELECT COUNT(*) AS total FROM products WHERE category = '.$request->category); // expect: sql-injection

        return view('search', ['products' => $products, 'count' => $count]);
    }

    public function report(string $table)
    {
        return DB::statement("ANALYZE TABLE {$table}"); // expect: sql-injection
    }

    public function totals(Request $request)
    {
        return Product::selectRaw('SUM(price) as total, '.$request->get('group')) // expect: sql-injection
            ->groupByRaw($request->get('group')) // expect: sql-injection
            ->get();
    }

    public function suggest(Request $request)
    {
        echo 'No results for '.$request->input('q'); // expect: xss-response
    }

    public function preview(Request $request)
    {
        return 'Preview: '.$request->title; // expect: xss-response
    }

    public function raw(Request $request)
    {
        return response()->make($request->input('html')); // expect: xss-response
    }
}
