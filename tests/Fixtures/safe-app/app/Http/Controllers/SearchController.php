<?php

namespace App\Http\Controllers;

use App\Models\Product;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class SearchController extends Controller
{
    private const SORTABLE = ['name', 'price', 'created_at'];

    public function index(Request $request)
    {
        $term = $request->input('q');
        $sort = in_array($request->query('sort'), self::SORTABLE, true) ? $request->query('sort') : 'name';
        $direction = $request->query('direction') === 'desc' ? 'desc' : 'asc';

        $products = Product::whereRaw('name LIKE ?', ['%'.$term.'%'])
            ->orderBy($sort, $direction)
            ->get();

        $count = DB::select('SELECT COUNT(*) AS total FROM products WHERE category = ?', [$request->category]);
        $page = (int) $request->query('page', 1);
        $recent = DB::select('SELECT * FROM products ORDER BY id DESC LIMIT 10 OFFSET '.(($page - 1) * 10));

        return view('search', ['products' => $products, 'count' => $count, 'recent' => $recent]);
    }

    public function report(int $year)
    {
        return response()->json(DB::select('SELECT SUM(total) FROM orders WHERE YEAR(created_at) = ?', [$year]));
    }

    public function totals(Request $request)
    {
        $group = match ($request->get('group')) {
            'category' => 'category',
            default => 'brand',
        };

        return Product::selectRaw('SUM(price) as total, '.$group)->groupBy($group)->get();
    }

    public function suggest(Request $request)
    {
        echo 'No results for '.e($request->input('q'));
    }

    public function preview(Request $request)
    {
        return view('preview', ['title' => $request->title]);
    }

    public function data(Request $request)
    {
        return $request->only(['q', 'page']);
    }

    public function raw(Request $request)
    {
        return response()->json(['html' => $request->input('html')]);
    }
}
