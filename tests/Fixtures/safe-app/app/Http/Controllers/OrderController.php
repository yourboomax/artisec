<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

class OrderController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function store(Request $request)
    {
        $order = new Order;
        $order->product_id = $request->integer('product_id');
        $order->save();

        return back();
    }
}
