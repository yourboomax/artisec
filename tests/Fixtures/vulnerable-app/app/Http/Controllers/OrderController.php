<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

class OrderController extends Controller
{
    public function store(Request $request)
    {
        $order = new Order;
        $order->product_id = $request->integer('product_id');
        $order->save();

        return back();
    }

    public function destroy(Order $order)
    {
        $order->delete();

        return back();
    }
}
