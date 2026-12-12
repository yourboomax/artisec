<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;

class ToolController extends Controller
{
    public function ping(Request $request)
    {
        $host = $request->input('host');
        $output = shell_exec('ping -c 1 '.escapeshellarg($host));

        return response()->json(['output' => $output]);
    }

    public function convert(Request $request)
    {
        $result = Process::run(['convert', $request->input('source'), 'out.png']);
        exec('zip -r backup.zip storage/app/backups');

        return response()->json(['ok' => $result->successful()]);
    }

    public function restore(Request $request)
    {
        $cart = json_decode(base64_decode($request->cookie('cart')), true);

        return response()->json($cart);
    }

    public function away(Request $request)
    {
        return redirect()->to('/dashboard?tab='.urlencode($request->input('tab')));
    }

    public function back(Request $request)
    {
        return redirect()->route('home', ['ref' => $request->query('ref')]);
    }

    public function preview(Request $request)
    {
        $response = Http::timeout(5)->get('https://api.example.test/products/'.$request->integer('id'));

        return response()->json(['status' => $response->status()]);
    }

    public function weather(Request $request)
    {
        $city = $request->input('city');
        $response = Http::get("https://weather.example.test/v1/{$city}");

        return response()->json($response->json());
    }

    public function partner(Request $request)
    {
        return Http::withOptions(['verify' => storage_path('certs/partner-ca.pem')])
            ->post('https://partner.example.test/orders', ['id' => $request->integer('id')]);
    }

    public function status()
    {
        if (config('services.maintenance')) {
            abort(503);
        }

        return response()->json(['ok' => true]);
    }
}
