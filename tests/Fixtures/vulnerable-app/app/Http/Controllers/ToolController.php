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
        $output = shell_exec('ping -c 1 '.$host); // expect: command-injection

        return response()->json(['output' => $output]);
    }

    public function convert(Request $request)
    {
        $result = Process::run("convert {$request->input('source')} out.png"); // expect: command-injection
        exec('zip -r backup.zip '.$request->query('folder')); // expect: command-injection

        return response()->json(['ok' => $result->successful()]);
    }

    public function calculate(Request $request)
    {
        $formula = $request->input('formula');

        return response()->json(['result' => eval('return '.$formula.';')]); // expect: code-injection
    }

    public function restore(Request $request)
    {
        $cart = unserialize(base64_decode($request->cookie('cart'))); // expect: insecure-deserialization

        return response()->json($cart);
    }

    public function away(Request $request)
    {
        return redirect()->away($request->input('next')); // expect: open-redirect
    }

    public function back(Request $request)
    {
        return redirect($request->query('return_url')); // expect: open-redirect
    }

    public function preview(Request $request)
    {
        $url = $request->input('url');
        $response = Http::timeout(5)->get($url); // expect: ssrf

        return response()->json(['status' => $response->status()]);
    }

    public function fetch(Request $request)
    {
        return response(file_get_contents($request->input('feed')), 200, ['Content-Type' => 'text/plain']); // expect: ssrf
    }

    public function partner(Request $request)
    {
        return Http::withOptions(['verify' => false]) // expect: ssl-verification-disabled
            ->post('https://partner.example.test/orders', ['id' => $request->integer('id')]);
    }

    public function legacy()
    {
        $curl = curl_init('https://legacy.example.test/feed');
        curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, false); // expect: ssl-verification-disabled

        return curl_exec($curl);
    }

    public function status()
    {
        if (env('MAINTENANCE_MODE')) { // expect: env-outside-config
            abort(503);
        }

        return response()->json(['ok' => true]);
    }
}
