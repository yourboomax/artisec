<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Storage;

class FileController extends Controller
{
    public function download(Request $request)
    {
        $path = $request->input('file');

        return Storage::download('invoices/'.$path); // expect: path-traversal
    }

    public function show(Request $request)
    {
        return response()->download(storage_path('app/'.$request->query('name'))); // expect: path-traversal
    }

    public function remove(Request $request)
    {
        File::delete(public_path($request->input('image'))); // expect: path-traversal

        return back();
    }

    public function page(Request $request)
    {
        include resource_path('pages/'.$request->get('page').'.php'); // expect: path-traversal
    }

    public function upload(Request $request)
    {
        $request->validate([
            'avatar' => 'required|file', // expect: upload-missing-validation
            'document' => ['required', 'mimes:pdf'], // expect: upload-missing-validation
        ]);

        $file = $request->file('avatar');
        $file->move(public_path('uploads'), $file->getClientOriginalName()); // expect: upload-original-filename

        $document = $request->file('document');
        $document->storeAs('documents', time().'.'.$document->getClientOriginalExtension(), 'public'); // expect: upload-original-filename

        return back();
    }
}
