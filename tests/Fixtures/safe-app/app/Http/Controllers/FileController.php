<?php

namespace App\Http\Controllers;

use App\Models\Document;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Storage;

class FileController extends Controller
{
    public function download(Request $request)
    {
        $path = basename($request->input('file'));

        return Storage::download('invoices/'.$path);
    }

    public function show(Document $document)
    {
        $this->authorize('view', $document);

        return response()->download(storage_path('app/'.$document->path));
    }

    public function upload(Request $request)
    {
        $request->validate([
            'avatar' => 'required|image|max:2048',
            'document' => ['required', 'file', 'mimes:pdf', 'max:4096'],
        ]);

        $request->file('avatar')->store('avatars');

        $document = $request->file('document');
        $document->storeAs('documents', $document->hashName().'.'.$document->extension());

        return back();
    }
}
